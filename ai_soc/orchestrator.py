"""Durable, ordered SOC stages. Only the worker executes this pipeline."""
from __future__ import annotations

import threading
from contextlib import contextmanager
from typing import Callable

from ai_soc import specialists
from ai_soc.analytics import calculate_statistics
from ai_soc.models import AnalysisResult, utc_now
from ai_soc.ollama_client import deferred_result


def retryable(code: str | None) -> bool:
    return code in {"timeout", "connection_error", "llm_busy", "http_429", "tool_execution_error"} or bool(
        code and code.startswith("http_5"))


def analysis_completed(result: AnalysisResult) -> bool:
    return result.status == "completed" or (
        result.status == "agent_unsupported_fallback" and any(
            item.get("tool") == "plain_ollama_fallback" and item.get("status") == "completed"
            for item in result.tool_trace))


def analysis_run_status(result: AnalysisResult) -> str:
    if analysis_completed(result):
        return "deferred" if result.classification == "deferred" else "completed"
    return "failed" if retryable(analysis_error_code(result)) else "deferred"


def analysis_error_code(result: AnalysisResult) -> str | None:
    if analysis_completed(result):
        return None
    if result.status == "agent_unsupported_fallback":
        return next((item.get("status") for item in result.tool_trace
                     if item.get("tool") == "plain_ollama_fallback"), result.status)
    return result.status


class LeaseLost(RuntimeError):
    pass


class Orchestrator:
    def __init__(self, service, worker_id: str, lease_seconds: float = 120):
        self.service = service
        self.tasks = service.tasks
        self.worker_id = worker_id
        self.lease_seconds = lease_seconds
        self._lost = threading.Event()

    @contextmanager
    def _keep_lease(self, job_id):
        stopped = threading.Event()
        self._lost.clear()

        def heartbeat():
            while not stopped.wait(max(0.1, self.lease_seconds / 3)):
                try:
                    if not self.tasks.heartbeat(job_id, self.worker_id, lease_seconds=self.lease_seconds):
                        self._lost.set()
                        return
                    self.tasks.touch_worker(self.worker_id)
                except Exception:
                    self._lost.set()
                    return

        thread = threading.Thread(target=heartbeat, name="soc-job-lease", daemon=True)
        thread.start()
        try:
            yield
        finally:
            stopped.set()
            thread.join(timeout=5)

    def _assert_owner(self, job_id):
        if self._lost.is_set() or not self.tasks.heartbeat(
                job_id, self.worker_id, lease_seconds=self.lease_seconds):
            raise LeaseLost("job_lease_lost")

    def run_next(self, mode: str | None = None) -> dict | None:
        job = self.tasks.claim(self.worker_id, lease_seconds=self.lease_seconds, mode=mode)
        if job is None:
            return None
        with self._keep_lease(job["job_id"]):
            self.run_claimed(job)
        return self.tasks.get_job(job["job_id"])

    def run_claimed(self, job: dict) -> None:
        job_id = job["job_id"]
        previous_run = None
        run_ids = []
        main_run = None

        def stage(name: str, inputs: dict, action: Callable, model=None):
            nonlocal previous_run
            self._assert_owner(job_id)
            run_id = self.tasks.start_run(job_id, self.worker_id, name, inputs, model=model)
            run_ids.append(run_id)
            if previous_run:
                self.tasks.add_handoff(job_id, previous_run, run_id, {
                    "event_id": job["event_id"], "input_keys": sorted(inputs),
                    "source_run_id": previous_run,
                })
            previous_run = run_id
            try:
                value = action()
                if isinstance(value, AnalysisResult):
                    output = value.model_dump(mode="json")
                    output["analysis_completed"] = analysis_completed(value)
                    output["actual_tool_call_count"] = specialists.actual_tool_calls(value.tool_trace)
                    status = analysis_run_status(value)
                else:
                    output = value
                    status = value.get("status", "completed")
                if not self.tasks.finish_run(run_id, status, output_data=output,
                                              tool_trace=output.get("tool_trace", [])):
                    raise LeaseLost("job_lease_lost")
                return value
            except LeaseLost:
                raise
            except Exception:
                self.tasks.finish_run(run_id, "failed", error_code="stage_execution_error")
                raise

        try:
            self._assert_owner(job_id)
            main_run = self.tasks.start_run(job_id, self.worker_id, "orchestrator", {
                "event_id": job["event_id"], "mode": job["mode"],
                "attempt": job["attempt"], "total_attempt": job.get("total_attempt", job["attempt"]),
            })
            previous_run = main_run
            event = self.service.repository.get_event(job["event_id"])
            if event is None:
                raise ValueError("event_missing")
            mode = job["mode"]
            threat_model = None if mode == "demo_rules" else (
                self.service.settings.threat_analysis_model or job.get("model") or self.service.settings.ollama_model)
            review_model = None if mode == "demo_rules" else (
                self.service.settings.false_positive_review_model or job.get("model") or self.service.settings.ollama_model)
            event_data = event.model_dump(mode="json")
            investigation = stage("log_investigation", {"event": event_data},
                                  lambda: specialists.investigate(self.service, event))

            def statistics_action():
                stats = self.service.statistics(event.source_ip, event.timestamp) if event.source_ip and event.timestamp else (
                    calculate_statistics([], source_ip=event.source_ip, now=event.timestamp or utc_now(),
                                         timezone=self.service.settings.timezone))
                return specialists.summarize_statistics(stats)

            statistical = stage("statistical_analysis", {"investigation": investigation}, statistics_action)
            stats = statistical["statistics"]
            threat = stage("threat_analysis", {"event": event_data, "statistics": stats,
                           "investigation": investigation},
                           lambda: specialists.threat_analyze(self.service, event, stats, mode, threat_model), threat_model)
            stats = threat.statistics or stats
            final = threat.model_copy(deep=True)
            error_code = analysis_error_code(threat)
            review_needed = specialists.needs_false_positive_review(threat)
            if review_needed:
                review = stage("false_positive_review", {"threat": threat.model_dump(mode="json"),
                               "statistics": stats, "investigation": investigation},
                               lambda: specialists.review_false_positive(self.service, event, stats, threat, mode, review_model),
                               review_model)
                if review.get("proposed_result") is not None:
                    final = AnalysisResult.model_validate(review["proposed_result"])
                    # Preserve the threat specialist's real Tool Calling audit.
                    final.tool_trace = threat.tool_trace + final.tool_trace
                    final.mode = threat.mode
                else:
                    error_code = review.get("reason", "review_incomplete")
                    final = deferred_result(event, stats, review_model, error_code, mode="agent")
                    final.tool_trace = threat.tool_trace
            else:
                stage("false_positive_review", {"threat_run_id": previous_run, "classification": threat.classification,
                                               "confidence": threat.confidence}, lambda: {
                    "status": "skipped", "reason": "review_not_required" if analysis_completed(threat) else "threat_operational_error",
                    "tool_trace": [],
                })
            final.analysis_id = f"ma_{job_id}_{job.get('total_attempt', job['attempt'])}"
            final.statistics = stats
            final.statistics["multi_agent"] = {
                "job_id": job_id, "attempt": job["attempt"], "analysis_stage_run_ids": list(run_ids),
                "threat_analysis_completed": analysis_completed(threat),
                "actual_tool_call_count": specialists.actual_tool_calls(threat.tool_trace),
                "review_triggered": review_needed, "execution_mode": mode,
            }
            final.limitations.append("멀티 에이전트 결과: 각 단계의 입력·출력·도구 호출은 관제 이력에 저장됩니다.")
            self._assert_owner(job_id)

            def reporting_action():
                self.service.persist_analysis(event, final, propose=False)
                return {"status": "completed", "analysis_id": final.analysis_id,
                        "mode": "python",
                        "classification": final.classification,
                        "reports": {"json": str(self.service.settings.report_dir / f"{final.analysis_id}.json"),
                                    "markdown": str(self.service.settings.report_dir / f"{final.analysis_id}.md")},
                        "tool_trace": []}

            stage("reporting", {"final_result": final.model_dump(mode="json"), "stage_run_ids": list(run_ids)}, reporting_action)
            from ai_soc.policy_review import review_policy
            policy = stage("policy_review", {"analysis_id": final.analysis_id,
                           "classification": final.classification, "statistics": final.statistics},
                           lambda: review_policy(self.service, event, final, job_id))
            self._assert_owner(job_id)
            final_status = "deferred" if final.classification == "deferred" or error_code else "completed"
            if final_status == "completed" and policy["status"] == "awaiting_approval":
                final_status = "awaiting_approval"
            ended = self.tasks.finish_run(main_run, "failed" if retryable(error_code) else final_status, output_data={
                "mode": "python",
                "analysis_id": final.analysis_id, "classification": final.classification,
                "actual_tool_call_count": specialists.actual_tool_calls(threat.tool_trace),
                "stage_run_ids": run_ids, "error_code": error_code,
            })
            if not ended:
                raise LeaseLost("job_lease_lost")
            if retryable(error_code):
                ended = self.tasks.fail(job_id, self.worker_id, error_code, retryable=True, result_analysis_id=final.analysis_id)
            else:
                ended = self.tasks.finish(job_id, self.worker_id, final_status,
                                         result_analysis_id=final.analysis_id, error_code=error_code)
                if ended and final_status == "awaiting_approval":
                    self.tasks.resolve_approval(job_id)
            if not ended:
                raise LeaseLost("job_lease_lost")
            from ai_soc.report_exports import export_job_report
            export_job_report(self.service, job_id)
        except LeaseLost:
            # A new owner is responsible for recovery. Never finish its records.
            return
        except Exception:
            if main_run:
                self.tasks.finish_run(main_run, "failed", error_code="pipeline_execution_error")
            self.tasks.fail(job_id, self.worker_id, "pipeline_execution_error", retryable=True)
