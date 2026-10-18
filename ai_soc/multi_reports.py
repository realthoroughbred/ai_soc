"""Read-only audit exports of stored multi-agent work, separate from base reports.

Each output file is replaced atomically after both complete documents have been
staged. This is per-file atomicity, not a database/file or two-file transaction.
The orchestrator records export success/failure separately from completed jobs.
"""
from __future__ import annotations

import copy
import json
import os
import re
import tempfile
from pathlib import Path
from typing import Any

from ai_soc.models import AnalysisResult, Event, utc_now
from ai_soc.reports import _inline, render_markdown, report_document
from ai_soc.specialists import actual_tool_calls, summarize_statistics


def _analysis_completed(output: dict) -> bool | None:
    if "classification" not in output:
        return None
    if output.get("status") == "completed":
        return True
    return output.get("status") == "agent_unsupported_fallback" and any(
        item.get("tool") == "plain_ollama_fallback" and item.get("status") == "completed"
        for item in output.get("tool_trace", []) if isinstance(item, dict)
    )


def _execution_summary(runs: list[dict], result: AnalysisResult) -> dict:
    stages = []
    for run in runs:
        output = run.get("output_data")
        output = output if isinstance(output, dict) else {}
        proposal = output.get("proposed_result")
        analysis = proposal if isinstance(proposal, dict) else output
        observed_mode = output.get("mode", analysis.get("mode"))
        python_operations = [item for item in output.get("operation_trace", [])
                             if isinstance(item, dict) and item.get("mode") == "python"]
        if observed_mode in {"python", "demo_rules"}:
            execution_kind = "python_demo" if observed_mode == "demo_rules" else "python"
        elif observed_mode in {"ollama", "agent"}:
            execution_kind = "llm"
        elif python_operations:
            execution_kind = "python"
        else:
            execution_kind = "not_recorded"
        stages.append({
            "run_id": run["run_id"], "agent_name": run.get("agent_name"),
            "attempt": run.get("attempt"), "total_attempt": run.get("total_attempt"),
            "run_status": run.get("status"), "execution_kind": execution_kind,
            "mode": observed_mode, "model": run.get("model"),
            "analysis_completed": _analysis_completed(analysis),
            "actual_tool_call_count": actual_tool_calls(run.get("tool_trace") or []),
            "python_operation_count": len(python_operations),
        })
    return {
        "stored_run_count": len(runs),
        "observed_total_attempts": sorted({run["total_attempt"] for run in runs if run.get("total_attempt") is not None}),
        "actual_tool_call_count_all_runs": sum(item["actual_tool_call_count"] for item in stages),
        "final_analysis_completed": _analysis_completed(result.model_dump(mode="json")),
        "final_analysis_actual_tool_calls": actual_tool_calls(result.tool_trace),
        "stages": stages,
        "note": "Analysis completion and actual tool dispatches are separate. A completed LLM analysis can have zero tool calls. Python operations are not LLM tool calls. Counts across attempts include retries.",
    }


def _policy_snapshot(service: Any, job_id: str) -> dict:
    policies = getattr(service, "policies", None)
    if policies is None:
        return {"status": "unavailable", "reason": "policy_store_not_configured", "records": []}
    proposals = policies.list_proposals(job_id=job_id, limit=None)
    records = []
    for stored in proposals:
        if stored.get("job_id") != job_id:
            raise ValueError("Policy proposal belongs to another job")
        proposal = copy.deepcopy(stored)
        if callable(getattr(policies, "list_review_history", None)):
            proposal["review_history"] = policies.list_review_history(proposal["proposal_id"])
        records.append(proposal)
    return {"status": "available", "records": records}


def _fenced_json(value: Any) -> str:
    content = json.dumps(value, ensure_ascii=False, indent=2, allow_nan=False)
    fence = "`" * max(3, max((len(run) + 1 for run in re.findall(r"`+", content)), default=3))
    return fence + "json\n" + content + "\n" + fence


def _render_bundle(event: Event, result: AnalysisResult, bundle: dict) -> str:
    # Reuse the standard renderer's escaped prose and robust raw-log fences.
    lines = [render_markdown(event, result), "", "# 멀티 에이전트 실행 감사 기록", "",
             f"- 보고서 생성 시각 (UTC): {_inline(bundle['generated_at'])}",
             f"- 작업 ID: {_inline(bundle['job']['job_id'])}",
             f"- 저장된 작업 상태: {_inline(bundle['job']['status'])}",
             "- 이 문서는 생성 시점에 읽은 저장 기록의 스냅샷입니다. 실행 중인 상태를 완료 상태로 바꾸지 않습니다.",
             "- 여러 조회 사이에 기록이 변경될 수 있습니다. 아래 조회 시작·종료 시각과 저장된 상태를 확인하세요.",
             f"- 조회 구간: {_inline(bundle['snapshot']['read_started_at'])} ~ {_inline(bundle['snapshot']['read_finished_at'])}",
             "", "## 실행 방식 및 실제 도구 호출", "",
             "Python 작업, LLM 분석 완료, 실제 도구 호출 횟수는 서로 다른 지표입니다. 0회 호출로 완료된 분석도 그대로 표시합니다.", "",
             "| 역할 | 전체 시도 | 저장 상태 | 실행 방식 | 분석 완료 | 실제 도구 호출 |",
             "| --- | --- | --- | --- | --- | ---: |"]
    for stage in bundle["execution_summary"]["stages"]:
        lines.append("| " + " | ".join(_inline(stage.get(key)) for key in (
            "agent_name", "total_attempt", "run_status", "execution_kind", "analysis_completed", "actual_tool_call_count"
        )) + " |")
    summary = bundle["condition_summary"]["summary"]
    lines += ["", "## 조건별 관측 요약", "",
              f"- 조건 수: {summary['condition_count']}",
              f"- 충족 / 미충족 / 판단 불가: {summary['matched_count']} / {summary['not_matched_count']} / {summary['unknown_count']}",
              "- 판단 불가는 미충족 또는 안전하다는 뜻이 아닙니다. 조건 정의와 실제 측정값은 최종 분석 통계에 보존됩니다.",
              "", _fenced_json(bundle["condition_summary"]), "",
              "## 저장된 작업 스냅샷", "", _fenced_json(bundle["job"]), "",
              "## 모든 시도의 역할별 입력·출력·도구 기록", "", _fenced_json(bundle["runs"]), "",
              "## 단계 간 인계 기록", "", _fenced_json(bundle["handoffs"]), "",
              "## 정책 제안 및 관리자 검토 기록", "",
              "저장된 검토 상태만 표시합니다. 이 보고서를 생성하거나 다운로드해도 정책이 적용되지 않습니다.", "",
              _fenced_json(bundle["policy_proposals"]), ""]
    return "\n".join(lines)


def _atomic_write_documents(paths: dict[str, Path], documents: dict[str, str]) -> None:
    staged: dict[str, Path] = {}
    try:
        for kind, destination in paths.items():
            with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", newline="\n", delete=False,
                                             prefix=f".{destination.name}.", suffix=".tmp", dir=destination.parent) as temporary:
                staged[kind] = Path(temporary.name)
                temporary.write(documents[kind])
                temporary.flush()
                os.fsync(temporary.fileno())
        for kind, destination in paths.items():
            os.replace(staged[kind], destination)
    finally:
        # Only this function's exact temporary files are removed; never recursive.
        for temporary in staged.values():
            temporary.unlink(missing_ok=True)


def save_multi_report(service: Any, event: Event, result: AnalysisResult, job_id: str) -> dict[str, str]:
    """Export stored records without changing jobs, analyses, or approvals.

Call after the job's terminal transition for a final-state snapshot. A deliberate
earlier call is allowed and explicitly retains any running status in the export.
Missing optional PolicyStore support is reported; actual database errors propagate
so the caller can record export failure rather than claim a complete audit bundle.
"""
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", result.analysis_id):
        raise ValueError("Invalid analysis ID for report filename")
    read_started_at = utc_now().isoformat()
    job = service.tasks.get_job(job_id)
    if job is None or job.get("event_id") != event.event_id or result.event_id != event.event_id:
        raise ValueError("Report job, event, and analysis must share the same event")
    if job.get("result_analysis_id") not in {None, result.analysis_id}:
        raise ValueError("Job links a different final analysis")
    stored_event = service.repository.get_event(event.event_id)
    stored_result = service.repository.get_analysis(result.analysis_id)
    if stored_event is None or stored_result is None:
        raise ValueError("Persist the event and final analysis before exporting")
    if stored_event.model_dump(mode="json") != event.model_dump(mode="json") or stored_result.model_dump(mode="json") != result.model_dump(mode="json"):
        raise ValueError("Requested report differs from stored event or analysis")
    runs = service.tasks.list_runs(job_id=job_id, limit=None)
    handoffs = service.tasks.list_handoffs(job_id)
    if any(run.get("job_id") != job_id for run in runs) or any(item.get("job_id") != job_id for item in handoffs):
        raise ValueError("Report contains records from another job")
    policy = _policy_snapshot(service, job_id)
    read_finished_at = utc_now().isoformat()
    conditions = summarize_statistics(stored_result.statistics)
    # Avoid duplicating the complete statistics; they already live in analysis.
    condition_summary = {key: conditions[key] for key in ("summary", "matched_conditions", "unknown_conditions")}
    bundle = {
        **report_document(stored_event, stored_result),
        "report_kind": "multi_agent_audit", "generated_at": utc_now().isoformat(),
        "snapshot": {"read_started_at": read_started_at, "read_finished_at": read_finished_at,
                     "semantics": "Stored-record snapshot during export; not an atomic database snapshot or a promise that running work has completed.",
                     "contains_running_records": job.get("status") == "running" or any(run.get("status") == "running" for run in runs)},
        "job": job, "runs": runs, "handoffs": handoffs, "policy_proposals": policy,
        "execution_summary": _execution_summary(runs, stored_result), "condition_summary": condition_summary,
    }
    documents = {"json": json.dumps(bundle, ensure_ascii=False, indent=2, allow_nan=False),
                 "markdown": _render_bundle(stored_event, stored_result, bundle)}
    directory = Path(service.settings.report_dir)
    directory.mkdir(parents=True, exist_ok=True)
    paths = {"json": directory / f"multi_{result.analysis_id}.json",
             "markdown": directory / f"multi_{result.analysis_id}.md"}
    _atomic_write_documents(paths, documents)
    return {kind: str(path) for kind, path in paths.items()}
