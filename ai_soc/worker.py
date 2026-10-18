"""Separate CLI worker; Streamlit reruns only read durable execution records."""
from __future__ import annotations

import os
import threading
import time
from uuid import uuid4

from ai_soc.llm_gate import LeaseGate
from ai_soc.models import utc_now
from ai_soc.orchestrator import Orchestrator


class Worker:
    def __init__(self, service, *, mode: str | None = None):
        if mode not in {None, "demo_rules", "agent"}:
            raise ValueError("Unsupported worker mode")
        self.service = service
        self.mode = mode
        self.worker_id = uuid4().hex
        self.orchestrator = Orchestrator(service, self.worker_id, lease_seconds=60)

    def _state(self, status, job_id=None):
        self.service.tasks.set_state("worker", {
            "worker_id": self.worker_id, "pid": os.getpid(), "status": status,
            "heartbeat_at": utc_now().isoformat(), "current_job_id": job_id,
            "mode": self.mode or "queued_job_mode",
        })

    def collect(self, service=None, cancelled=None):
        service = service or self.service
        started = utc_now().isoformat()
        previous = service.tasks.get_state("collection", {})
        service.tasks.set_state("collection", {**previous, "last_attempt_at": started,
                                               "status": "running", "source": service.settings.data_source})
        try:
            result = service.ingest(cancelled=cancelled) if cancelled is not None else service.ingest()
            state = service.tasks.get_state("collection", {})
            service.tasks.set_state("collection", {**state, "last_attempt_at": started,
                                                    "finished_at": utc_now().isoformat()})
            return result
        except Exception:
            result = {"last_attempt_at": started, "last_success_at": previous.get("last_success_at"),
                      "finished_at": utc_now().isoformat(),
                      "status": "failed", "error_code": "collection_error", "inserted": 0, "enqueued": 0,
                      "source": service.settings.data_source}
            service.tasks.set_state("collection", result)
            return result

    def _collection_loop(self, stopped, interval, emit):
        # Separate Repository connection/lifetime from the long-running LLM stage.
        from ai_soc.service import SOCService
        try:
            with SOCService(self.service.settings) as collector:
                while not stopped.is_set():
                    started = time.monotonic()
                    outcome = self.collect(collector, cancelled=stopped.is_set)
                    emit({"kind": "collection", **outcome})
                    if stopped.wait(max(0, interval - (time.monotonic() - started))):
                        return
        except Exception:
            previous = self.service.tasks.get_state("collection", {})
            self.service.tasks.set_state("collection", {**previous, "status": "failed",
                                                        "error_code": "collector_start_error"})

    def process_one(self):
        job = self.service.tasks.claim(self.worker_id, lease_seconds=60, mode=self.mode)
        if job is None:
            self._state("idle")
            return None
        self._state("running", job["job_id"])
        with self.orchestrator._keep_lease(job["job_id"]):
            self.orchestrator.run_claimed(job)
        self._state("idle")
        return self.service.tasks.get_job(job["job_id"])

    def run(self, *, once=False, drain=False, max_jobs=0, interval=None, emit=lambda value: None):
        if max_jobs < 0 or (interval is not None and interval < 5):
            raise ValueError("max_jobs must be nonnegative; interval must be at least 5")
        if not self.service.settings.multi_agent_enabled:
            raise ValueError("MULTI_AGENT_ENABLED is false")
        if self.mode == "demo_rules" and self.service.settings.data_source == "indexer":
            raise ValueError("Offline worker requires sample/file data; use agent or an explicit collection command")
        # One collector/worker per DB; Ollama has a separate workspace-wide gate.
        gate_path = self.service.settings.db_path.with_suffix(".worker_gate.db")
        processed = 0
        with LeaseGate(gate_path).hold(timeout=0, lease_seconds=60):
            self._state("idle")
            stopped = threading.Event()
            collector_thread = None
            heartbeat_thread = None

            def worker_heartbeat():
                while not stopped.wait(5):
                    self.service.tasks.touch_worker(self.worker_id)

            try:
                heartbeat_thread = threading.Thread(target=worker_heartbeat, name="soc-worker-heartbeat", daemon=True)
                heartbeat_thread.start()
                from ai_soc.report_exports import repair_report_exports
                repair_report_exports(self.service)
                if once or drain:
                    emit({"kind": "collection", **self.collect()})
                else:
                    collector_thread = threading.Thread(target=self._collection_loop,
                        args=(stopped, interval or self.service.settings.poll_seconds, emit),
                        name="soc-source-collector", daemon=True)
                    collector_thread.start()
                while True:
                    job = self.process_one()
                    if job:
                        processed += 1
                        emit({"kind": "job", "job_id": job["job_id"], "status": job["status"],
                              "attempt": job["attempt"], "error_code": job.get("error_code")})
                    if once or (max_jobs and processed >= max_jobs):
                        break
                    if drain and job is None:
                        pending = self.service.tasks.list_jobs(status="pending", limit=None)
                        if not any(self.mode is None or item["mode"] == self.mode for item in pending):
                            break
                    if job is None:
                        stopped.wait(1)
            finally:
                stopped.set()
                if heartbeat_thread:
                    heartbeat_thread.join(timeout=1)
                if collector_thread:
                    # Indexer requests are bounded; a CLI process exit also ends a
                    # stuck daemon. Never close the collector's connection here.
                    collector_thread.join(timeout=2)
                self._state("stopped")
        return {"processed": processed, "counts": self.service.tasks.counts()}
