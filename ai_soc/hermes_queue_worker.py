"""Process one queued AI Agent job without collecting events."""

import json

from ai_soc.config import get_settings
from ai_soc.service import SOCService
from ai_soc.worker import Worker
from ai_soc.llm_gate import LeaseGate


def main():
    settings = get_settings()

    with SOCService(settings) as service:
        # No ingestion and no automatic bulk enqueue.
        if service.tasks.counts().get("pending", 0) == 0:
            return

        worker = Worker(service, mode="agent")
        gate = settings.db_path.with_suffix(".worker_gate.db")

        with LeaseGate(gate).hold(timeout=0, lease_seconds=60):
            try:
                job = worker.process_one()
            finally:
                worker._state("stopped")

        if job:
            print(json.dumps({
                "job_id": job["job_id"],
                "status": job["status"],
                "attempt": job["attempt"],
                "error_code": job.get("error_code"),
                "analysis_id": job.get("result_analysis_id"),
            }, ensure_ascii=False), flush=True)


if __name__ == "__main__":
    main()
