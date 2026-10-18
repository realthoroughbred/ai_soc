"""Retry audit file export independently; never rerun an LLM to repair a file."""
from __future__ import annotations

from ai_soc.models import utc_now
from ai_soc.multi_reports import save_multi_report


def export_job_report(service, job_id: str) -> dict:
    job = service.tasks.get_job(job_id)
    if job is None or not job.get("result_analysis_id"):
        return {"status": "unavailable", "error_code": "job_has_no_saved_analysis"}
    result = service.repository.get_analysis(job["result_analysis_id"])
    event = service.repository.get_event(job["event_id"])
    if result is None or event is None:
        return {"status": "unavailable", "error_code": "missing_report_source"}
    key = "report_export:" + job_id
    previous = service.tasks.get_state(key, {})
    attempts = previous.get("attempts", 0) if previous.get("analysis_id") == result.analysis_id else 0
    state = {"status": "running", "analysis_id": result.analysis_id, "attempts": attempts + 1,
             "last_attempt_at": utc_now().isoformat(), "paths": {}}
    service.tasks.set_state(key, state)
    try:
        paths = save_multi_report(service, event, result, job_id)
        state.update(status="completed", paths=paths, error_code=None)
    except Exception:
        state.update(status="failed", error_code="report_export_error")
    state["finished_at"] = utc_now().isoformat()
    service.tasks.set_state(key, state)
    return state


def repair_report_exports(service, max_attempts: int = 3) -> int:
    """Startup recovery of unfinished exports, without changing task outcomes."""
    repaired = 0
    for job in service.tasks.list_jobs(limit=None):
        state = service.tasks.get_state("report_export:" + job["job_id"], {})
        if (job["status"] not in {"running", "pending"} and job.get("result_analysis_id")
                and state.get("status") in {None, "running", "failed"}
                and state.get("attempts", 0) < max_attempts):
            repaired += export_job_report(service, job["job_id"])["status"] == "completed"
    return repaired
