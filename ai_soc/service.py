"""Application orchestration shared by Streamlit and the command line."""
from __future__ import annotations
from datetime import datetime

from ai_soc.analytics import baseline_analyze, calculate_statistics, with_reputation
from ai_soc.alerts import RiskStore
from ai_soc.config import Settings
from ai_soc.ingestion import ingest_jsonl
from ai_soc.models import AnalysisResult, utc_now
from ai_soc.ollama_client import OllamaClient
from ai_soc.reports import save_report
from ai_soc.rules import propose_detection_rule
from ai_soc.sample import generate_samples
from ai_soc.storage import Repository
from ai_soc.task_store import TaskStore
from ai_soc.policy_store import PolicyStore


class SOCService:
    def __init__(self, settings: Settings):
        self.settings = settings
        self.repository = Repository(settings.db_path)
        # A reused custom DB must never silently mix sample evidence into live analysis.
        existing = self.repository.list_events(limit=None)
        sample = settings.data_source == "sample"
        if any((e.source == "sample") != sample for e in existing):
            self.repository.close()
            raise ValueError("샘플/실제 데이터가 섞인 DB입니다. DATA_SOURCE별로 다른 DB_PATH를 지정하세요.")
        try:
            self.risks = RiskStore(settings.db_path)
            self.risks.record_events(existing)
            self.tasks = TaskStore(settings.db_path)
            self.policies = PolicyStore(settings.db_path)
        except Exception:
            self.repository.close()
            raise

    def close(self) -> None:
        self.repository.close()

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def indexer_client(self):
        from ai_soc.indexer import WazuhIndexerClient
        return WazuhIndexerClient(
            self.settings.wazuh_url, self.settings.wazuh_username, self.settings.wazuh_password,
            index=self.settings.wazuh_index, verify_tls=self.settings.wazuh_verify_tls,
            ca_bundle=self.settings.wazuh_ca_bundle, timeout=min(self.settings.request_timeout, 30))

    def ingest(self, full: bool = False, *, cancelled=None) -> dict:
        source = self.settings.data_source
        if source == "sample":
            if not self.settings.sample_path.exists():
                generate_samples(self.settings.sample_path)
            return self._record_ingest(ingest_jsonl(self.settings.sample_path, self.repository, source="sample"))
        if source == "file":
            if self.settings.alerts_path is None:
                raise ValueError("DATA_SOURCE=file에는 ALERTS_PATH가 필요합니다.")
            return self._record_ingest(ingest_jsonl(self.settings.alerts_path, self.repository, source="file"))
        from ai_soc.polling import CollectionCheckpoint
        from ai_soc.analytics import _six_months_before
        until = utc_now()
        checkpoint = CollectionCheckpoint(self.settings.db_path, self.settings.wazuh_url, self.settings.wazuh_index)
        since = _six_months_before(until) if full else checkpoint.since(until)
        with self.indexer_client() as client:
            options = {"cancelled": cancelled} if cancelled is not None else {}
            result = client.collect(self.repository, since=since, until=until,
                                    page_size=self.settings.wazuh_page_size, max_pages=self.settings.wazuh_max_pages, **options)
        if result["status"] == "completed" and not result["truncated"]:
            checkpoint.advance(until)
        return self._record_ingest({**result, "query_since": since.isoformat(), "query_until": until.isoformat()})

    def _record_ingest(self, result: dict) -> dict:
        events = self.repository.list_events(limit=None)
        count = self.risks.record_events(events)
        queued = self.enqueue_events([event.event_id for event in events]) if self.settings.multi_agent_enabled else 0
        previous = self.tasks.get_state("collection", {})
        status = result.get("status", "completed")
        successful = status == "completed" and not result.get("rejected", 0)
        now = utc_now().isoformat()
        self.tasks.set_state("collection", {
            "last_attempt_at": now,
            "last_success_at": now if successful else previous.get("last_success_at"),
            "status": status, "inserted": result.get("inserted", 0), "enqueued": queued,
            "rejected": result.get("rejected", 0), "truncated": result.get("truncated", False),
            "source": self.settings.data_source,
            "query_since": result.get("query_since"), "query_until": result.get("query_until"),
            "error_code": result.get("error"), "pages": result.get("pages"),
        })
        return {**result, "new_alerts": count, "enqueued": queued}

    def enqueue_events(self, event_ids, mode: str | None = None, model: str | None = None) -> int:
        chosen = mode or ("demo_rules" if self.settings.analysis_mode == "demo_rules" else "agent")
        return self.tasks.enqueue(event_ids, mode=chosen,
                                  model=None if chosen == "demo_rules" else (model or self.settings.ollama_model),
                                  max_attempts=self.settings.worker_max_attempts)

    def statistics(self, source_ip: str | None = None, now: datetime | None = None) -> dict:
        events = self.repository.list_events(source_ip=source_ip, limit=None)
        return calculate_statistics(events, source_ip=source_ip, now=now or utc_now(), timezone=self.settings.timezone)

    def check_reputation(self, ip: str) -> dict:
        from ai_soc.reputation import ReputationClient
        with ReputationClient(self.settings.abuseipdb_api_key) as client:
            return client.check(ip)

    def analyze(self, event_id: str, mode: str | None = None, model: str | None = None) -> AnalysisResult:
        event = self.repository.get_event(event_id)
        if event is None:
            raise ValueError("이벤트를 찾을 수 없습니다.")
        stats = self.statistics(event.source_ip, now=event.timestamp or utc_now()) if event.source_ip else {}
        chosen = mode or self.settings.analysis_mode
        if chosen == "demo_rules":
            result = baseline_analyze(event, stats)
        elif chosen == "ollama":
            if event.source_ip:
                reputation = self.check_reputation(event.source_ip)
                reputation["temporal_scope"] = "current_context_not_historical"
                stats = with_reputation(stats, reputation)
            with OllamaClient(self.settings.ollama_base_url, model=model or self.settings.ollama_model, timeout=self.settings.request_timeout) as client:
                result = client.analyze(event, stats)
        elif chosen == "agent":
            from ai_soc.agent import SOCAnalystAgent
            from ai_soc.reputation import ReputationClient
            with OllamaClient(self.settings.ollama_base_url, model=model or self.settings.ollama_model, timeout=self.settings.request_timeout) as client, ReputationClient(self.settings.abuseipdb_api_key) as reputation:
                result = SOCAnalystAgent(self.repository, client, reputation_client=reputation, timezone=self.settings.timezone, rule_proposer=propose_detection_rule).analyze(event, stats, model=model)
        else:
            raise ValueError("지원하지 않는 분석 모드입니다.")
        if not result.statistics:
            result.statistics = stats
        return self.persist_analysis(event, result)

    def persist_analysis(self, event, result: AnalysisResult, *, propose: bool = True) -> AnalysisResult:
        if result.event_id != event.event_id or result.source_ip != event.source_ip:
            raise ValueError("Analysis identity does not match the event")
        self.repository.save_analysis(result)
        for trace in result.tool_trace:
            self.repository.save_tool_trace(result.analysis_id, trace)
        save_report(event, result, self.settings.report_dir)
        alert_id = self.risks.record_analysis(event, result)
        if alert_id and propose:
            proposal = propose_detection_rule(event, result.statistics)
            if proposal["status"] == "ready":
                self.risks.save_proposal(event.event_id, result.analysis_id, proposal)
        return result
