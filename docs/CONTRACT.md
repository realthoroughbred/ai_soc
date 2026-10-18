# Implementation contracts

This file records the initial module ownership/API agreements used during implementation.
Final implementation includes all P1 modules, 36 conditions and 348 passing tests.
See STATUS.md and CONDITIONS.md for current behavior; the P0-only notes below describe development milestones.

All timestamps are timezone-aware UTC; absent/invalid event timestamps stay None.
Pydantic v2 models in ai_soc/models.py are owned by root. Never infer evidence that is absent.

Data module owner: ai_soc/ingestion.py, storage.py, sample.py, tests/test_ingestion.py, tests/test_storage.py.
- normalize_event(raw: dict, source: str = "file") -> Event (supports Indexer _source wrapper).
- ingest_jsonl(path, repository, source="file") -> dict with inserted, duplicates, rejected, errors.
- Repository(path): initialize on creation; insert_events(list[Event]) -> dict with inserted/duplicates; list_events(source_ip=None, limit=10000, before=None, since=None) -> list[Event]; get_event(event_id) -> Event|None; event_count() -> int; save_analysis(result: AnalysisResult) -> str; list_analyses() -> list[AnalysisResult]; get_analysis(analysis_id); save_tool_trace(analysis_id, trace: dict); list_tool_traces(analysis_id).
- generate_samples(path, now: datetime|None=None) -> pathlib.Path. Sample JSONL clearly synthetic and deterministic event IDs; scenarios normal SSH, brute-force, off-hours, burst, approved monitoring, mixed alerts, insufficient evidence. Fixture IPs 192.0.2.10 normal, 198.51.100.23 brute force, 192.0.2.50 monitoring, 203.0.113.77 mixed. Default file data/sample_alerts.jsonl generated once, no silent rewriting.

Statistics owner: ai_soc/analytics.py, tests/test_analytics.py.
- calculate_statistics(events: list[Event], source_ip=None, now=None, timezone="Asia/Seoul") -> dict JSON serializable, evidence only at/before now. As-of now is selected event timestamp for analysis, current UTC for overview. Include total_events, login_failures, login_successes, high_severity_count, unique_destinations, unique_users, max_events_5m, category_counts, rule_counts, severity_counts, windows {1h,24h,7d,30d}, hourly/daily/monthly series, day/night ratios, first_seen,last_seen, coverage_days, insufficient_history, previous_event_gap_seconds, conditions list. Each condition dict: id, name, required_fields, criterion, measured_value, matched (bool|None), risk_weight, explanation. P0 implement core metrics and ~10 conditions; P1 expand to 36 only after root P0 gate.
- baseline_analyze(event: Event, statistics: dict) -> AnalysisResult. mode="demo_rules". Conservative normal/false_positive/attack/deferred logic; monitoring false-positive ONLY for synthetic sample events with IP 192.0.2.50 and category monitoring (clearly described demo allowlist). No source IP/timestamp -> deferred; failures + burst -> attack candidate; successful low severity login -> normal; incomplete/ambiguous -> deferred. Evidence uses field+value strings; severity never inferred solely from rule description. Not an actual LLM result.

Ollama owner: ai_soc/ollama_client.py, prompts/analysis_system.txt, tests/test_ollama.py.
- OllamaClient(base_url, model="", timeout=60.0, client: httpx.Client|None=None). list_models() -> list[str]; health() -> dict; analyze(event, statistics, model=None) -> AnalysisResult. No network until explicitly called. /api/tags, /api/chat stream false, structured JSON via AnalysisResult-compatible schema, strict output validation and evidence validation against provided facts; errors return deferred mode ollama with error/status detail (never silent demo fallback). tool APIs P1 later. Expose chat(messages, model=None, tools=None, format=None) -> dict and supports_tools(model=None) -> bool (/api/show). No credentials in errors.

Root: config, models, service, CLI, reports, app, project docs. P1 sequential gate after pytest + offline CLI + Streamlit tests. Agent files must not overlap.
