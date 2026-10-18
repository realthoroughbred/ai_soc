"""Run `python -m ai_soc --help`. No external network in demo mode."""
from __future__ import annotations
import argparse
import json
import sys

from ai_soc.config import ROOT, get_settings
from ai_soc.models import LABELS
from ai_soc.ollama_client import OllamaClient
from ai_soc.service import SOCService


def main() -> int:
    # Windows redirected output otherwise follows the legacy locale code page.
    for stream in (sys.stdout, sys.stderr):
        if not stream.isatty() and hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description="AI SOC Analyst")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("demo", help="샘플 수집 및 4개 시나리오 분석/보고서 생성")
    ingest = sub.add_parser("ingest", help="설정된 데이터 소스 수집")
    ingest.add_argument("--full", action="store_true", help="Indexer 최근 6개월 전체 재조회")
    stats = sub.add_parser("stats", help="IP 통계")
    stats.add_argument("--ip")
    analyze = sub.add_parser("analyze", help="저장된 이벤트 분석")
    analyze.add_argument("event_id")
    analyze.add_argument("--mode", choices=["demo_rules", "ollama", "agent"])
    sub.add_parser("models", help="Ollama 연결 및 설치 모델 조회")
    evaluate = sub.add_parser("evaluate", help="샘플 기대값과 실제 반환값 비교 (모델 결과 변경 없음)")
    evaluate.add_argument("--mode", choices=["demo_rules", "ollama", "agent"], default="demo_rules")
    evaluate.add_argument("--model")
    watch = sub.add_parser("watch", help="주기적으로 수집 (Ctrl+C로 중지)")
    watch.add_argument("--iterations", type=int, default=0, help="0은 계속 실행")
    watch.add_argument("--interval", type=float)
    reputation = sub.add_parser("reputation", help="선택적 AbuseIPDB IP 평판 조회")
    reputation.add_argument("ip")
    sub.add_parser("alerts", help="저장된 위험 경보 이력")
    sub.add_parser("proposals", help="검토용 룰 제안과 승인 상태 (실제 적용 없음)")
    worker = sub.add_parser("worker", help="별도 프로세스에서 수집 및 멀티 에이전트 작업 실행")
    worker.add_argument("--mode", choices=["demo_rules", "agent"], help="새 작업의 모드 및 처리할 기존 큐 필터")
    worker.add_argument("--once", action="store_true", help="한 번 수집하고 작업 최대 1개 실행")
    worker.add_argument("--max-jobs", type=int, default=0, help="0은 계속 실행")
    worker.add_argument("--interval", type=float)
    multi_demo = sub.add_parser("multi-demo", help="분리된 DB에서 모든 샘플의 멀티 에이전트 오프라인 시연")
    multi_demo.add_argument("--max-jobs", type=int, default=0)
    sub.add_parser("tasks", help="영구 작업 큐와 최근 24시간 실행 지표")
    enqueue = sub.add_parser("enqueue", help="저장된 이벤트를 멀티 에이전트 큐에 등록")
    enqueue.add_argument("event_id")
    enqueue.add_argument("--mode", choices=["demo_rules", "agent"])
    retry = sub.add_parser("retry", help="실패/보류 작업의 명시적 재시도 (이력 보존)")
    retry.add_argument("job_id")
    export = sub.add_parser("export-report", help="저장된 멀티 에이전트 감사 보고서 재생성 (모델 호출 없음)")
    export.add_argument("job_id")
    args = parser.parse_args()
    service = None
    try:
        settings = get_settings()
        if args.command == "multi-demo":
            settings = settings.model_copy(update={
                "data_source": "sample", "analysis_mode": "demo_rules", "multi_agent_enabled": True,
                "sample_path": ROOT / "data/sample_alerts.jsonl", "db_path": ROOT / "var/multi_demo/soc.db",
                "report_dir": ROOT / "var/multi_demo/reports", "abuseipdb_api_key": "",
            })
        elif args.command == "worker" and args.mode:
            settings = settings.model_copy(update={"analysis_mode": args.mode})
        if args.command == "models":
            with OllamaClient(settings.ollama_base_url, settings.ollama_model) as client:
                status = client.health()
            print(json.dumps(status, ensure_ascii=False, indent=2))
            return 0 if status["connected"] else 1
        service = SOCService(settings)
        if args.command == "demo":
            if settings.data_source != "sample":
                raise ValueError("demo는 DATA_SOURCE=sample에서만 실행하세요.")
            ingestion = service.ingest()
            events = service.repository.list_events(limit=None)
            results = []
            for ip in ("192.0.2.10", "198.51.100.23", "192.0.2.50", None):
                candidates = [e for e in events if e.source_ip == ip]
                if not candidates:
                    continue
                event = max(candidates, key=lambda e: e.timestamp.isoformat() if e.timestamp else "")
                result = service.analyze(event.event_id, mode="demo_rules")
                results.append({"ip": ip, "classification": result.classification, "label": LABELS[result.classification], "analysis_id": result.analysis_id})
            print(json.dumps({"mode": "demo_rules", "SYNTHETIC": True, "ingestion": ingestion, "results": results, "report_dir": str(settings.report_dir)}, ensure_ascii=False, indent=2))
        elif args.command == "ingest":
            outcome = service.ingest(full=args.full)
            print(json.dumps(outcome, ensure_ascii=False, indent=2))
            if outcome.get("status", "completed") != "completed" or outcome.get("rejected", 0):
                return 1
        elif args.command == "stats":
            print(json.dumps(service.statistics(args.ip), ensure_ascii=False, indent=2))
        elif args.command == "analyze":
            result = service.analyze(args.event_id, args.mode)
            print(result.model_dump_json(indent=2))
            if result.status != "completed":
                return 1
        elif args.command == "evaluate":
            from ai_soc.evaluation import run_evaluation
            service.ingest()
            evaluation = run_evaluation(service, mode=args.mode, model=args.model)
            output = settings.report_dir / f"evaluation_{args.mode}.json"
            output.parent.mkdir(parents=True, exist_ok=True)
            output.write_text(json.dumps(evaluation, ensure_ascii=False, indent=2), encoding="utf-8")
            print(json.dumps(evaluation, ensure_ascii=False, indent=2))
            if evaluation["passed_count"] != evaluation["sample_count"]:
                return 1
        elif args.command == "watch":
            from ai_soc.polling import collect_periodically
            collect_periodically(service, interval=args.interval if args.interval is not None else settings.poll_seconds, iterations=args.iterations,
                                 emit=lambda value: print(json.dumps(value, ensure_ascii=False), flush=True))
        elif args.command == "reputation":
            result = service.check_reputation(args.ip)
            print(json.dumps(result, ensure_ascii=False, indent=2))
            if result["status"] == "error":
                return 1
        elif args.command == "alerts":
            print(json.dumps(service.risks.list_alerts(), ensure_ascii=False, indent=2))
        elif args.command == "proposals":
            print(json.dumps(service.risks.list_proposals(), ensure_ascii=False, indent=2))
        elif args.command in {"worker", "multi-demo"}:
            from ai_soc.worker import Worker
            from ai_soc.llm_gate import GateBusy
            try:
                worker = Worker(service, mode="demo_rules" if args.command == "multi-demo" else args.mode)
                result = worker.run(
                    once=getattr(args, "once", False), drain=args.command == "multi-demo", max_jobs=args.max_jobs,
                    interval=getattr(args, "interval", None),
                    emit=lambda value: print(json.dumps(value, ensure_ascii=False), flush=True))
                print(json.dumps(result, ensure_ascii=False, indent=2))
                if result["counts"].get("failed", 0):
                    return 1
            except GateBusy:
                print("이 DB를 처리하는 워커가 이미 실행 중입니다.", file=sys.stderr)
                return 1
        elif args.command == "tasks":
            print(json.dumps({"counts": service.tasks.counts(), "metrics": service.tasks.metrics(),
                              "jobs": service.tasks.list_jobs()}, ensure_ascii=False, indent=2))
        elif args.command == "enqueue":
            print(json.dumps({"enqueued": service.enqueue_events([args.event_id], mode=args.mode)}))
        elif args.command == "retry":
            accepted = service.tasks.retry(args.job_id)
            print(json.dumps({"retry_accepted": accepted}))
            return 0 if accepted else 1
        elif args.command == "export-report":
            from ai_soc.report_exports import export_job_report
            outcome = export_job_report(service, args.job_id)
            print(json.dumps(outcome, ensure_ascii=False, indent=2))
            return 0 if outcome["status"] == "completed" else 1
        return 0
    except KeyboardInterrupt:
        print("수집을 중지했습니다.")
        return 0
    except (ValueError, OSError) as exc:
        print(f"실행 실패: {type(exc).__name__}. 설정/경로와 연결 상태를 확인하세요.", file=sys.stderr)
        return 1
    finally:
        if service is not None:
            service.close()


if __name__ == "__main__":
    raise SystemExit(main())
