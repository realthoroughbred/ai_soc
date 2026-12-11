"""Import real Hermes Apache events without modifying the source database."""
import json
import os
import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from ai_soc.config import get_settings
from ai_soc.ingestion import normalize_event
from ai_soc.storage import Repository


def main():
    settings = get_settings()
    source = Path(
        os.environ.get(
            "HERMES_DB_PATH",
            "/home/server/kt66/hermes/data/events.db",
        )
    ).expanduser().resolve()
    target = Path(settings.db_path).resolve()

    if settings.data_source != "file":
        raise RuntimeError("DATA_SOURCE must be file")
    if target == source.resolve() or not target.is_file():
        raise RuntimeError("Check the destination AI Agent database")

    events = []
    with sqlite3.connect(
        f"{source.as_uri()}?mode=ro", uri=True, timeout=30
    ) as db:
        db.row_factory = sqlite3.Row
        for row in db.execute(
            "SELECT * FROM events WHERE source_type='real' ORDER BY id"
        ):
            record = dict(row)
            payload = {
                "timestamp": record["event_time"],
                "source_ip": record["ip"],
                "category": "web_access",
                "full_log": record["raw_line"],
                "synthetic": False,
                "hermes": {
                    "dataset": "kt66_apache",
                    **record,
                },
            }
            event = normalize_event(payload, source="hermes")
            if event.timestamp is None or event.source_ip is None:
                raise ValueError(
                    f"Invalid timestamp/IP in Hermes row {record['id']}"
                )
            events.append(event)

    # Snapshot existing event IDs before importing.
    with sqlite3.connect(
        f"{target.as_uri()}?mode=ro", uri=True, timeout=30
    ) as db:
        existing_ids = {
            row[0] for row in db.execute("SELECT event_id FROM events")
        }

    fresh_ids = list(dict.fromkeys(
        event.event_id for event in events
        if event.event_id not in existing_ids
    ))

    with Repository(target) as repo:
        result = repo.insert_events(events)
        result["total_events"] = repo.event_count()
        fresh_ids = [
            event_id for event_id in fresh_ids
            if repo.get_event(event_id) is not None
        ]

    # Only newly imported Hermes events are queued.
    if fresh_ids:
        from ai_soc.service import SOCService
        with SOCService(settings) as service:
            result["enqueued"] = service.enqueue_events(
                fresh_ids, mode="agent"
            )
    else:
        result["enqueued"] = 0

    result["checked_at"] = datetime.now(timezone.utc).isoformat()
    print(json.dumps(result, ensure_ascii=False), flush=True)


if __name__ == "__main__":
    main()
