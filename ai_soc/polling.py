"""Durable collection watermarks and an interruptible periodic collector."""
from __future__ import annotations
import hashlib
import sqlite3
import time
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Callable

from ai_soc.analytics import _six_months_before
from ai_soc.models import utc_now


class CollectionCheckpoint:
    def __init__(self, db_path: Path | str, endpoint: str, index: str):
        self.db_path = str(db_path)
        self.key = hashlib.sha256(f"{endpoint}|{index}".encode()).hexdigest()
        with closing(sqlite3.connect(self.db_path)) as connection, connection:
            connection.execute("CREATE TABLE IF NOT EXISTS collection_checkpoints (source_key TEXT PRIMARY KEY, collected_until TEXT NOT NULL)")

    def since(self, now: datetime) -> datetime:
        if now.tzinfo is None:
            raise ValueError("Checkpoint reference must include timezone")
        now = now.astimezone(timezone.utc)
        with closing(sqlite3.connect(self.db_path)) as connection:
            row = connection.execute("SELECT collected_until FROM collection_checkpoints WHERE source_key=?", (self.key,)).fetchone()
        earliest = _six_months_before(now)
        if row is None:
            return earliest
        return min(now, max(earliest, datetime.fromisoformat(row[0]) - timedelta(minutes=5)))

    def advance(self, until: datetime) -> None:
        if until.tzinfo is None:
            raise ValueError("Checkpoint time must include timezone")
        canonical = until.astimezone(timezone.utc).isoformat(timespec="microseconds")
        with closing(sqlite3.connect(self.db_path)) as connection, connection:
            connection.execute("INSERT INTO collection_checkpoints(source_key, collected_until) VALUES(?,?) ON CONFLICT(source_key) DO UPDATE SET collected_until=excluded.collected_until WHERE julianday(excluded.collected_until) > julianday(collection_checkpoints.collected_until)", (self.key, canonical))


def collect_periodically(service, interval: float = 30, iterations: int = 0,
                        emit: Callable = print, sleep: Callable = time.sleep) -> None:
    if interval < 5 or iterations < 0:
        raise ValueError("interval must be >=5 seconds and iterations >=0")
    count = 0
    while iterations == 0 or count < iterations:
        try:
            outcome = service.ingest()
        except (OSError, ValueError):
            outcome = {"status": "collection_error", "inserted": 0, "error": "Check configured source and file path"}
        emit({"polled_at": utc_now().isoformat(), **outcome})
        count += 1
        if iterations == 0 or count < iterations:
            sleep(interval)
