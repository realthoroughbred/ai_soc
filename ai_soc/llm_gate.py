"""One shared SQLite lease for Ollama requests across local processes.

Heartbeat renewal keeps long streaming requests leased. Crashed processes free
the slot when their lease expires. A caller that loses ownership receives a safe
GateBusy error instead of returning a response as if it still held the gate.
"""
from __future__ import annotations

import math
import sqlite3
import threading
import time
from contextlib import closing, contextmanager
from pathlib import Path
from uuid import uuid4

DEFAULT_GATE_PATH = Path(__file__).resolve().parents[1] / "var" / "llm_gate.db"


class GateBusy(RuntimeError):
    def __init__(self, code: str = "llm_gate_busy"):
        self.code = code
        super().__init__(code)


class LeaseGate:
    def __init__(self, path: str | Path = DEFAULT_GATE_PATH):
        if str(path) == ":memory:":
            raise ValueError("LeaseGate requires a shared SQLite file path")
        self.path = str(path)
        Path(path).parent.mkdir(parents=True, exist_ok=True)
        with closing(self._connect(5.0)) as connection, connection:
            connection.execute("PRAGMA journal_mode=WAL")
            connection.execute("CREATE TABLE IF NOT EXISTS llm_gate_leases (slot INTEGER PRIMARY KEY CHECK(slot=1),owner TEXT NOT NULL,expires_at REAL NOT NULL,updated_at REAL NOT NULL)")

    def _connect(self, timeout: float = 0.25) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=max(0.0, timeout))
        connection.execute(f"PRAGMA busy_timeout={int(max(0.0, timeout) * 1000)}")
        return connection

    def _acquire(self, owner: str, lease_seconds: float, timeout: float) -> bool:
        try:
            with closing(self._connect(timeout)) as connection, connection:
                connection.execute("BEGIN IMMEDIATE")
                now = time.time()
                cursor = connection.execute(
                    "INSERT INTO llm_gate_leases(slot,owner,expires_at,updated_at) VALUES(1,?,?,?) ON CONFLICT(slot) DO UPDATE SET owner=excluded.owner,expires_at=excluded.expires_at,updated_at=excluded.updated_at WHERE llm_gate_leases.expires_at<=?",
                    (owner, now + lease_seconds, now, now),
                )
                return cursor.rowcount == 1
        except sqlite3.OperationalError:
            return False

    def _renew(self, owner: str, lease_seconds: float, timeout: float) -> bool:
        with closing(self._connect(timeout)) as connection, connection:
            connection.execute("BEGIN IMMEDIATE")
            now = time.time()
            cursor = connection.execute("UPDATE llm_gate_leases SET expires_at=?,updated_at=? WHERE slot=1 AND owner=? AND expires_at>?", (now + lease_seconds, now, owner, now))
            return cursor.rowcount == 1

    def _release(self, owner: str) -> None:
        try:
            with closing(self._connect(0.5)) as connection, connection:
                connection.execute("DELETE FROM llm_gate_leases WHERE slot=1 AND owner=?", (owner,))
        except sqlite3.OperationalError:
            # The owner cannot erase another process's slot; failed cleanup expires.
            pass

    @contextmanager
    def hold(self, timeout: float = 60, lease_seconds: float = 90):
        if type(timeout) not in (int, float) or not math.isfinite(timeout) or timeout < 0:
            raise ValueError("Gate timeout must be nonnegative and finite")
        if type(lease_seconds) not in (int, float) or not math.isfinite(lease_seconds) or lease_seconds < 0.1:
            raise ValueError("Gate lease_seconds must be finite and at least 0.1")
        owner = uuid4().hex
        deadline = time.monotonic() + timeout
        while not self._acquire(owner, lease_seconds, min(0.25, max(0.0, deadline - time.monotonic()))):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise GateBusy()
            time.sleep(min(0.05, remaining))
        stopped, lost = threading.Event(), threading.Event()
        interval = min(10.0, max(0.02, lease_seconds / 3))

        def heartbeat() -> None:
            last_success = time.monotonic()
            while not stopped.wait(interval):
                try:
                    if not self._renew(owner, lease_seconds, min(0.25, lease_seconds / 6)):
                        lost.set()
                        return
                    last_success = time.monotonic()
                except sqlite3.OperationalError:
                    if time.monotonic() - last_success >= lease_seconds:
                        lost.set()
                        return

        thread = threading.Thread(target=heartbeat, name="ai-soc-llm-lease", daemon=True)
        thread.start()
        try:
            yield owner
            if lost.is_set():
                raise GateBusy("llm_gate_lease_lost")
            try:
                if not self._renew(owner, lease_seconds, min(0.25, lease_seconds / 6)):
                    raise GateBusy("llm_gate_lease_lost")
            except sqlite3.OperationalError:
                raise GateBusy("llm_gate_lease_lost") from None
        finally:
            stopped.set()
            thread.join(timeout=1.0)
            self._release(owner)
