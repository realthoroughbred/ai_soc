from concurrent.futures import ThreadPoolExecutor
import sqlite3
import subprocess
import sys
import threading
import time

import pytest

from ai_soc.llm_gate import GateBusy, LeaseGate


def test_two_independent_clients_are_serialized(tmp_path):
    path = tmp_path / "gate.db"
    clients = [LeaseGate(path), LeaseGate(path)]
    state = {"active": 0, "maximum": 0, "finished": 0}
    lock = threading.Lock()

    def request(index):
        with clients[index % 2].hold(timeout=3, lease_seconds=0.3):
            with lock:
                state["active"] += 1
                state["maximum"] = max(state["maximum"], state["active"])
            time.sleep(0.04)
            with lock:
                state["active"] -= 1
                state["finished"] += 1

    with ThreadPoolExecutor(max_workers=4) as executor:
        list(executor.map(request, range(8)))
    assert state == {"active": 0, "maximum": 1, "finished": 8}


def test_timeout_zero_fails_immediately_and_success_releases(tmp_path):
    path = tmp_path / "gate.db"
    first, second = LeaseGate(path), LeaseGate(path)
    with first.hold(timeout=0, lease_seconds=2):
        started = time.monotonic()
        with pytest.raises(GateBusy, match="llm_gate_busy"):
            with second.hold(timeout=0, lease_seconds=2):
                pytest.fail("Second client must not enter")
        assert time.monotonic() - started < 0.5
    with second.hold(timeout=0, lease_seconds=2) as owner:
        assert isinstance(owner, str) and len(owner) == 32


def test_heartbeat_prevents_takeover_past_original_expiry(tmp_path):
    path = tmp_path / "gate.db"
    first, second = LeaseGate(path), LeaseGate(path)
    with first.hold(timeout=1, lease_seconds=1):
        time.sleep(1.2)
        with pytest.raises(GateBusy):
            with second.hold(timeout=0.2, lease_seconds=1):
                pytest.fail("Heartbeat must keep the original lease alive")
    with second.hold(timeout=0, lease_seconds=1):
        pass


def test_expired_owner_is_recovered_and_old_release_cannot_remove_new_owner(tmp_path):
    path = tmp_path / "gate.db"
    gate = LeaseGate(path)
    with sqlite3.connect(path) as connection:
        connection.execute("INSERT INTO llm_gate_leases(slot,owner,expires_at,updated_at) VALUES(1,?,?,?)", ("crashed", time.time() - 5, time.time() - 10))
    with gate.hold(timeout=0, lease_seconds=2) as owner:
        gate._release("crashed")
        with sqlite3.connect(path) as connection:
            assert connection.execute("SELECT owner FROM llm_gate_leases").fetchone()[0] == owner
    with sqlite3.connect(path) as connection:
        assert connection.execute("SELECT COUNT(*) FROM llm_gate_leases").fetchone()[0] == 0


def test_exception_inside_request_still_releases_slot(tmp_path):
    gate = LeaseGate(tmp_path / "gate.db")
    with pytest.raises(RuntimeError, match="request failed"):
        with gate.hold(timeout=0):
            raise RuntimeError("request failed")
    with gate.hold(timeout=0):
        pass


def test_lost_ownership_raises_safe_error_without_deleting_other_lease(tmp_path):
    path = tmp_path / "gate.db"
    gate = LeaseGate(path)
    with pytest.raises(GateBusy, match="lease_lost"):
        with gate.hold(timeout=0, lease_seconds=2):
            with sqlite3.connect(path) as connection:
                connection.execute("UPDATE llm_gate_leases SET owner='replacement',expires_at=?", (time.time() + 30,))
    with sqlite3.connect(path) as connection:
        assert connection.execute("SELECT owner FROM llm_gate_leases").fetchone()[0] == "replacement"


def test_gate_coordinates_a_separate_python_process(tmp_path):
    path = tmp_path / "gate.db"
    gate = LeaseGate(path)
    code = "\n".join([
        "import sys",
        "from ai_soc.llm_gate import LeaseGate, GateBusy",
        "try:",
        "    with LeaseGate(sys.argv[1]).hold(timeout=0.2, lease_seconds=1):",
        "        print('ACQUIRED')",
        "except GateBusy:",
        "    print('BUSY')",
    ])
    with gate.hold(timeout=1, lease_seconds=0.3):
        result = subprocess.run([sys.executable, "-c", code, str(path)], capture_output=True, text=True, timeout=10, check=True)
        assert result.stdout.strip() == "BUSY"
    result = subprocess.run([sys.executable, "-c", code, str(path)], capture_output=True, text=True, timeout=10, check=True)
    assert result.stdout.strip() == "ACQUIRED"


@pytest.mark.parametrize("kwargs", [{"timeout": -1}, {"timeout": True}, {"timeout": float("inf")}, {"lease_seconds": 0}, {"lease_seconds": float("nan")}])
def test_invalid_wait_and_lease_limits_rejected(kwargs, tmp_path):
    gate = LeaseGate(tmp_path / "gate.db")
    with pytest.raises(ValueError):
        with gate.hold(**kwargs):
            pass
