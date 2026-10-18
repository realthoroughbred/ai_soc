"""Clearly labelled fictional alerts using documentation-only IP addresses."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from zoneinfo import ZoneInfo


def generate_samples(path: str | Path, now: datetime | None = None) -> Path:
    """Create the fixture once; an existing user-provided file is never overwritten."""
    target = Path(path)
    if target.exists():
        return target
    anchor = now or datetime.now(timezone.utc)
    if anchor.tzinfo is None:
        raise ValueError("Sample anchor must include timezone")
    anchor = anchor.astimezone(timezone.utc).replace(microsecond=0)
    alerts: list[dict] = []

    def add(name: str, index: int, when: datetime, ip: str | None, *, level: int = 3, rule: str = "5715", outcome: str = "unknown", category: str = "ssh", username: str = "labuser", destination: str = "192.0.2.200") -> None:
        groups = ["syslog", "sshd"] if category == "ssh" else [category]
        if outcome != "unknown":
            groups.append("authentication_success" if outcome == "success" else "authentication_failed")
        data = {"dstip": destination, "srcuser": username}
        if ip is not None:
            data["srcip"] = ip
        alerts.append({
            "id": f"SYNTHETIC-{name}-{index:03d}",
            "timestamp": when.isoformat(),
            "synthetic": True,
            "test_marker": "SYNTHETIC",
            "scenario": name,
            "agent": {"id": "001", "name": "SYNTHETIC-lab-target", "ip": destination},
            "rule": {"id": rule, "level": level, "description": f"SYNTHETIC test: {name}", "groups": groups},
            "data": data,
            "category": category,
            "full_log": f"SYNTHETIC TEST ONLY scenario={name} source={ip or 'MISSING'} outcome={outcome}",
        })

    for day in range(14, 0, -1):
        add("normal_ssh", day, anchor - timedelta(days=day), "192.0.2.10", outcome="success")
    add("normal_ssh", 0, anchor - timedelta(minutes=15), "192.0.2.10", outcome="success")
    for index in range(24):
        add("ssh_brute_force", index, anchor - timedelta(seconds=300 - index * 10), "198.51.100.23", level=10, rule="5712", outcome="failure", username=f"testuser{index % 4}")
    # Explicitly place this scenario at 03:00 Asia/Seoul, always in the past.
    off_hours = anchor.astimezone(ZoneInfo("Asia/Seoul")).replace(hour=3, minute=0, second=0)
    if off_hours > anchor:
        off_hours -= timedelta(days=1)
    add("off_hours_login", 0, off_hours, "198.51.100.91", level=5, outcome="success")
    for index in range(18):
        add("event_burst", index, anchor - timedelta(seconds=120 - index * 5), "203.0.113.88", level=7, rule="100001", category="network", destination=f"192.0.2.{210 + index % 3}")
    for index in range(10):
        add("approved_monitoring", index, anchor - timedelta(hours=10 - index), "192.0.2.50", level=5, rule="100002", category="monitoring", username="synthetic_monitor")
        alerts[-1]["approved_demo_monitoring"] = True
    for index, (category, level, rule) in enumerate([("ssh", 5, "5710"), ("file_integrity", 7, "550"), ("malware", 12, "87105"), ("network", 8, "100003")]):
        add("mixed_alerts", index, anchor - timedelta(minutes=8 - index), "203.0.113.77", level=level, rule=rule, category=category, outcome="failure" if category == "ssh" else "unknown")
    add("insufficient_evidence", 0, anchor - timedelta(minutes=2), None, level=5, rule="100004", category="unknown")
    target.parent.mkdir(parents=True, exist_ok=True)
    try:
        with target.open("x", encoding="utf-8", newline="\n") as handle:
            for alert in alerts:
                handle.write(json.dumps(alert, ensure_ascii=False) + "\n")
    except FileExistsError:
        pass
    return target
