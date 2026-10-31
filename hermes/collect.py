import re
import sqlite3
import subprocess
from pathlib import Path
from datetime import datetime

BASE_DIR = Path(__file__).resolve().parent
DB_DIR = BASE_DIR / "data"
DB_DIR.mkdir(exist_ok=True)
DB_PATH = DB_DIR / "events.db"

LOG_FILES = [
    "siem_access.log",
    "ai_access.log",
    "landing_access.log",
]

PATTERN = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ '
    r'\[(?P<time>[^\]]+)\] '
    r'"(?P<method>\S+) (?P<path>\S+) [^"]+" '
    r'(?P<status>\d{3})'
)

conn = sqlite3.connect(DB_PATH)

conn.execute("""
CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    source_file TEXT NOT NULL,
    line_number INTEGER NOT NULL,
    event_time TEXT NOT NULL,
    ip TEXT NOT NULL,
    service TEXT NOT NULL,
    method TEXT NOT NULL,
    path TEXT NOT NULL,
    status INTEGER NOT NULL,
    source_type TEXT NOT NULL DEFAULT 'real',
    label TEXT NOT NULL DEFAULT 'unknown',
    raw_line TEXT NOT NULL,
    UNIQUE(source_file, line_number, raw_line)
)
""")

for filename in LOG_FILES:
    container_path = f"/var/log/apache2/{filename}"

    result = subprocess.run(
        ["docker", "exec", "kt66-web", "cat", container_path],
        capture_output=True,
        text=True,
        errors="replace"
    )

    if result.returncode != 0:
        print(f"[오류] {filename}: {result.stderr.strip()}")
        continue

    added = 0
    service = filename.replace("_access.log", "")

    for line_number, line in enumerate(result.stdout.splitlines(), 1):
        match = PATTERN.match(line)

        if not match:
            continue

        event = match.groupdict()

        try:
            event_time = datetime.strptime(
                event["time"], "%d/%b/%Y:%H:%M:%S %z"
            ).isoformat()
        except ValueError:
            continue

        cursor = conn.execute("""
            INSERT OR IGNORE INTO events
            (source_file, line_number, event_time,
             ip, service, method, path, status,
             source_type, label, raw_line)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'real', 'unknown', ?)
        """, (
            filename,
            line_number,
            event_time,
            event["ip"],
            service,
            event["method"],
            event["path"],
            int(event["status"]),
            line
        ))

        added += cursor.rowcount

    conn.commit()
    print(f"[{service}] 신규 저장: {added}건")

total = conn.execute(
    "SELECT COUNT(*) FROM events"
).fetchone()[0]

print(f"\nSQLite 전체 로그: {total}건")
print(f"DB 경로: {DB_PATH}")

conn.close()
