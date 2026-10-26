import re
from pathlib import Path
from collections import Counter
from datetime import datetime

LOG_DIR = Path(__file__).parent / "logs"

pattern = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ '
    r'\[(?P<time>[^\]]+)\] '
    r'"(?P<method>\S+) (?P<path>\S+) [^"]+" '
    r'(?P<status>\d{3})'
)

events = []

for file in LOG_DIR.glob("*_access.log"):
    with file.open(encoding="utf-8", errors="replace") as f:
        for line in f:
            match = pattern.search(line)

            if not match:
                continue

            event = match.groupdict()
            event["service"] = file.stem.replace("_access", "")
            event["time"] = datetime.strptime(
                event["time"], "%d/%b/%Y:%H:%M:%S %z"
            )
            events.append(event)

print("=== Hermes 로그 분석 ===")
print("전체 요청:", len(events))

print("\n[IP별 요청 횟수]")
for ip, count in Counter(
    e["ip"] for e in events
).most_common():
    print(ip, count)

print("\n[HTTP 응답 코드]")
for status, count in Counter(
    e["status"] for e in events
).most_common():
    print(status, count)

print("\n[서비스별 요청]")
for service, count in Counter(
    e["service"] for e in events
).most_common():
    print(service, count)

print("\n[시간대별 요청]")
for hour, count in sorted(
    Counter(e["time"].hour for e in events).items()
):
    print(f"{hour:02d}시: {count}건")
