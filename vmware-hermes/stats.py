import sys
import json
import sqlite3
import ipaddress
from pathlib import Path
from datetime import datetime
from collections import Counter
from statistics import median, pstdev

BASE = Path(__file__).resolve().parent
DB = BASE / "data" / "events.db"

if len(sys.argv) != 2:
    sys.exit("사용법: python3 hermes/stats.py <IP주소>")

try:
    ip = str(ipaddress.ip_address(sys.argv[1]))
except ValueError:
    sys.exit("올바른 IP 주소를 입력하세요.")

conn = sqlite3.connect(DB)
rows = conn.execute("""
    SELECT event_time, method, path, status, service
    FROM events
    WHERE ip = ? AND source_type = 'real'
    ORDER BY event_time
""", (ip,)).fetchall()
conn.close()

if not rows:
    sys.exit("해당 IP의 실제 로그가 없습니다.")

times = [datetime.fromisoformat(r[0]) for r in rows]
methods = Counter(r[1] for r in rows)
paths = Counter(r[2] for r in rows)
statuses = Counter(int(r[3]) for r in rows)
services = Counter(r[4] for r in rows)

daily = Counter(t.date() for t in times)
hourly = Counter(t.hour for t in times)
minutes = Counter(t.replace(second=0, microsecond=0) for t in times)
five_minutes = Counter(
    t.replace(minute=(t.minute // 5) * 5, second=0, microsecond=0)
    for t in times
)

n = len(rows)
observed_days = (times[-1].date() - times[0].date()).days + 1

def pct(count):
    return round(count / n * 100, 2)

def status_range(start, end):
    return sum(v for k, v in statuses.items() if start <= k < end)

s2 = status_range(200, 300)
s3 = status_range(300, 400)
s4 = status_range(400, 500)
s5 = status_range(500, 600)
night = sum(1 for t in times if 0 <= t.hour < 6)
weekend = sum(1 for t in times if t.weekday() >= 5)
peak_hour, peak_count = hourly.most_common(1)[0]

stats = {
    "total_requests": n,
    "unique_paths": len(paths),
    "unique_services": len(services),
    "unique_status_codes": len(statuses),
    "unique_methods": len(methods),
    "observed_calendar_days": observed_days,
    "active_days": len(daily),
    "active_hours": len(set(t.replace(minute=0, second=0, microsecond=0) for t in times)),
    "avg_requests_per_observed_day": round(n / observed_days, 2),
    "avg_requests_per_active_day": round(n / len(daily), 2),
    "median_requests_per_active_day": median(daily.values()),
    "max_daily_requests": max(daily.values()),
    "min_daily_requests_on_active_day": min(daily.values()),
    "daily_request_stddev_on_active_days": round(pstdev(daily.values()), 2),
    "status_2xx_count": s2,
    "status_3xx_count": s3,
    "status_4xx_count": s4,
    "status_5xx_count": s5,
    "status_2xx_pct": pct(s2),
    "status_3xx_pct": pct(s3),
    "status_4xx_pct": pct(s4),
    "status_5xx_pct": pct(s5),
    "status_401_count": statuses[401],
    "status_403_count": statuses[403],
    "status_404_count": statuses[404],
    "status_401_pct": pct(statuses[401]),
    "status_403_pct": pct(statuses[403]),
    "status_404_pct": pct(statuses[404]),
    "get_requests": methods["GET"],
    "post_requests": methods["POST"],
    "post_requests_pct": pct(methods["POST"]),
    "night_requests_00_05": night,
    "night_requests_pct": pct(night),
    "weekend_requests": weekend,
    "weekend_requests_pct": pct(weekend),
    "peak_hour": peak_hour,
    "peak_hour_requests": peak_count,
    "max_requests_in_one_minute": max(minutes.values()),
    "max_requests_in_five_minute_bucket": max(five_minutes.values()),
    "top_service_requests_pct": pct(max(services.values()))
}

report = {
    "ip": ip,
    "source_type": "real",
    "first_seen": times[0].isoformat(),
    "last_seen": times[-1].isoformat(),
    "metric_count": len(stats),
    "statistics": stats
}

print(f"\n=== Hermes IP 통계 분석 ===")
print(f"IP: {ip}")
print(f"실제 관측: {times[0]} ~ {times[-1]}")
print(f"통계 지표: {len(stats)}개\n")

for key, value in stats.items():
    print(f"{key}: {value}")

out_dir = BASE / "reports"
out_dir.mkdir(exist_ok=True)
out = out_dir / f"stats_{ip.replace(':', '_')}.json"
out.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")

print(f"\n통계 저장: {out}")
