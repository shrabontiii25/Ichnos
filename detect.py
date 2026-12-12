import argparse
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path
from geo import IP_GEO, haversine_km


@dataclass(slots=True)
class LogRecord:
    ts: datetime
    username: str
    source_ip: str
    result: str


def parse_ts(ts_str: str) -> datetime:
    return datetime.fromisoformat(ts_str.replace("Z", "+00:00"))


def parse_logs(log_path: Path) -> list[LogRecord]:
    records: list[LogRecord] = []
    with log_path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            ts_str, username, source_ip, result = line.split()
            records.append(LogRecord(parse_ts(ts_str), username, source_ip, result))
    return records


def detect_brute_force(
    records: list[LogRecord],
    fail_threshold: int = 8,
    window_seconds: int = 60,
) -> list[dict]:
    """Flag IPs producing >= fail_threshold failures within window_seconds."""
    window = timedelta(seconds=window_seconds)
    failures_by_ip: dict[str, deque[datetime]] = defaultdict(deque)
    active_alert_by_ip: dict[str, dict] = {}
    alerts: list[dict] = []

    for rec in records:
        if rec.result != "failure":
            continue

        q = failures_by_ip[rec.source_ip]
        q.append(rec.ts)
        while q and (rec.ts - q[0]) > window:
            q.popleft()

        if len(q) >= fail_threshold:
            existing = active_alert_by_ip.get(rec.source_ip)
            if existing and (rec.ts - existing["_last_dt"]) <= window:
                existing["end_time"] = rec.ts
                existing["_last_dt"] = rec.ts
                existing["attempts"] += 1
            else:
                alert = {
                    "type": "brute_force",
                    "entity": rec.source_ip,
                    "start_time": q[0],
                    "end_time": rec.ts,
                    "_last_dt": rec.ts,
                    "attempts": len(q),
                }
                active_alert_by_ip[rec.source_ip] = alert
                alerts.append(alert)

    for a in alerts:
        a.pop("_last_dt", None)
    return alerts


def detect_impossible_travel(
    records: list[LogRecord],
    max_speed_kmh: float = 900.0,
) -> list[dict]:
    """Flag consecutive successful logins by the same user exceeding max_speed_kmh."""
    last_login: dict[str, tuple[datetime, str]] = {}
    alerts: list[dict] = []

    for rec in records:
        if rec.result != "success":
            continue
        if rec.source_ip not in IP_GEO:
            continue

        city, lat, lon = IP_GEO[rec.source_ip]
        if rec.username in last_login:
            prev_dt, prev_ip = last_login[rec.username]
            prev_city, prev_lat, prev_lon = IP_GEO[prev_ip]

            if city != prev_city:
                dist_km = haversine_km(prev_lat, prev_lon, lat, lon)
                elapsed_hours = (rec.ts - prev_dt).total_seconds() / 3600.0
                speed_kmh = float("inf") if elapsed_hours == 0 else dist_km / elapsed_hours

                if speed_kmh > max_speed_kmh:
                    alerts.append(
                        {
                            "type": "impossible_travel",
                            "entity": rec.username,
                            "start_time": prev_dt,
                            "end_time": rec.ts,
                            "from_city": prev_city,
                            "to_city": city,
                            "speed_kmh": round(speed_kmh, 1),
                        }
                    )

        last_login[rec.username] = (rec.ts, rec.source_ip)

    return alerts


def main() -> None:
    parser = argparse.ArgumentParser(description="Ichnos log-based threat detector & evaluator")
    parser.add_argument("--log", type=Path, default=Path("data/auth.log"), help="Input log path")
    parser.add_argument("--bf-threshold", type=int, default=8, help="Failed attempts threshold")
    parser.add_argument("--bf-window", type=int, default=60, help="Brute-force time window in seconds")
    parser.add_argument("--max-speed", type=float, default=900.0, help="Max plausible travel speed (km/h)")
    args = parser.parse_args()

    t0 = time.perf_counter()
    records = parse_logs(args.log)
    bf_alerts = detect_brute_force(records, args.bf_threshold, args.bf_window)
    it_alerts = detect_impossible_travel(records, args.max_speed)
    elapsed = time.perf_counter() - t0
    throughput = len(records) / elapsed if elapsed > 0 else 0.0

    all_alerts = bf_alerts + it_alerts
    print(f"Processed {len(records):,} lines in {elapsed:.4f}s ({throughput:,.0f} lines/sec)")
    print(f"Detections: {len(all_alerts)} total ({len(bf_alerts)} brute-force, {len(it_alerts)} impossible-travel)")


if __name__ == "__main__":
    main()
