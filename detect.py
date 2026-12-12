import argparse
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta
from pathlib import Path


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


def main() -> None:
    parser = argparse.ArgumentParser(description="Ichnos log-based threat detector & evaluator")
    parser.add_argument("--log", type=Path, default=Path("data/auth.log"), help="Input log path")
    parser.add_argument("--bf-threshold", type=int, default=8, help="Failed attempts threshold")
    parser.add_argument("--bf-window", type=int, default=60, help="Brute-force time window in seconds")
    args = parser.parse_args()

    t0 = time.perf_counter()
    records = parse_logs(args.log)
    bf_alerts = detect_brute_force(records, args.bf_threshold, args.bf_window)
    elapsed = time.perf_counter() - t0
    throughput = len(records) / elapsed if elapsed > 0 else 0.0

    print(f"Processed {len(records):,} lines in {elapsed:.4f}s ({throughput:,.0f} lines/sec)")
    print(f"Detected {len(bf_alerts)} brute-force incidents")


if __name__ == "__main__":
    main()
