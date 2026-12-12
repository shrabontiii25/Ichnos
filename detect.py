import argparse
import csv
import json
import re
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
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



SSH_LOG_RE = re.compile(
    r"^(?P<month>[A-Z][a-z]{2})\s+(?P<day>\d{1,2})\s+(?P<time>\d{2}:\d{2}:\d{2})\s+"
    r"\S+\s+sshd\[\d+\]:\s+(?P<status>Failed|Accepted)\s+(?:password|publickey)\s+for\s+"
    r"(?:invalid user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>\d{1,3}(?:\.\d{1,3}){3})"
)


def parse_ssh_logs(log_path: Path, year: int = 2026) -> list[LogRecord]:
    """Parse standard Linux OpenSSH /var/log/auth.log lines into LogRecord objects."""
    records: list[LogRecord] = []
    with log_path.open("r", encoding="utf-8") as f:
        for line in f:
            m = SSH_LOG_RE.match(line.strip())
            if not m:
                continue
            ts = datetime.strptime(
                f"{year} {m['month']} {int(m['day']):02d} {m['time']}",
                "%Y %b %d %H:%M:%S",
            ).replace(tzinfo=timezone.utc)
            result = "success" if m["status"] == "Accepted" else "failure"
            records.append(LogRecord(ts, m["user"], m["ip"], result))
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
                    # Keep prior trusted location anchored so the return leg does not double-fire
                    continue

        last_login[rec.username] = (rec.ts, rec.source_ip)

    return alerts


def intervals_overlap(
    a_start: datetime,
    a_end: datetime,
    b_start: datetime,
    b_end: datetime,
    tolerance_sec: int = 60,
) -> bool:
    tol = timedelta(seconds=tolerance_sec)
    return (a_start - tol) <= b_end and (b_start - tol) <= a_end


def evaluate(alerts: list[dict], ground_truth: list[dict]) -> dict:
    """Match detected alerts against ground-truth incidents and compute metrics."""
    matched_gt: set[int] = set()
    tp = 0
    fp = 0

    for alert in alerts:
        match_idx = None
        for idx, gt in enumerate(ground_truth):
            if idx in matched_gt:
                continue
            if alert["type"] != gt["type"] or alert["entity"] != gt["entity"]:
                continue
            gt_start = parse_ts(gt["start_time"])
            gt_end = parse_ts(gt["end_time"])
            if intervals_overlap(alert["start_time"], alert["end_time"], gt_start, gt_end):
                match_idx = idx
                break

        if match_idx is not None:
            matched_gt.add(match_idx)
            tp += 1
        else:
            fp += 1

    fn = len(ground_truth) - len(matched_gt)
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0

    return {
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "precision": precision,
        "recall": recall,
        "f1": f1,
    }


def run_sweep(records: list[LogRecord], ground_truth: list[dict]) -> None:
    """Evaluate precision/recall tradeoffs across varying detector thresholds."""
    configs = [
        (3, 60, 250.0),    # Very aggressive: catches everything, high false alarms
        (5, 60, 500.0),    # Sensitive
        (8, 60, 900.0),    # Balanced default
        (15, 60, 1500.0),  # Conservative
        (25, 60, 5000.0),  # Very strict: zero false alarms, misses smaller attacks
    ]

    print("\n=== Threshold Sensitivity Sweep ===")
    print("| BF Threshold | Max Speed (km/h) | TP | FP | FN | Precision | Recall | F1 |")
    print("|---:|---:|---:|---:|---:|---:|---:|---:|")
    for bf_thresh, bf_win, speed in configs:
        alerts = (
            detect_brute_force(records, bf_thresh, bf_win)
            + detect_impossible_travel(records, speed)
            + detect_password_spray(records)
        )
        m = evaluate(alerts, ground_truth)
        print(
            f"| {bf_thresh} fails / {bf_win}s | {speed:.0f} | "
            f"{m['tp']} | {m['fp']} | {m['fn']} | "
            f"{m['precision']:.1%} | {m['recall']:.1%} | {m['f1']:.1%} |"
        )




def subnet_24(ip: str) -> str:
    parts = ip.split(".")
    return f"{parts[0]}.{parts[1]}.{parts[2]}.0/24" if len(parts) == 4 else ip


def detect_password_spray(
    records: list[LogRecord],
    min_users: int = 6,
    min_ips: int = 5,
    window_seconds: int = 1800,
) -> list[dict]:
    """Flag /24 subnets failing logins across >= min_users accounts and >= min_ips hosts."""
    window = timedelta(seconds=window_seconds)
    events_by_subnet: dict[str, deque[tuple[datetime, str, str]]] = defaultdict(deque)
    active_by_subnet: dict[str, dict] = {}
    alerts: list[dict] = []

    for rec in records:
        if rec.result != "failure":
            continue

        net = subnet_24(rec.source_ip)
        q = events_by_subnet[net]
        q.append((rec.ts, rec.username, rec.source_ip))
        while q and (rec.ts - q[0][0]) > window:
            q.popleft()

        distinct_users = {u for _, u, _ in q}
        distinct_ips = {ip for _, _, ip in q}
        if len(distinct_users) >= min_users and len(distinct_ips) >= min_ips:
            existing = active_by_subnet.get(net)
            if existing and (rec.ts - existing["_last_dt"]) <= window:
                existing["end_time"] = rec.ts
                existing["_last_dt"] = rec.ts
                existing["attempts"] = len(q)
            else:
                alert = {
                    "type": "password_spray",
                    "entity": net,
                    "start_time": q[0][0],
                    "end_time": rec.ts,
                    "_last_dt": rec.ts,
                    "attempts": len(q),
                }
                active_by_subnet[net] = alert
                alerts.append(alert)

    for a in alerts:
        a.pop("_last_dt", None)
    return alerts


def serialize_alerts(alerts: list[dict]) -> list[dict]:
    """Convert internal alert dicts into JSON/CSV-ready records with ISO-8601 strings."""
    serialized: list[dict] = []
    for idx, alert in enumerate(alerts, start=1):
        serialized.append(
            {
                "alert_id": f"ALT-{idx:03d}",
                "type": alert["type"],
                "entity": alert["entity"],
                "start_time": alert["start_time"].strftime("%Y-%m-%dT%H:%M:%SZ"),
                "end_time": alert["end_time"].strftime("%Y-%m-%dT%H:%M:%SZ"),
                "attempts": alert.get("attempts", ""),
                "from_city": alert.get("from_city", ""),
                "to_city": alert.get("to_city", ""),
                "speed_kmh": alert.get("speed_kmh", ""),
            }
        )
    return serialized



def export_alerts(alerts: list[dict], out_path: Path, fmt: str) -> None:
    """Write structured alerts to disk as JSON or CSV."""
    rows = serialize_alerts(alerts)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    if fmt == "json":
        out_path.write_text(json.dumps(rows, indent=2), encoding="utf-8")
    else:
        fieldnames = [
            "alert_id",
            "type",
            "entity",
            "start_time",
            "end_time",
            "attempts",
            "from_city",
            "to_city",
            "speed_kmh",
        ]
        with out_path.open("w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(rows)


def main() -> None:
    parser = argparse.ArgumentParser(description="Ichnos log-based threat detector & evaluator")
    parser.add_argument("--log", type=Path, default=Path("data/auth.log"), help="Input log path")
    parser.add_argument("--format", choices=["synthetic", "ssh"], default="synthetic", help="Input log format")
    parser.add_argument("--year", type=int, default=2026, help="Year assumed for syslog timestamps")
    parser.add_argument("--key", type=Path, default=Path("data/ground_truth.json"), help="Ground truth JSON path")
    parser.add_argument("--bf-threshold", type=int, default=8, help="Failed attempts threshold")
    parser.add_argument("--bf-window", type=int, default=60, help="Brute-force time window in seconds")
    parser.add_argument("--max-speed", type=float, default=900.0, help="Max plausible travel speed (km/h)")
    parser.add_argument("--spray-users", type=int, default=6, help="Distinct failed users threshold for spray")
    parser.add_argument("--spray-ips", type=int, default=5, help="Distinct /24 source IPs threshold for spray")
    parser.add_argument("--spray-window", type=int, default=1800, help="Password-spray window in seconds")
    parser.add_argument("--sweep", action="store_true", help="Run threshold sensitivity sweep")
    parser.add_argument("--alerts-out", type=Path, default=None, help="Optional path to export alerts")
    parser.add_argument("--alert-format", choices=["json", "csv"], default="json", help="Alert export format")
    args = parser.parse_args()

    t0 = time.perf_counter()
    records = parse_ssh_logs(args.log, args.year) if args.format == "ssh" else parse_logs(args.log)
    bf_alerts = detect_brute_force(records, args.bf_threshold, args.bf_window)
    it_alerts = detect_impossible_travel(records, args.max_speed)
    ps_alerts = detect_password_spray(
        records,
        min_users=args.spray_users,
        min_ips=args.spray_ips,
        window_seconds=args.spray_window,
    )
    elapsed = time.perf_counter() - t0

    all_alerts = bf_alerts + it_alerts + ps_alerts
    throughput = len(records) / elapsed if elapsed > 0 else 0.0

    print(f"Processed {len(records):,} lines in {elapsed:.4f}s ({throughput:,.0f} lines/sec)")
    print(f"Detections: {len(all_alerts)} total ({len(bf_alerts)} brute-force, {len(it_alerts)} impossible-travel, {len(ps_alerts)} password-spray)")
    if args.alerts_out:
        export_alerts(all_alerts, args.alerts_out, args.alert_format)
        print(f"Exported {len(all_alerts)} alerts ({args.alert_format.upper()}) -> {args.alerts_out}")

    if args.key.exists():
        ground_truth = json.loads(args.key.read_text(encoding="utf-8"))
        metrics = evaluate(all_alerts, ground_truth)
        print(
            f"Evaluation -> TP: {metrics['tp']} | FP: {metrics['fp']} | FN: {metrics['fn']} | "
            f"Precision: {metrics['precision']:.1%} | Recall: {metrics['recall']:.1%} | F1: {metrics['f1']:.1%}"
        )
        if args.sweep:
            run_sweep(records, ground_truth)


if __name__ == "__main__":
    main()
