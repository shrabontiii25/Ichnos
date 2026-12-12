import argparse
import time
from dataclasses import dataclass
from datetime import datetime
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


def main() -> None:
    parser = argparse.ArgumentParser(description="Ichnos log-based threat detector & evaluator")
    parser.add_argument("--log", type=Path, default=Path("data/auth.log"), help="Input log path")
    args = parser.parse_args()

    t0 = time.perf_counter()
    records = parse_logs(args.log)
    elapsed = time.perf_counter() - t0
    throughput = len(records) / elapsed if elapsed > 0 else 0.0

    print(f"Parsed {len(records):,} records in {elapsed:.4f}s ({throughput:,.0f} lines/sec)")


if __name__ == "__main__":
    main()
