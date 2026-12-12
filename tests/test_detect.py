import csv
import json
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

from detect import (
    LogRecord,
    detect_brute_force,
    detect_impossible_travel,
    detect_password_spray,
    evaluate,
    export_alerts,
    parse_logs,
    parse_ssh_logs,
)


def make_ts(minutes: float) -> datetime:
    return datetime(2026, 12, 12, 8, 0, 0, tzinfo=timezone.utc) + timedelta(minutes=minutes)


class TestParsers(unittest.TestCase):
    def test_parse_synthetic_logs(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            log_file = Path(tmpdir) / "auth.log"
            log_file.write_text(
                "2026-12-12T08:00:00Z alice 198.51.100.10 success\n"
                "\n"
                "2026-12-12T08:01:00Z bob 45.33.32.10 failure\n",
                encoding="utf-8",
            )
            records = parse_logs(log_file)
            self.assertEqual(len(records), 2)
            self.assertEqual(records[0].username, "alice")
            self.assertEqual(records[1].result, "failure")

    def test_parse_ssh_sample_fixture(self) -> None:
        sample = Path("tests/sample_ssh_auth.log")
        records = parse_ssh_logs(sample, year=2026)
        self.assertEqual(len(records), 11)
        self.assertEqual(records[0].username, "alice")
        self.assertEqual(records[0].result, "success")
        self.assertEqual(records[1].username, "admin")
        self.assertEqual(records[1].result, "failure")

        bf = detect_brute_force(records)
        it = detect_impossible_travel(records)
        self.assertEqual(len(bf), 1)
        self.assertEqual(bf[0]["entity"], "45.33.32.10")
        self.assertEqual(len(it), 1)
        self.assertEqual(it[0]["entity"], "alice")


class TestDetectors(unittest.TestCase):
    def test_brute_force_ignores_typos_and_coalesces_bursts(self) -> None:
        # 3 normal typos for alice + 12 rapid failures for attacker IP
        records = [
            LogRecord(make_ts(0.0), "alice", "198.51.100.10", "failure"),
            LogRecord(make_ts(0.05), "alice", "198.51.100.10", "failure"),
            LogRecord(make_ts(0.10), "alice", "198.51.100.10", "failure"),
            LogRecord(make_ts(0.15), "alice", "198.51.100.10", "success"),
        ] + [
            LogRecord(make_ts(5.0 + i * 0.03), "bob", "45.33.32.10", "failure")
            for i in range(12)
        ]

        alerts = detect_brute_force(records, fail_threshold=8, window_seconds=60)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["entity"], "45.33.32.10")
        self.assertEqual(alerts[0]["attempts"], 12)

    def test_impossible_travel_anchors_home_location_on_return_leg(self) -> None:
        # Leg 1: KL -> Singapore over 2 hours (~157 km/h) -> valid
        # Leg 2: Singapore -> New York 10 minutes later (>9,000 km/h) -> impossible travel
        # Leg 3: New York -> KL 8 hours later -> should NOT double-fire because Singapore remains anchored
        records = [
            LogRecord(make_ts(0), "alice", "198.51.100.10", "success"),
            LogRecord(make_ts(120), "alice", "198.51.100.20", "success"),
            LogRecord(make_ts(130), "alice", "198.51.100.50", "success"),
            LogRecord(make_ts(610), "alice", "198.51.100.10", "success"),
        ]

        alerts = detect_impossible_travel(records, max_speed_kmh=900.0)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["from_city"], "Singapore")
        self.assertEqual(alerts[0]["to_city"], "New York")

    def test_password_spray_requires_distinct_users_and_hosts(self) -> None:
        users = ["alice", "bob", "charlie", "diana", "evan", "fiona"]
        # Benign shared subnet: 6 users failing from only 2 hosts -> no alert
        benign = [
            LogRecord(make_ts(i * 2), u, f"198.51.100.{10 + (i % 2)}", "failure")
            for i, u in enumerate(users)
        ]
        # Distributed spray: 6 users failing across 6 hosts in 198.18.10.0/24 -> 1 alert
        spray = [
            LogRecord(make_ts(40 + i * 2), u, f"198.18.10.{10 + i}", "failure")
            for i, u in enumerate(users)
        ]

        alerts = detect_password_spray(benign + spray, min_users=6, min_ips=5, window_seconds=1800)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["entity"], "198.18.10.0/24")


class TestEvaluationAndExport(unittest.TestCase):
    def test_evaluate_precision_recall_f1(self) -> None:
        alerts = [
            {
                "type": "brute_force",
                "entity": "45.33.32.10",
                "start_time": make_ts(1),
                "end_time": make_ts(2),
                "attempts": 15,
            },
            {
                "type": "brute_force",
                "entity": "185.220.101.4",
                "start_time": make_ts(20),
                "end_time": make_ts(21),
                "attempts": 9,
            },
        ]
        ground_truth = [
            {
                "id": "BF-001",
                "type": "brute_force",
                "entity": "45.33.32.10",
                "start_time": "2026-12-12T08:01:00Z",
                "end_time": "2026-12-12T08:02:00Z",
            },
            {
                "id": "IT-001",
                "type": "impossible_travel",
                "entity": "alice",
                "start_time": "2026-12-12T09:00:00Z",
                "end_time": "2026-12-12T09:10:00Z",
            },
        ]

        metrics = evaluate(alerts, ground_truth)
        self.assertEqual((metrics["tp"], metrics["fp"], metrics["fn"]), (1, 1, 1))
        self.assertAlmostEqual(metrics["precision"], 0.5)
        self.assertAlmostEqual(metrics["recall"], 0.5)
        self.assertAlmostEqual(metrics["f1"], 0.5)

    def test_export_alerts_json_and_csv(self) -> None:
        alerts = [
            {
                "type": "impossible_travel",
                "entity": "alice",
                "start_time": make_ts(0),
                "end_time": make_ts(10),
                "from_city": "Kuala Lumpur",
                "to_city": "New York",
                "speed_kmh": 91080.0,
            }
        ]
        with tempfile.TemporaryDirectory() as tmpdir:
            json_path = Path(tmpdir) / "alerts.json"
            csv_path = Path(tmpdir) / "alerts.csv"

            export_alerts(alerts, json_path, "json")
            export_alerts(alerts, csv_path, "csv")

            loaded_json = json.loads(json_path.read_text(encoding="utf-8"))
            self.assertEqual(len(loaded_json), 1)
            self.assertEqual(loaded_json[0]["alert_id"], "ALT-001")

            with csv_path.open("r", encoding="utf-8") as f:
                rows = list(csv.DictReader(f))
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["to_city"], "New York")


if __name__ == "__main__":
    unittest.main()
