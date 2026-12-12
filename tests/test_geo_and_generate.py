import random
import unittest
from datetime import datetime, timedelta, timezone

from generate import (
    USER_PROFILES,
    generate_normal_traffic,
    inject_brute_force,
    inject_impossible_travel,
)
from geo import IP_GEO, haversine_km


class TestGeo(unittest.TestCase):
    def test_haversine_zero_distance(self) -> None:
        _, lat, lon = IP_GEO["198.51.100.10"]
        self.assertAlmostEqual(haversine_km(lat, lon, lat, lon), 0.0, places=6)

    def test_haversine_known_city_pairs(self) -> None:
        _, kl_lat, kl_lon = IP_GEO["198.51.100.10"]
        _, sg_lat, sg_lon = IP_GEO["198.51.100.20"]
        _, lon_lat, lon_lon = IP_GEO["192.0.2.10"]

        kl_sg = haversine_km(kl_lat, kl_lon, sg_lat, sg_lon)
        kl_london = haversine_km(kl_lat, kl_lon, lon_lat, lon_lon)

        self.assertTrue(300.0 <= kl_sg <= 330.0, f"Unexpected KL-SG distance: {kl_sg}")
        self.assertTrue(10300.0 <= kl_london <= 10800.0, f"Unexpected KL-London distance: {kl_london}")


class TestGenerate(unittest.TestCase):
    def setUp(self) -> None:
        self.base_time = datetime(2026, 12, 12, 0, 0, 0, tzinfo=timezone.utc)
        self.span_seconds = 7 * 24 * 3600
        self.users = list(USER_PROFILES.keys())

    def test_inject_brute_force_schema_and_bounds(self) -> None:
        rng = random.Random(42)
        events, gt = inject_brute_force(rng, self.base_time, self.span_seconds, 4, self.users)

        self.assertEqual(len(gt), 4)
        self.assertEqual(sum(item["attempts"] for item in gt), len(events))
        for idx, item in enumerate(gt, start=1):
            self.assertEqual(item["id"], f"BF-{idx:03d}")
            self.assertEqual(item["type"], "brute_force")
            self.assertTrue(12 <= item["attempts"] <= 28)

    def test_inject_impossible_travel_speed_and_blackout(self) -> None:
        rng = random.Random(42)
        events, gt, blackout = inject_impossible_travel(
            rng, self.base_time, self.span_seconds, 3, self.users
        )

        self.assertEqual(len(gt), 3)
        self.assertEqual(len(events), 6)
        for item in gt:
            self.assertEqual(item["type"], "impossible_travel")
            self.assertGreater(item["speed_kmh"], 900.0)
            user = item["entity"]
            self.assertEqual(len(blackout[user]), 1)

    def test_generate_normal_traffic_reproducibility(self) -> None:
        empty_blackout = {u: [] for u in self.users}
        run1 = generate_normal_traffic(
            random.Random(99), self.base_time, self.span_seconds, 250, empty_blackout
        )
        run2 = generate_normal_traffic(
            random.Random(99), self.base_time, self.span_seconds, 250, empty_blackout
        )

        self.assertEqual(run1, run2)
        self.assertEqual(len(run1), 250)
        for ts, user, ip, result in run1:
            self.assertIn(user, USER_PROFILES)
            self.assertIn(ip, IP_GEO)
            self.assertIn(result, {"success", "failure"})
            self.assertGreaterEqual(ts, self.base_time)
            self.assertLessEqual(ts, self.base_time + timedelta(seconds=self.span_seconds + 60))


if __name__ == "__main__":
    unittest.main()
