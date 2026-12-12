import argparse
import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path
from geo import ATTACKER_IPS, IP_GEO, haversine_km

USER_PROFILES = {
    "alice": ("198.51.100.10", "198.51.100.20"),   # KL / Singapore
    "bob": ("198.51.100.11", "198.51.100.21"),     # KL / Singapore
    "charlie": ("198.51.100.12", "203.0.113.10"),  # KL / Tokyo
    "diana": ("198.51.100.20", "198.51.100.10"),   # Singapore / KL
    "evan": ("203.0.113.10", "203.0.113.20"),      # Tokyo / Seoul
    "fiona": ("203.0.113.11", "203.0.113.50"),     # Tokyo / Sydney
    "george": ("192.0.2.10", "192.0.2.20"),        # London / Frankfurt
    "hannah": ("192.0.2.11", "198.51.100.50"),     # London / New York
    "ivan": ("198.51.100.50", "192.0.2.10"),       # New York / London
    "julia": ("203.0.113.50", "198.51.100.20"),    # Sydney / Singapore
}


def fmt_ts(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def inject_brute_force(
    rng: random.Random,
    base_time: datetime,
    span_seconds: int,
    bf_attacks: int,
    users: list[str],
) -> tuple[list[tuple[datetime, str, str, str]], list[dict]]:
    """Inject concentrated failed-login bursts from attacker IPs."""
    events: list[tuple[datetime, str, str, str]] = []
    ground_truth: list[dict] = []

    for i in range(1, bf_attacks + 1):
        attacker_ip = ATTACKER_IPS[(i - 1) % len(ATTACKER_IPS)]
        start_dt = base_time + timedelta(seconds=rng.randint(300, span_seconds - 600))
        attempts = rng.randint(12, 28)
        duration_sec = rng.randint(15, 45)
        targeted_single_user = rng.choice([True, False])
        fixed_user = rng.choice(users)

        attack_times = sorted(
            start_dt + timedelta(seconds=rng.randint(0, duration_sec))
            for _ in range(attempts)
        )
        for t in attack_times:
            user = fixed_user if targeted_single_user else rng.choice(users)
            events.append((t, user, attacker_ip, "failure"))

        ground_truth.append(
            {
                "id": f"BF-{i:03d}",
                "type": "brute_force",
                "entity": attacker_ip,
                "start_time": fmt_ts(attack_times[0]),
                "end_time": fmt_ts(attack_times[-1]),
                "attempts": attempts,
            }
        )

    return events, ground_truth


def inject_impossible_travel(
    rng: random.Random,
    base_time: datetime,
    span_seconds: int,
    it_attacks: int,
    users: list[str],
) -> tuple[list[tuple[datetime, str, str, str]], list[dict], dict[str, list[tuple[datetime, datetime]]]]:
    """Inject consecutive successful logins from cities >3,000 km apart within 5-20 minutes."""
    events: list[tuple[datetime, str, str, str]] = []
    ground_truth: list[dict] = []
    blackout_windows: dict[str, list[tuple[datetime, datetime]]] = {u: [] for u in users}
    all_normal_ips = list({ip for pair in USER_PROFILES.values() for ip in pair})

    for i in range(1, it_attacks + 1):
        user = users[(i - 1) % len(users)]
        home_ip, _ = USER_PROFILES[user]
        city1, lat1, lon1 = IP_GEO[home_ip]

        distant_ips = [
            ip
            for ip in all_normal_ips
            if haversine_km(lat1, lon1, IP_GEO[ip][1], IP_GEO[ip][2]) > 3000
        ]
        far_ip = rng.choice(distant_ips)
        city2, lat2, lon2 = IP_GEO[far_ip]
        dist_km = haversine_km(lat1, lon1, lat2, lon2)

        t1 = base_time + timedelta(seconds=rng.randint(600, span_seconds - 3600))
        gap_sec = rng.randint(300, 1200)
        t2 = t1 + timedelta(seconds=gap_sec)
        speed_kmh = dist_km / (gap_sec / 3600.0)

        events.append((t1, user, home_ip, "success"))
        events.append((t2, user, far_ip, "success"))
        blackout_windows[user].append((t1 - timedelta(hours=6), t2 + timedelta(hours=6)))

        ground_truth.append(
            {
                "id": f"IT-{i:03d}",
                "type": "impossible_travel",
                "entity": user,
                "start_time": fmt_ts(t1),
                "end_time": fmt_ts(t2),
                "from_city": city1,
                "to_city": city2,
                "speed_kmh": round(speed_kmh, 1),
            }
        )

    return events, ground_truth, blackout_windows



SPRAY_SUBNETS = [
    "198.18.10",
    "198.18.20",
    "198.18.30",
    "198.18.40",
]


def inject_password_spray(
    rng: random.Random,
    base_time: datetime,
    span_seconds: int,
    spray_attacks: int,
    users: list[str],
) -> tuple[list[tuple[datetime, str, str, str]], list[dict]]:
    """Inject low-and-slow multi-user failed logins across rotating /24 subnet IPs."""
    events: list[tuple[datetime, str, str, str]] = []
    ground_truth: list[dict] = []

    for i in range(1, spray_attacks + 1):
        prefix = SPRAY_SUBNETS[(i - 1) % len(SPRAY_SUBNETS)]
        subnet = f"{prefix}.0/24"
        start_dt = base_time + timedelta(seconds=rng.randint(600, span_seconds - 2400))
        targeted_users = rng.sample(users, k=min(len(users), rng.randint(6, 9)))

        cursor = start_dt
        attack_times: list[datetime] = []
        for idx, user in enumerate(targeted_users):
            cursor += timedelta(seconds=rng.randint(75, 160))
            attacker_ip = f"{prefix}.{10 + idx}"
            events.append((cursor, user, attacker_ip, "failure"))
            attack_times.append(cursor)

        ground_truth.append(
            {
                "id": f"PS-{i:03d}",
                "type": "password_spray",
                "entity": subnet,
                "start_time": fmt_ts(attack_times[0]),
                "end_time": fmt_ts(attack_times[-1]),
                "distinct_users": len(targeted_users),
            }
        )

    return events, ground_truth


def generate_normal_traffic(
    rng: random.Random,
    base_time: datetime,
    span_seconds: int,
    count: int,
    blackout_windows: dict[str, list[tuple[datetime, datetime]]],
) -> list[tuple[datetime, str, str, str]]:
    """Generate realistic normal logins, occasional typos, and valid regional travel."""
    events: list[tuple[datetime, str, str, str]] = []
    user_last_state: dict[str, tuple[datetime, str]] = {}
    users = list(USER_PROFILES.keys())

    step = span_seconds / max(1, count)
    cursor = base_time

    while len(events) < count:
        cursor += timedelta(seconds=rng.uniform(0.2 * step, 1.8 * step))
        user = rng.choice(users)
        if any(start <= cursor <= end for start, end in blackout_windows.get(user, [])):
            continue

        home_ip, alt_ip = USER_PROFILES[user]
        chosen_ip = home_ip
        if user in user_last_state:
            prev_dt, prev_ip = user_last_state[user]
            elapsed_h = max((cursor - prev_dt).total_seconds() / 3600.0, 1e-6)
            if rng.random() < 0.05:
                candidate = alt_ip if prev_ip == home_ip else home_ip
                c1, c2 = IP_GEO[prev_ip], IP_GEO[candidate]
                dist = haversine_km(c1[1], c1[2], c2[1], c2[2])
                if dist / elapsed_h < 650:
                    chosen_ip = candidate
            else:
                chosen_ip = prev_ip

        roll = rng.random()
        if roll < 0.05 and len(events) + 2 <= count:
            retries = rng.choice([1, 2, 3])
            for r in range(retries):
                if len(events) < count:
                    events.append(
                        (cursor + timedelta(seconds=r * 3), user, chosen_ip, "failure")
                    )
            if len(events) < count:
                succ_dt = cursor + timedelta(seconds=retries * 3 + 2)
                events.append((succ_dt, user, chosen_ip, "success"))
                user_last_state[user] = (succ_dt, chosen_ip)
        elif roll < 0.07:
            events.append((cursor, user, chosen_ip, "failure"))
        else:
            events.append((cursor, user, chosen_ip, "success"))
            user_last_state[user] = (cursor, chosen_ip)

    return events


def main() -> None:
    parser = argparse.ArgumentParser(description="Ichnos synthetic auth log generator")
    parser.add_argument("--lines", type=int, default=10000, help="Total log lines to generate")
    parser.add_argument("--brute-force", type=int, default=12, help="Number of brute-force attacks")
    parser.add_argument("--impossible-travel", type=int, default=10, help="Number of impossible-travel attacks")
    parser.add_argument("--spray", type=int, default=6, help="Number of password-spraying attacks")
    parser.add_argument("--seed", type=int, default=42, help="Random seed for reproducibility")
    parser.add_argument("--log-out", type=Path, default=Path("data/auth.log"), help="Output log path")
    parser.add_argument("--key-out", type=Path, default=Path("data/ground_truth.json"), help="Output key path")
    args = parser.parse_args()

    rng = random.Random(args.seed)
    base_time = datetime(2026, 12, 12, 0, 0, 0, tzinfo=timezone.utc)
    span_seconds = 7 * 24 * 3600
    users = list(USER_PROFILES.keys())

    bf_events, bf_gt = inject_brute_force(rng, base_time, span_seconds, args.brute_force, users)
    it_events, it_gt, blackout = inject_impossible_travel(
        rng, base_time, span_seconds, args.impossible_travel, users
    )
    ps_events, ps_gt = inject_password_spray(rng, base_time, span_seconds, args.spray, users)

    normal_count = max(0, args.lines - len(bf_events) - len(it_events) - len(ps_events))
    normal_events = generate_normal_traffic(rng, base_time, span_seconds, normal_count, blackout)

    events = sorted(bf_events + it_events + ps_events + normal_events, key=lambda e: e[0])
    ground_truth = sorted(bf_gt + it_gt + ps_gt, key=lambda g: g["start_time"])

    args.log_out.parent.mkdir(parents=True, exist_ok=True)
    with args.log_out.open("w", encoding="utf-8") as f:
        for dt, user, ip, result in events:
            f.write(f"{fmt_ts(dt)} {user} {ip} {result}\n")

    with args.key_out.open("w", encoding="utf-8") as f:
        json.dump(ground_truth, f, indent=2)

    print(
        f"Generated {len(events):,} lines -> {args.log_out} "
        f"with {len(ground_truth)} attacks ({args.brute_force} BF, {args.impossible_travel} IT, {args.spray} PS) -> {args.key_out}"
    )


if __name__ == "__main__":
    main()
