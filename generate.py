import argparse
import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path
from geo import IP_GEO, haversine_km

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


def generate_normal_traffic(
    rng: random.Random,
    base_time: datetime,
    span_seconds: int,
    count: int,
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
        home_ip, alt_ip = USER_PROFILES[user]

        chosen_ip = home_ip
        if user in user_last_state:
            prev_dt, prev_ip = user_last_state[user]
            elapsed_h = max((cursor - prev_dt).total_seconds() / 3600.0, 1e-6)
            # 5% chance to switch cities only if elapsed time keeps speed under 650 km/h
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
            # 1-3 quick mistyped passwords followed by a successful login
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
            # Isolated single failed login
            events.append((cursor, user, chosen_ip, "failure"))
        else:
            events.append((cursor, user, chosen_ip, "success"))
            user_last_state[user] = (cursor, chosen_ip)

    return events


def main() -> None:
    parser = argparse.ArgumentParser(description="Ichnos synthetic auth log generator")
    parser.add_argument("--lines", type=int, default=10000, help="Total log lines to generate")
    parser.add_argument("--seed", type=int, default=42, help="Random seed for reproducibility")
    parser.add_argument("--log-out", type=Path, default=Path("data/auth.log"), help="Output log path")
    parser.add_argument("--key-out", type=Path, default=Path("data/ground_truth.json"), help="Output key path")
    args = parser.parse_args()

    rng = random.Random(args.seed)
    base_time = datetime(2026, 12, 12, 0, 0, 0, tzinfo=timezone.utc)
    span_seconds = 7 * 24 * 3600

    events = generate_normal_traffic(rng, base_time, span_seconds, args.lines)
    events.sort(key=lambda e: e[0])

    args.log_out.parent.mkdir(parents=True, exist_ok=True)
    with args.log_out.open("w", encoding="utf-8") as f:
        for dt, user, ip, result in events:
            f.write(f"{fmt_ts(dt)} {user} {ip} {result}\n")

    with args.key_out.open("w", encoding="utf-8") as f:
        json.dump([], f, indent=2)

    print(f"Generated {len(events):,} normal log lines -> {args.log_out}")


if __name__ == "__main__":
    main()
