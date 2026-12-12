# Ichnos — Log-Based Threat Detector

![CI](https://github.com/shrabontiii25/Ichnos/actions/workflows/tests.yml/badge.svg)

**Ichnos** (Greek: *ἴχνος*, "trace" or "footprint") is a lightweight command-line authentication log analyzer and synthetic benchmark harness built with the Python 3 standard library. It generates realistic login traffic with injected attacks, detects **brute-force**, **impossible-travel**, and **password-spraying** anomalies, and evaluates precision, recall, F1 score, and throughput against a ground-truth answer key.

## Architecture

- `geo.py` — Shared IPv4-to-city coordinate lookup table (RFC 5737 documentation ranges) and Haversine great-circle distance calculator.
- `generate.py` — Synthetic log generator producing normal user logins, 1–3 retry password typos, speed-bounded regional travel (`<650 km/h`), and labeled brute-force and impossible-travel attacks (`data/ground_truth.json`).
- `detect.py` — Space-separated ISO-8601 and OpenSSH log parsers (`LogRecord` with `slots=True`), sliding-window brute-force detector, velocity-based impossible-travel detector, `/24` password-spraying detector, ground-truth evaluator, and JSON/CSV alert exporter.
- `tests/` — Standard-library `unittest` suite (`test_geo_and_generate.py`, `test_detect.py`) and OpenSSH syslog fixture (`sample_ssh_auth.log`).

## Log Format

One space-separated event per line with UTC ISO-8601 timestamps:

```text
2026-12-12T08:14:22Z alice 198.51.100.10 success
2026-12-12T08:14:29Z bob 45.33.32.10 failure
```

## Quickstart

```bash
# 1. Generate 100,000 synthetic log lines with 33 injected attacks (15 BF, 12 IT, 6 PS)
python3 generate.py --lines 100000 --brute-force 15 --impossible-travel 12 --spray 6 --seed 42

# 2. Run detectors and evaluate against the ground-truth answer key
python3 detect.py --log data/auth.log --key data/ground_truth.json

# 3. Run the threshold sensitivity sweep
python3 detect.py --log data/auth.log --key data/ground_truth.json --sweep
# 4. Export structured alerts to JSON or CSV
python3 detect.py --log data/auth.log --alerts-out data/alerts.json --alert-format json
# 5. Run detectors on Linux OpenSSH /var/log/auth.log format
python3 detect.py --log tests/sample_ssh_auth.log --format ssh

# 6. Run the unit test suite
python3 -m unittest discover -s tests -v
```

## Benchmark Results

Measured on a 100,000-line synthetic dataset (`--seed 42`, 33 injected attacks: 15 brute-force bursts, 12 impossible-travel logins, 6 `/24` password-spray campaigns):

- **Throughput:** `~879,000 lines/sec` (`~0.114s` total parse + 3-detector evaluation time)
- **Default Thresholds (`8 fails / 60s`, `900 km/h`, `6 users & 5 IPs / 30m`):** `100.0%` Precision, `100.0%` Recall, `100.0%` F1 (`33` TP, `0` FP, `0` FN)

### Threshold Sensitivity Tradeoff

| BF Threshold | Max Speed (km/h) | TP | FP | FN | Precision | Recall | F1 |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 3 fails / 60s | 250 | 33 | 1589 | 0 | 2.0% | 100.0% | 4.0% |
| 5 fails / 60s | 500 | 33 | 73 | 0 | 31.1% | 100.0% | 47.5% |
| 8 fails / 60s | 900 | 33 | 0 | 0 | 100.0% | 100.0% | 100.0% |
| 15 fails / 60s | 1500 | 30 | 0 | 3 | 100.0% | 90.9% | 95.2% |
| 25 fails / 60s | 5000 | 20 | 0 | 13 | 100.0% | 60.6% | 75.5% |

### Observations on the Threshold Tradeoff

1. **Alert fatigue at permissive thresholds (`3 fails / 60s`, `250 km/h`):** Recall stays at `100.0%`, but precision drops to `1.7%` (`1,601` false positives) because normal 3-retry password typos and legitimate short-haul regional logins (e.g., Kuala Lumpur to Singapore, `~315 km`) cross the thresholds.
2. **Missed low-volume bursts at strict thresholds (`25 fails / 60s`, `5000 km/h`):** Precision reaches `100.0%` (`0` false positives), but recall falls to `51.9%` (`13` missed attacks) because brute-force bursts of 12–24 attempts and medium-haul impossible travel fall below the cutoff.
3. **Return-leg velocity artifacts (`8 fails / 60s`, `900 km/h`):** All `15` brute-force detections were true positives; all `8` false positives came from stateless consecutive-pair checks when a user logged back in from their home city `6–10 hours` after an intercontinental attack (`>9,000 km` away), where the return leg still implied speeds above `900 km/h`.

## Future Improvements

- Anchor impossible-travel baselines to a rolling home-location profile rather than raw consecutive login pairs so return legs after a flagged anomaly do not double-fire.
- Support real Linux `/var/log/auth.log` SSH entries via regex parsing and structured JSON/CSV alert export.
