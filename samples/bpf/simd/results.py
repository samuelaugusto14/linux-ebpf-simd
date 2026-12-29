#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""Summarize a complete six-application run and keep per-round totals."""
import csv
from pathlib import Path
from statistics import median
import sys

apps = ["acl", "cms", "dpi", "planb", "lb", "rss"]
modes = ["scalar", "fpu", "simd"]
log = Path(sys.argv[1]).read_text()
for marker in ("DONE 6", "VLD bounds PASS", "SIMD bench scalar FPU active",
               "clocksource: Switched to clocksource tsc"):
    if marker not in log:
        raise ValueError(f"missing {marker}")
if log.count("jited_bytes=0") != 12 or any(
        word in log for word in ("FAIL", "WARNING:", "BUG:", "Oops:", "Kernel panic")):
    raise ValueError("unexpected kernel or guest status")
samples = {}
counts = set()
for line in log.splitlines():
    if not line.startswith("RUN "):
        continue
    _, app, r, mode, n, total = line.split()
    if int(r) == 0:  # warm-up
        continue
    key = app, int(r), mode
    if key in samples or int(total) <= 0:
        raise ValueError(line)
    counts.add(int(n))
    samples[key] = int(total)
n, = counts
rounds = max(key[1] for key in samples)
if rounds % 6 or len(samples) != rounds * len(apps) * len(modes):
    raise ValueError("incomplete balanced run")
with open("rounds.csv", "w", newline="") as f:
    writer = csv.writer(f, lineterminator="\n")
    writer.writerow(["app", "round", "mode", "inputs", "total_ns"])
    for key, total in samples.items():
        writer.writerow([*key, n, total])

print("app,scalar_us,fpu_us,simd_us,scalar_over_simd,fpu_over_simd,wins,rounds,min_ratio,max_ratio")
for app in apps:
    times = [[samples[app, r, m] / n / 1000 for r in range(1, rounds+1)] for m in modes]
    s, f, v = map(median, times)
    ratios = [a/b for a, b in zip(times[0], times[2])]
    wins = sum(x > 1 for x in ratios)
    print(f"{app},{s:.3f},{f:.3f},{v:.3f},{s/v:.3f},{f/v:.3f},"
          f"{wins},{rounds},{min(ratios):.3f},{max(ratios):.3f}")
