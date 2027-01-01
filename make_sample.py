"""
Write a made-up CSV with the same columns as UNSW-NB15_GT.csv, for testing.

The rows are random, so the counts say nothing about real traffic. The expected
counts are printed so the program's answer can be checked.

Usage: python3 make_sample.py sample.csv 200000
"""
import collections
import random
import sys

path, rows = sys.argv[1], int(sys.argv[2])
rng = random.Random(15)
CATEGORIES = ["Backdoor", "DoS", "Reconnaissance", "Exploits", "Fuzzers", "Generic"]
counts = collections.Counter()
with open(path, "w", newline="\n") as f:
    f.write("Start time,Last time,Attack category,Attack subcategory,Protocol,Source IP,"
            "Source Port,Destination IP,Destination Port,Attack Name,Attack Reference,.\n")
    for i in range(rows):
        cat = rng.choices(CATEGORIES, [2, 10, 8, 30, 20, 30])[0]
        counts[cat] += 1
        f.write(f"{1421927414 + i},{1421927416 + i},{cat},Sample,tcp,175.45.176.{rng.randrange(4)},"
                f"{rng.randrange(1024, 65535)},149.171.126.{rng.randrange(10, 20)},80,"
                f"\"Sample, row {i}\",-,.\n")
print("\n".join(f"{c}: {counts[c]}" for c in CATEGORIES[:3]))
