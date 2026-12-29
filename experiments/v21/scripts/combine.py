import argparse
import bisect
import csv
import json
import math
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import veto

SETS = {
    "four checks": ["code", "words", "commands", "started"],
    "+ package.json": ["code", "words", "commands", "started", "manifest"],
    "+ short code": ["code", "short", "words", "commands", "started"],
    "+ both": ["code", "short", "words", "commands", "started", "manifest"],
}


def main():
    """
    combine.py <table of manifests.py>: adds up the evidence of the checks instead of asking one of them to be sure. The
    evidence of a check is how rare its score is among harmless packages, in bits: a score that one in 100 reaches gives 6.6
    bits, and a check with nothing to judge gives none. There are no weights. How rare a score is and the limit of the sum are
    taken from the harmless packages of one half, and the other half is judged with them. Prints for every set of checks how
    much malware is caught and how many harmless packages are flagged, for the sum alone and for the sum next to the highest
    evidence of a single check, where half of the allowed false alarms goes to each.
    """
    parser = argparse.ArgumentParser()
    parser.add_argument("table")
    parser.add_argument("--splits", type=int, default=10)
    parser.add_argument("--growth", type=float, default=0.14)
    parser.add_argument("--manifest", default="manifest_mean_plain")
    parser.add_argument("--at", type=float, nargs="+", default=[0.5, 1.0, 2.0])
    parser.add_argument("--out")
    given = parser.parse_args()
    with open(given.table, encoding="utf-8") as f:
        rows = list(csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE))
    sides = {s: [r for r in rows if r["side"] == s] for s in "MH"}
    rise = lambda r: veto.rise(int(r["tokens"]), 128)
    scores = {
        "code": lambda r: float(r["plain"]) - given.growth * rise(r),
        "short": lambda r: float(r["window64"]) - 1.6 * given.growth * rise(r),
        "words": lambda r: float(r["words4_gate-1"]) - 0.6 * rise(r) if float(r["words4_gate-1"]) > 0 else None,
        "commands": lambda r: float(r["commands"]) if int(r["command_bytes"]) else None,
        "started": lambda r: float(r["begun_dense"]) if r["begun_files"] != "0" else None,
        "manifest": lambda r: float(r[given.manifest]),
    }
    values = {c: {s: [score(r) for r in sides[s]] for s in "MH"} for c, score in scores.items()}
    chance, results = random.Random(21), {}
    for _ in range(given.splits):
        half = {}
        for s in "MH":
            order = list(range(len(sides[s])))
            chance.shuffle(order)
            half[s] = (order[::2], order[1::2])
        for a in (0, 1):
            harmless = half["H"][a]
            sorted_scores = {c: sorted(v["H"][i] for i in harmless if v["H"][i] is not None) for c, v in values.items()}

            def bits(c, s, i):
                """Returns the evidence of check c for package i of side s, at most about one more bit than the rarest seen."""
                v, seen = values[c][s][i], sorted_scores[c]
                if v is None:
                    return 0.0
                return -math.log2((len(seen) - bisect.bisect_left(seen, v) + 0.5) / (len(harmless) + 0.5))

            for name, checks in SETS.items():
                pairs = {(s, i): [bits(c, s, i) for c in checks] for s in "MH" for part in half[s] for i in part}
                sums = {k: (sum(v), max(v)) for k, v in pairs.items()}
                for level in given.at:
                    for way in ("sum", "sum and one"):
                        allowed = int(len(harmless) * level / 100 + 1e-9)
                        first = allowed if way == "sum" else allowed // 2
                        limit = sorted((sums["H", i][0] for i in harmless), reverse=True)[first]
                        rest = sorted((sums["H", i][1] for i in harmless if sums["H", i][0] <= limit), reverse=True)
                        single = math.inf if way == "sum" else rest[allowed - first]
                        flags = lambda s: [sums[s, i][0] > limit or sums[s, i][1] > single for i in half[s][1 - a]]
                        entry = results.setdefault((name, way, level), ([], []))
                        for s, into in zip("MH", entry):
                            hits = flags(s)
                            into.append(100 * sum(hits) / len(hits))
    lines = {}
    for (name, way, level), (caught, alarms) in results.items():
        lines.setdefault((name, way), []).append("%g%%: %.1f%% caught, %.2f%% alarms" % (level, sum(caught) / len(caught), sum(alarms) / len(alarms)))
    for (name, way), parts in lines.items():
        print("%-16s %-12s" % (name, way), "  ".join(parts))
    if given.out:
        with open(given.out, "w") as f:
            json.dump({" | ".join(map(str, k)): [sum(v) / len(v) for v in pair] for k, pair in results.items()}, f, indent=1)


if __name__ == "__main__":
    main()
