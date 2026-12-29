import argparse
import bisect
import csv
import heapq
import math
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import checks
import curves

CHECKS = ("code", "words", "commands", "started", "maps", "rules")
LEVELS = (0.6, 1.0, 1.4, 1.8, 2.2, 2.6, 3.0)
NOTHING = -1e6


def read(path):
    """Returns the rows of a table of scores.py by side: a list of (package, {check: score or None})."""
    sides = {"M": [], "H": []}
    with open(path, encoding="utf-8") as f:
        for r in csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE):
            row = {c: float(r[c]) if r[c] else None for c in CHECKS[:5]}
            row["rules"] = float(r["points"]) + 10 * int(r["strong"]) or None
            sides[r["side"]].append((r["package"], row))
    return sides


def bits(seen, count, x):
    """Returns how rare a score of at least x is among count harmless packages, whose sorted scores are seen, in bits."""
    return 0.0 if x is None else -math.log2((len(seen) - bisect.bisect_left(seen, x) + 0.5) / (count + 0.5))


WAYS = {
    "sum": sum,
    "two best": lambda x: sum(heapq.nlargest(2, x)),
    "three best": lambda x: sum(heapq.nlargest(3, x)),
    "best + half": lambda x: sum(b / 2 ** i for i, b in enumerate(sorted(x, reverse=True))),
}


def main():
    """
    evidence.py <table of the harmless packages> <table with malware>...: compares ways to decide from the scores of all checks at
    the same real false alarms. alone: a limit for each check, as light mode does. The others turn each score into evidence, which
    is how rare it is among harmless packages in bits, and put one limit on what they make of the evidence of all checks: the
    sum, the sum of the best two or three, or the best one, half of the next, a quarter of the one after that and so on. Rarity
    and limits come from one random half of the packages, the other half is judged.
    """
    parser = argparse.ArgumentParser()
    parser.add_argument("harmless")
    parser.add_argument("malware", nargs="+")
    parser.add_argument("--splits", type=int, default=5)
    parser.add_argument("--maps", nargs=2, metavar=("TABLE", "COLUMN"), help="take the score of the maps from this table instead")
    given = parser.parse_args()
    other = {}
    if given.maps:
        with open(given.maps[0], encoding="utf-8") as f:
            other = {(r["side"], r["package"]): float(r[given.maps[1]]) for r in csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE)}

    def rows_of(path, side):
        """Returns the scores of the packages of one side, with those of the maps from the other table when there is one."""
        return [{**row, "maps": other.get((side, name), row["maps"])} for name, row in read(path)[side]]

    harmless = rows_of(given.harmless, "H")
    for path in given.malware:
        malware = rows_of(path, "M")
        sides = {"M": malware, "H": harmless}
        quiet = [r["commands"] is None for r in malware]
        print(os.path.basename(path), len(malware), "malware,", len(harmless), "harmless; at 1%, 1.5% and 2% false alarms, all | without install command")
        chance, points = random.Random(21), {}
        tables = [{"growths": [0.0], **{s: [(NOTHING if r[c] is None else r[c], 0.0) for r in rows] for s, rows in sides.items()}} for c in CHECKS]
        for _ in range(given.splits):
            halves = {s: chance.sample(range(len(sides[s])), len(sides[s])) for s in "MH"}
            for a in (0, 1):
                fit, rest = ({s: halves[s][i::2] for s in "MH"} for i in (a, 1 - a))
                n = len(fit["H"])
                seen = {c: sorted(harmless[i][c] for i in fit["H"] if harmless[i][c] is not None) for c in CHECKS}
                rare = {s: [[bits(seen[c], n, r[c]) for c in CHECKS] for r in rows] for s, rows in sides.items()}
                for level in LEVELS:
                    limits = checks.climb(tables, fit["H"], fit["M"], level)
                    hits = {"alone": {s: [any(t[s][i][0] > l[0] for t, l in zip(tables, limits)) for i in rest[s]] for s in "MH"}}
                    for way, join in WAYS.items():
                        limit = sorted((join(rare["H"][i]) for i in fit["H"]), reverse=True)[int(n * level / 100)]
                        hits[way] = {s: [join(rare[s][i]) > limit for i in rest[s]] for s in "MH"}
                    for way, hit in hits.items():
                        silent = [h for h, i in zip(hit["M"], rest["M"]) if quiet[i]]
                        points.setdefault(way, {}).setdefault(level, []).append([100 * sum(x) / len(x) for x in (hit["H"], hit["M"], silent)])
        for way, by_level in points.items():
            middle = [[sum(x) / len(x) for x in zip(*p)] for p in by_level.values()]
            print("  %-12s %s" % (way, " | ".join(" ".join("%.1f" % curves.between([(m[0], m[k]) for m in middle], at) for at in (1.0, 1.5, 2.0)) for k in (1, 2))), flush=True)


if __name__ == "__main__":
    main()
