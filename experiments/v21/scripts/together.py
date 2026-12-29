import argparse
import bisect
import math
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import checks
import curves
import veto

FOUR = ("code", "words", "commands", "started")
SETS = {"four checks": FOUR, "+ maps": FOUR + ("maps",), "+ rules": FOUR + ("rules",), "+ maps + rules": FOUR + ("maps", "rules")}
LEVELS = (0.6, 1.0, 1.4, 1.8, 2.2, 2.6, 3.0)


def scores(growth, words):
    """Returns for every check a function that gives the score of a row, or None when there is nothing to judge."""
    rise = lambda r: veto.rise(int(r["tokens"]), 128)
    return {
        "code": lambda r: float(r["plain"]) - growth * rise(r) if int(r["tokens"]) else None,
        "words": lambda r: float(r["words4_gate-1"]) - words * rise(r) if float(r["words4_gate-1"]) > 0 else None,
        "commands": lambda r: float(r["commands"]) if int(r["command_bytes"]) else None,
        "started": lambda r: float(r["begun_dense"]) if r["begun_files"] != "0" else None,
        "maps": lambda r: float(r["dots"]),
        "rules": lambda r: float(r["rules"]) if float(r["rules"]) > 0 else None,
    }


def main():
    """
    together.py <table that dots.py wrote>...: compares two ways of deciding at the same real false alarms. alone: each check has
    a limit of its own, as light mode does. sum: the evidence of all checks is added up, where the evidence of a check is how rare
    its score is among harmless packages, in bits. both: half of the allowed false alarms goes to the sum and half to the
    strongest evidence of a single check. How rare a score is and every limit come from one random half, the other is judged.
    """
    parser = argparse.ArgumentParser()
    parser.add_argument("tables", nargs="+")
    parser.add_argument("--splits", type=int, default=5)
    parser.add_argument("--growth", type=float, default=0.14)
    parser.add_argument("--words", type=float, default=0.6)
    given = parser.parse_args()
    for path in given.tables:
        rows = list(curves.read(path).values())
        sides = {s: [r for r in rows if r["side"] == s] for s in "MH"}
        quiet = [int(r["command_bytes"]) == 0 and r["begun_files"] == "0" for r in sides["M"]]
        print(os.path.basename(path), len(sides["M"]), "malware,", len(sides["H"]), "harmless; caught at 1%, 1.5% and 2% false alarms, all | without install script")
        values = {c: {s: [score(r) for r in sides[s]] for s in "MH"} for c, score in scores(given.growth, given.words).items()}
        chance, points = random.Random(21), {}
        for _ in range(given.splits):
            halves = {s: chance.sample(range(len(sides[s])), len(sides[s])) for s in "MH"}
            for a in (0, 1):
                fit, rest = ({s: halves[s][i::2] for s in "MH"} for i in (a, 1 - a))
                seen = {c: sorted(v["H"][i] for i in fit["H"] if v["H"][i] is not None) for c, v in values.items()}
                n = len(fit["H"])
                rare = {c: {s: [0.0 if x is None else -math.log2((len(seen[c]) - bisect.bisect_left(seen[c], x) + 0.5) / (n + 0.5)) for x in v[s]]
                            for s in "MH"} for c, v in values.items()}
                for name, some in SETS.items():
                    total = {s: [sum(x) for x in zip(*(rare[c][s] for c in some))] for s in "MH"}
                    top = {s: [max(x) for x in zip(*(rare[c][s] for c in some))] for s in "MH"}
                    for level in LEVELS:
                        allowed = int(n * level / 100)
                        for way, first in (("sum", allowed), ("both", allowed // 2)):
                            limit = sorted((total["H"][i] for i in fit["H"]), reverse=True)[first]
                            left = sorted((top["H"][i] for i in fit["H"] if total["H"][i] <= limit), reverse=True)
                            single = math.inf if way == "sum" else left[allowed - first]
                            hit = {s: [total[s][i] > limit or top[s][i] > single for i in rest[s]] for s in "MH"}
                            silent = [h for h, i in zip(hit["M"], rest["M"]) if quiet[i]]
                            points.setdefault((name, way), {}).setdefault(level, []).append([100 * sum(x) / len(x) for x in (hit["H"], hit["M"], silent)])
        for (name, way), by_level in points.items():
            middle = [[sum(x) / len(x) for x in zip(*p)] for p in by_level.values()]
            line = [" ".join("%.1f" % curves.between([(m[0], m[k]) for m in middle], at) for at in (1.0, 1.5, 2.0)) for k in (1, 2)]
            print("  %-16s %-5s %s | %s" % (name, way, *line), flush=True)


if __name__ == "__main__":
    main()
