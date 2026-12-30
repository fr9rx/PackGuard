import argparse
import csv
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import checks
import veto

LEVELS = (0.5, 0.8, 1.2, 1.6, 2.0, 2.5, 3.0)


def read(path):
    """Returns the rows of an output of veto_trial by package path."""
    with open(path, encoding="utf-8") as f:
        return {r["path"]: r for r in csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE)}


def table(sides, check):
    """Returns the scores of one check, named as for checks.py, with the growths to try."""
    column, most, size, window = (check.split(":") + ["tokens", "128"])[:4] if check.count(":") < 3 else check.split(":")
    growths = [float(most) * i / 5 for i in range(6)] if float(most) else [0.0]
    return {"growths": growths, **{s: [(float(r[column]), veto.rise(int(r[size]), int(window))) for r in rows] for s, rows in sides.items()}}


def between(points, at):
    """Returns the share caught at a real false-alarm rate, on the line between the two measured points around it."""
    points = sorted(points)
    for (x0, y0), (x1, y1) in zip(points, points[1:]):
        if x0 <= at <= x1:
            return y0 + (y1 - y0) * (at - x0) / (x1 - x0) if x1 > x0 else max(y0, y1)
    return float("nan")


def main():
    """
    curves.py <output of veto_trial>...: compares pairs of model files on the same check packages at the same real false
    alarms. The limits are chosen on one random half of the packages and used on the other, for several allowed levels and many
    random halves, which are the same for every table. Prints the share of malware caught where 1, 1.5, 2 and 2.5% of the
    harmless packages that had no part in choosing are flagged, and how far that moves from one half to another.
    """
    parser = argparse.ArgumentParser()
    parser.add_argument("tables", nargs="+")
    parser.add_argument("--splits", type=int, default=10)
    parser.add_argument("--at", type=float, nargs="+", default=[1.0, 1.5, 2.0, 2.5])
    given = parser.parse_args()
    read_in = [read(path) for path in given.tables]
    paths = sorted(set.intersection(*(set(rows) for rows in read_in)))
    order = {s: [p for p in paths if read_in[0][p]["side"] == s] for s in "MH"}
    print(len(order["M"]), "malware and", len(order["H"]), "harmless packages")
    for path, rows in zip(given.tables, read_in):
        tables = [table({s: [rows[p] for p in order[s]] for s in "MH"}, check) for check in checks.BASE]
        chance, levels = random.Random(21), {level: [] for level in LEVELS}
        for _ in range(given.splits):
            halves = {s: chance.sample(range(len(order[s])), len(order[s])) for s in "MH"}
            halves = {s: (x[::2], x[1::2]) for s, x in halves.items()}
            for a in (0, 1):
                for level in LEVELS:
                    limits = checks.climb(tables, halves["H"][a], halves["M"][a], level)
                    share = {}
                    for s in "MH":
                        rest = halves[s][1 - a]
                        hits = [veto.flags([t[s][i] for i in rest], limit) for t, limit in zip(tables, limits)]
                        share[s] = 100 * sum(map(any, zip(*hits))) / len(rest)
                    levels[level].append((share["H"], share["M"]))
        middle = [tuple(sum(x[i] for x in got) / len(got) for i in (0, 1)) for got in levels.values()]
        print("%-22s" % os.path.basename(path), "  ".join("%.1f%% at %g%%" % (between(middle, at), at) for at in given.at), flush=True)


if __name__ == "__main__":
    main()
