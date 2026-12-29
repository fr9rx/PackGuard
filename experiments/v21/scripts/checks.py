import argparse
import csv
import json
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import veto

BASE = ("plain:0.3", "words4_gate-1:1.5", "commands:0.3:command_bytes:64", "begun_dense:0")


def climb(tables, harmless, malware, alarms):
    """
    Returns the limit of every check, chosen as packguard light does: it begins with the same number of allowed false alarms
    for every check, then moves numbers from one check to another, in ever smaller steps, as long as more malware is caught.
    """
    allowed = int(len(harmless) * alarms / 100 + 1e-9)
    known = {}

    def hits(c, n):
        """Returns the limit of check c when it may flag n harmless packages, and which packages of both sides that flags."""
        if (c, n) not in known:
            t = tables[c]
            good, bad = [t["H"][i] for i in harmless], [t["M"][i] for i in malware]
            limit = veto.fit(good, bad, n, t["growths"])
            flagged = lambda pairs: sum(1 << i for i, (s, d) in enumerate(pairs) if s - limit[1] * d > limit[0])
            known[c, n] = (limit, flagged(bad), flagged(good))
        return known[c, n]

    def total(share):
        """Returns how much malware and how many harmless packages all checks flag together with these numbers."""
        bad = good = 0
        for c, n in enumerate(share):
            _, b, g = hits(c, n)
            bad |= b
            good |= g
        return bad.bit_count(), good.bit_count()

    n = 0
    while n < allowed and total([n + 1] * len(tables))[1] <= allowed:
        n += 1
    share = [n] * len(tables)
    best, step = total(share), max(1, allowed // 4)
    while step:
        found = None
        for up in range(len(tables)):
            for down in [None] + [c for c in range(len(tables)) if c != up]:
                new = list(share)
                new[up] = min(new[up] + step, len(harmless))
                if down is not None:
                    new[down] = max(0, new[down] - step)
                got = total(new)
                if got[1] <= allowed and got[0] > (found[0][0] if found else best[0]):
                    found = (got, new)
        if found:
            best, share = found
        else:
            step //= 2
    return [hits(c, n)[0] for c, n in enumerate(share)]


def main():
    """
    checks.py <output of veto_trial> --try <check>... [--instead]: measures what light mode would do with one more check, or
    with one in place of the code check. A check is column:most growth[:size column:window]. The limits are chosen on one half
    of the packages and used on the other half, repeated with several random halves that are the same for every check. Prints
    how much malware is caught and how many harmless packages are flagged in the half that was not used for choosing.
    """
    parser = argparse.ArgumentParser()
    parser.add_argument("table")
    parser.add_argument("--try", dest="tried", nargs="*", default=[])
    parser.add_argument("--instead", action="store_true")
    parser.add_argument("--base", nargs="+", default=list(BASE))
    parser.add_argument("--splits", type=int, default=2)
    parser.add_argument("--at", type=float, nargs="+", default=[1.0, 2.0])
    parser.add_argument("--out")
    given = parser.parse_args()
    with open(given.table, encoding="utf-8") as f:
        rows = list(csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE))
    sides = {s: [r for r in rows if r["side"] == s] for s in "MH"}
    chance, halves = random.Random(21), []
    for _ in range(given.splits):
        half = {}
        for s in "MH":
            order = list(range(len(sides[s])))
            chance.shuffle(order)
            half[s] = (order[::2], order[1::2])
        halves += [(half, 0), (half, 1)]

    def table(check):
        """Returns the scores of one check with the growths to try, as veto.fit() takes them."""
        column, most, size, window = (check.split(":") + ["tokens", "128"])[:4] if check.count(":") < 3 else check.split(":")
        growths = [float(most) * i / 5 for i in range(6)] if float(most) else [0.0]
        return {"growths": growths, **{s: [(float(r[column]), veto.rise(int(r[size]), int(window))) for r in sides[s]] for s in "MH"}}

    base, results = [table(c) for c in given.base], []
    for name in ["nothing more"] + given.tried:
        extra = [] if name == "nothing more" else [table(c) for c in name.split("+")]
        tables = (base[1:] if given.instead and extra else base) + extra
        line = {"tried": name}
        for level in given.at:
            caught, alarms = [], []
            for half, a in halves:
                limits = climb(tables, half["H"][a], half["M"][a], level)
                for s, into in (("M", caught), ("H", alarms)):
                    rest = half[s][1 - a]
                    hits = [veto.flags([t[s][i] for i in rest], l) for t, l in zip(tables, limits)]
                    into.append(100 * sum(map(any, zip(*hits))) / len(rest))
            line["%g%%" % level] = [round(sum(caught) / len(caught), 1), round(sum(alarms) / len(alarms), 2)]
        results.append(line)
        print("%-34s" % name, "  ".join("%s: %.1f%% caught, %.2f%% alarms" % (k, *v) for k, v in line.items() if k != "tried"), flush=True)
    if given.out:
        with open(given.out, "w") as f:
            json.dump(results, f, indent=1)


if __name__ == "__main__":
    main()
