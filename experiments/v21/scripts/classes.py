import argparse
import csv
import json
import math
import random

NEVER = -1e5
NONE = -1e6


def rise(size, window):
    """Returns how many doublings above one window a package of this size is."""
    return math.log2(size / window) if size > window else 0.0


def greedy(checks, allowed):
    """
    Returns a limit per check, chosen so that all together flag at most `allowed` harmless packages and catch as much malware
    as a greedy search finds: again and again it lowers the limit that catches the most new malware per new false alarm.
    A check is a pair of score lists, malware and harmless. Only packages with a score above a limit are flagged.
    """
    state = []
    for bad, good in checks:
        order = [math.inf] + sorted({g for g in good if g > NEVER}, reverse=True) + [NEVER]
        state.append({"bad": sorted(((s, i) for i, s in enumerate(bad) if s > NEVER), reverse=True),
                      "good": sorted(((s, i) for i, s in enumerate(good) if s > NEVER), reverse=True),
                      "order": order, "at": 0, "b": 0, "g": 0})
    caught, alarms = set(), set()

    def ahead(c, steps):
        """Returns how far check c gets when its limit is lowered by steps places, and which packages are newly flagged."""
        limit = c["order"][c["at"] + steps]
        b, g, new_bad, new_good = c["b"], c["g"], set(), set()
        while b < len(c["bad"]) and c["bad"][b][0] > limit:
            new_bad.add(c["bad"][b][1])
            b += 1
        while g < len(c["good"]) and c["good"][g][0] > limit:
            new_good.add(c["good"][g][1])
            g += 1
        return b, g, new_bad - caught, new_good - alarms

    while True:
        best = None
        for c in state:
            for steps in range(1, min(16, len(c["order"]) - c["at"])):
                b, g, bad, good = ahead(c, steps)
                if len(alarms) + len(good) > allowed:
                    break
                value = len(bad) / max(len(good), 0.5)
                if bad and (best is None or value > best[0]):
                    best = (value, c, steps, b, g, bad, good)
        if best is None:
            return [c["order"][c["at"]] for c in state]
        _, c, steps, c["b"], c["g"], bad, good = best
        c["at"] += steps
        caught |= bad
        alarms |= good


def main():
    """
    classes.py <output of veto_trial>: compares sets of checks for a package. The first is what light mode does: one limit for
    each check, whatever the package. The others give packages that start something at install their own limits, and look at
    the code that is started. Limits are chosen on one half of the packages and used on the other half, repeated with several
    random halves. Prints how much malware is caught and how many harmless packages are flagged in the half that was not used
    for choosing, all together and among the packages that start something at install.
    """
    parser = argparse.ArgumentParser()
    parser.add_argument("table")
    parser.add_argument("--splits", type=int, default=5)
    parser.add_argument("--at", type=float, nargs="+", default=[0.5, 1.0, 2.0])
    parser.add_argument("--codes", nargs="+", default=["plain", "relative"])
    parser.add_argument("--word", default="words4_gate-1")
    parser.add_argument("--growth", type=float, default=0.1)
    parser.add_argument("--sets", nargs="+")
    parser.add_argument("--out")
    given = parser.parse_args()
    with open(given.table, encoding="utf-8") as f:
        rows = list(csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE))
    sides = {s: [r for r in rows if r["side"] == s] for s in "MH"}
    runs = {s: [r["runs"] == "1" for r in sides[s]] for s in "MH"}
    print("start something at install: %d of %d malware, %d of %d harmless" % (
        sum(runs["M"]), len(runs["M"]), sum(runs["H"]), len(runs["H"])))
    chance, halves = random.Random(21), []
    for _ in range(given.splits):
        half = {}
        for s in "MH":
            order = list(range(len(sides[s])))
            chance.shuffle(order)
            half[s] = (order[::2], order[1::2])
        halves += [(half, 0), (half, 1)]

    def scores(column, growth=0.0, wanted=None, size="tokens", window=128):
        """Returns the scores of a column less the rise for size, only for packages that start something when wanted says so."""
        return {s: [float(r[column]) - growth * rise(int(r[size]), window) if wanted is None or runs[s][i] == wanted else NONE
                    for i, r in enumerate(sides[s])] for s in "MH"}

    def switch(column):
        """Returns 1 for packages where a yes-or-no column says yes, and no score for others."""
        return {s: [1.0 if r[column] not in ("0", "") else NONE for r in sides[s]] for s in "MH"}

    results = []
    for code in given.codes:
        now = [scores(code, given.growth), scores(given.word, given.growth * 5), scores("commands", given.growth, None, "command_bytes", 64)]
        quiet = [scores(code, given.growth, False), scores(given.word, given.growth * 5, False)]
        loud = [scores(code, given.growth, True), scores(given.word, given.growth * 5, True), now[2]]
        begun = [scores("begun_plain"), scores("begun_dense"), scores("begun_words")]
        sets = {"as now": now, "own limits": quiet + loud, "started code": quiet + loud + begun,
                "started code only": quiet + [now[2]] + begun, "with old rule": quiet + loud + begun + [switch("rule")],
                "with all started": quiet + loud + begun + [switch("rule"), switch("runs")],
                "any start flags": quiet + [switch("runs")],
                "general and started": now + begun, "without plain": now + begun[1:], "without dense": now + begun[::2],
                "without words": now + begun[:2], "only dense": now + begun[1:2], "only commands": now,
                "general and all": now + begun + loud[:2]}
        for name, checks in sets.items():
            if given.sets and name not in given.sets:
                continue
            line = {"code": code, "checks": name}
            for level in given.at:
                caught, alarms, inside = [], [], []
                for half, a in halves:
                    pick = lambda c, s, which: [c[s][i] for i in half[s][which]]
                    limits = greedy([(pick(c, "M", a), pick(c, "H", a)) for c in checks], int(len(half["H"][a]) * level / 100))
                    hits = {s: [any(x > l for x, l in zip(row, limits)) for row in zip(*(pick(c, s, 1 - a) for c in checks))]
                            for s in "MH"}
                    caught.append(100 * sum(hits["M"]) / len(hits["M"]))
                    alarms.append(100 * sum(hits["H"]) / len(hits["H"]))
                    started = [h for h, i in zip(hits["H"], half["H"][1 - a]) if runs["H"][i]]
                    inside.append(100 * sum(started) / max(1, len(started)))
                mean = lambda x: sum(x) / len(x)
                line["%g%%" % level] = [round(mean(caught), 1), round(mean(alarms), 2), round(mean(inside))]
            results.append(line)
            print("%-9s %-18s" % (code, name), "  ".join(
                "%s: %.1f%% caught, %.2f%% alarms (%d%% of starters)" % (k, *v) for k, v in line.items() if k.endswith("%")), flush=True)
    if given.out:
        with open(given.out, "w") as f:
            json.dump(results, f, indent=1)


if __name__ == "__main__":
    main()
