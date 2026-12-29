import argparse
import csv
import json
import math
import random

LEVELS = (0.5, 1.0, 2.0, 3.0, 5.0)


def rise(size, window):
    """Returns how many doublings above one window a package of this size is."""
    return math.log2(size / window) if size > window else 0.0


def fit(harmless, malware, most, growths):
    """
    Returns the limit (threshold, growth) of one check that flags at most `most` of the harmless packages and catches the
    most malware. Both lists hold pairs of score and doublings.
    """
    best, caught = (0.0, 0.0), -1
    for growth in growths:
        scores = sorted((s - growth * d for s, d in harmless), reverse=True)
        threshold = max(0.0, scores[most]) if most < len(scores) else 0.0
        n = sum(s - growth * d > threshold for s, d in malware)
        if n > caught:
            best, caught = (threshold, growth), n
    return best


def flags(pairs, limit):
    """Returns for every package whether its score is above the limit."""
    return [s - limit[1] * d > limit[0] for s, d in pairs]


def choose(tables, harmless, malware, alarms):
    """
    Returns the limits of all checks at which each flags the same number of harmless packages, the highest one at which
    all together flag at most `alarms` percent of them, as packguard light --limits does.
    """
    allowed = int(len(harmless) * alarms / 100 + 1e-9)

    def at(most):
        """Returns the limits when each check may flag `most` harmless packages, and how many all flag together."""
        limits = [fit([t["H"][i] for i in harmless], [t["M"][i] for i in malware], most, t["growths"]) for t in tables]
        hits = [flags([t["H"][i] for i in harmless], l) for t, l in zip(tables, limits)]
        return limits, sum(map(any, zip(*hits)))

    low, high, best = 0, allowed, at(0)[0]
    while low < high:
        middle = (low + high + 1) // 2
        limits, flagged = at(middle)
        if flagged <= allowed:
            low, best = middle, limits
        else:
            high = middle - 1
    return best


def main():
    """
    veto.py <output of veto_trial> [--out file.json]: for every way of scoring the code and the telling words, chooses the
    limits on one half of the packages and counts on the other half how much malware is caught and how much harmless code
    is flagged; repeated with several random halves, the same ones for all. Prints one line per way, best first.
    """
    parser = argparse.ArgumentParser()
    parser.add_argument("table")
    parser.add_argument("--window", type=int, default=128)
    parser.add_argument("--splits", type=int, default=8)
    parser.add_argument("--at", type=float, nargs="+", default=[2.0])
    parser.add_argument("--pairs", nargs="*", help="only these, each as code,words")
    parser.add_argument("--out")
    given = parser.parse_args()
    csv.field_size_limit(1 << 30)
    with open(given.table, encoding="utf-8") as f:
        rows = list(csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE))
    sides = {s: [r for r in rows if r["side"] == s] for s in "MH"}
    names = [c for c in rows[0] if c not in ("side", "path", "tokens", "command_bytes", "commands")]
    codes, words = [n for n in names if not n.startswith("words")], [n for n in names if n.startswith("words")]
    small, large = [0.02 * g for g in range(0, 16, 3)], [0.1 * g for g in range(0, 16, 3)]
    table = {n: {"growths": large if n.startswith("words") else small,
                 **{s: [(float(r[n]), rise(int(r["tokens"]), given.window)) for r in sides[s]] for s in "MH"}} for n in names}
    table["commands"] = {"growths": small,
                         **{s: [(float(r["commands"]), rise(int(r["command_bytes"]), 64)) for r in sides[s]] for s in "MH"}}
    print("%d malware and %d harmless packages" % (len(sides["M"]), len(sides["H"])))
    ways = [tuple(p.split(",")) for p in given.pairs] if given.pairs else (
        [(c, None) for c in codes] + [("plain", w) for w in words])
    chance = random.Random(21)
    halves = []
    for _ in range(given.splits):
        half = {}
        for s in "MH":
            order = list(range(len(sides[s])))
            chance.shuffle(order)
            half[s] = (order[::2], order[1::2])
        halves.append(half)
    results = []
    for code, word in ways:
        tables = [table[code], table["commands"]] + ([table[word]] if word and word != "none" else [])
        line = {"code": code, "words": word or "none"}
        for level in given.at:
            caught, alarms = [], []
            for half in halves:
                for a in (0, 1):
                    limits = choose(tables, half["H"][a], half["M"][a], level)
                    for s, into in (("M", caught), ("H", alarms)):
                        rest = half[s][1 - a]
                        hits = [flags([t[s][i] for i in rest], l) for t, l in zip(tables, limits)]
                        into.append(100 * sum(map(any, zip(*hits))) / len(rest))
            mean = lambda x: sum(x) / len(x)
            line["%g%%" % level] = [round(mean(caught), 1), round(mean(alarms), 2), round(
                math.sqrt(sum((x - mean(caught)) ** 2 for x in caught) / len(caught)), 1)]
        results.append(line)
    results.sort(key=lambda r: -r["%g%%" % given.at[0]][0])
    for r in results:
        print("%-12s %-18s" % (r["code"], r["words"]), "  ".join(
            "%s: %.1f%% caught, %.2f%% alarms" % (k, v[0], v[1]) for k, v in r.items() if k.endswith("%")), flush=True)
    if given.out:
        with open(given.out, "w") as f:
            json.dump(results, f, indent=1)


if __name__ == "__main__":
    main()
