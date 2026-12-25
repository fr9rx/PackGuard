import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "experiments", "v18", "scripts"))

import compare

ok = True


def check(cond, msg):
    """Prints PASS or FAIL for one condition and records a failure."""
    global ok
    print(("PASS " if cond else "FAIL ") + msg)
    ok &= bool(cond)


def slow_catch(targets, benign, weight):
    """Returns what weighted_catch() should, by writing every drawn package out as often as it was drawn."""
    drawn = [s for s, g in benign for _ in range(weight[g])]
    limit = compare.limit_for(drawn)
    return sum(1 for s, g in targets for _ in range(weight[g]) if s > limit)


def rows_of(scores, setting):
    """Returns rows as count_score writes them for one setting, with every other setting at 0."""
    names = ["o%d_w%d" % s[1:] for s in compare.SETTINGS["rules"] if s[0] == 256]
    return {i: {n: str(s if n == "o%d_w%d" % setting[1:] else 0.0) for n in names} for i, s in scores.items()}


def main():
    """Checks the limits, the choice of a setting and the resampling of compare.py on made-up scores."""
    rng = random.Random(3)
    check(compare.limit_for(range(1, 1001)) == 994, "6 of 1,000 benign packages are above the limit")
    check(compare.limit_for(range(1, 100)) == 99, "with fewer than 167 packages none may be flagged")
    check(compare.limit_for([-3.0, -2.0], 0.0) == 0.0, "a limit is not set below its floor")
    same = True
    for _ in range(200):
        groups = list(range(40))
        benign = sorted(((rng.choice([rng.random(), 0.5]), rng.choice(groups)) for _ in range(400)), reverse=True)
        targets = [(rng.random() * 1.5, rng.choice(groups)) for _ in range(50)]
        weight = compare.collections.Counter(rng.choices(groups, k=40))
        same &= compare.weighted_catch(targets, benign, weight) == slow_catch(targets, benign, weight)
    check(same, "weighted_catch() equals writing every drawn package out")

    better = [(range(300), [([(2.0, g) for g in range(50)], [(1.0, g) for g in range(50, 300)]),
                            ([(0.5, g) for g in range(50)], [(1.0, g) for g in range(50, 300)])])]
    low, high = compare.interval(better)
    check(30 < low < 50 < high < 70, "the interval of a sure gain of 50 lies around 50")
    alike = [(range(300), [better[0][1][0]] * 2)]
    check(compare.interval(alike) == [0, 0], "two equal variants differ by nothing")

    benign, targets = range(1000), range(1000, 1020)
    flat = {i: 0.0 for i in (*benign, *targets)}
    good = {**{i: 0.1 for i in benign}, **{i: 0.9 for i in targets}}
    rows = {256: rows_of(flat, (256, 1, 64)), 1024: rows_of(good, (1024, 2, 256)), 4096: rows_of(good, (4096, 1, 64))}
    setting, limit, caught, every = compare.choose("rules", rows, targets, benign)
    check(setting == (1024, 2, 256) and caught == 20 and limit == 0.1, "among equal settings the one with fewer rules is chosen")
    check(len(every) == 27 and every["4096 rules, order 1, window 64"]["caught"] == 20, "every setting's result is kept")
    print("ALL PASS" if ok else "SOME FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
