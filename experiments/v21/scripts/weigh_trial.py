import argparse
import contextlib
import io
import os
import random
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import checks
import curves
import evidence
import set_points

LEVELS = (0.6, 1.0, 1.4, 1.8, 2.2, 2.6, 3.0)


def file_name(package):
    """Returns the file name of a package path."""
    return package.replace("\\", "/").rsplit("/", 1)[-1]


def caught(malware, harmless, splits):
    """Returns [(false alarms, malware caught)] in percent, limits from one random half of the packages and judged on the other."""
    chance, points = random.Random(21), {}
    sides = {"M": malware, "H": harmless}
    tables = [{"growths": [0.0], **{s: [(evidence.NOTHING if r[c] is None else r[c], 0.0) for r in rows] for s, rows in sides.items()}}
              for c in evidence.CHECKS]
    for _ in range(splits):
        halves = {s: chance.sample(range(len(sides[s])), len(sides[s])) for s in "MH"}
        for a in (0, 1):
            fit, rest = ({s: halves[s][i::2] for s in "MH"} for i in (a, 1 - a))
            for level in LEVELS:
                limits = checks.climb(tables, fit["H"], fit["M"], level)
                hits = {s: [any(t[s][i][0] > l[0] for t, l in zip(tables, limits)) for i in rest[s]] for s in "MH"}
                points.setdefault(level, []).append([100 * sum(hits[s]) / len(hits[s]) for s in "HM"])
    return [[sum(x) / len(x) for x in zip(*p)] for p in points.values()]


def main():
    """
    Compares ways of weighing the rules without a new scan. Takes the scores of all other checks from tables of scores.py and
    which rules match from answers of packguard rules --check, and prints how much malware light mode would catch at 1%, 1.5% and
    2% false alarms for every share of the false alarms that rules may spend.
    """
    parser = argparse.ArgumentParser()
    parser.add_argument("rules")
    parser.add_argument("--counted", nargs=2, required=True, metavar=("MALWARE", "HARMLESS"), help="answers on the counted packages")
    parser.add_argument("--leave-out")
    parser.add_argument("--hard", required=True)
    parser.add_argument("--check", nargs=2, required=True, metavar=("SCORES", "ANSWERS"))
    parser.add_argument("--more", nargs=2, action="append", default=[], metavar=("SCORES", "ANSWERS"), help="other malware to report on")
    parser.add_argument("--alarms", type=float, nargs="+", default=[0, 0.6, 0.8, 1.0, 1.3])
    parser.add_argument("--worth", type=float, nargs="+", default=[0.7])
    parser.add_argument("--splits", type=int, default=2)
    args = parser.parse_args()
    left_out, hard = set_points.read_paths(args.leave_out), set_points.read_paths(args.hard)
    malware, harmless = (set_points.read_tried(path, left_out) for path in args.counted)
    with open(args.rules, encoding="utf-8") as f:
        blocks = {re.search(r"rule (\w+)", b).group(1): b for b in re.findall(r"^rule \w+\n\{\n.*?^\}\n", f.read(), re.M | re.S)}
    sets = []
    for scores, answers in [args.check] + args.more:
        sets.append((evidence.read(scores), {file_name(r[0]): r for r in set_points.read_tried(answers, set())}))
    with contextlib.redirect_stdout(io.StringIO()):
        plain = set_points.choose(blocks, malware, harmless)
    for alarms in args.alarms:
        for worth in args.worth[:1] if alarms == 0 else args.worth:
            with contextlib.redirect_stdout(io.StringIO()) as said:
                chosen = set_points.spend(plain, malware, harmless, hard, alarms, worth) if alarms else plain
            wrong = sum(bool(set_points.flags(r, chosen)) for r in harmless)
            line = "rules may flag %.1f%% at %.1f: %3d rules, %.2f%% of counted harmless" % (alarms, worth, len(chosen), 100 * wrong / len(harmless))
            judged = []
            for table, tried in sets:
                judged.append({side: [{**row, "rules": 1.0 if name in tried and set_points.flags(tried[name], chosen) else None} for name, row in rows]
                               for side, rows in table.items()})
            checked = judged[0]["H"]
            line += ", %.2f%% of check" % (100 * sum(r["rules"] is not None for r in checked) / len(checked))
            for one in judged:
                points = caught(one["M"], checked, args.splits)
                line += " | " + " ".join("%.1f" % curves.between(points, at) for at in (1.0, 1.5, 2.0))
            print(line, flush=True)
            if alarms == max(args.alarms):
                print(said.getvalue(), end="")


if __name__ == "__main__":
    main()
