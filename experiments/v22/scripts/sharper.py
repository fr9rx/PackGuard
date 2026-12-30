import argparse
import contextlib
import glob
import hashlib
import io
import json
import os
import random
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "v21", "scripts"))
import checks
import curves
import evidence
import set_points
import weigh_trial

RAISE = 1000.0
LEVELS = (0.6, 1.0, 1.4, 1.8, 2.2, 2.6, 3.0)


def read_answers(folder, part, left_out):
    """Returns the rows of set_points.read_tried() from the finished answers whose name starts with part."""
    return [row for path in sorted(glob.glob(os.path.join(folder, part + "*.jsonl"))) for row in set_points.read_tried(path, left_out)]


def read_blocks(path):
    """Returns {name: text} of the rules in a file."""
    with open(path, encoding="utf-8") as f:
        return {re.search(r"rule (\w+)", b).group(1): b for b in re.findall(r"^rule \w+\n\{\n.*?^\}\n", f.read(), re.M | re.S)}


def read_weighed(path, rules):
    """Returns the rules of a file that set_points.py wrote as [(name, own rule, points or None, bound)]."""
    chosen = []
    for name, block in read_blocks(path).items():
        points = re.search(r"^ *points = (\d+)", block, re.M)
        own = name if name in rules else name.removesuffix("_alone")
        bound = re.search(r"condition:\n +actions < (\d+) and \(\n", block) if own != name else None
        chosen.append((name, own, int(points.group(1)) if points else None, int(bound.group(1)) if bound else set_points.BOUNDS[0]))
    return chosen


def is_first_half(row):
    """Returns whether a package belongs to the half that rules are chosen on. All versions of a name are in the same half."""
    return hashlib.sha256(row[1].encode("utf-8", "replace")).digest()[0] % 2 == 0


def raised(row):
    """
    Returns the scores of a package far above zero. They say how far a score lies over the limit it had in that scan, and
    veto.fit() never chooses a limit below zero, so without this no check could get a looser limit than it had.
    """
    return {check: None if score is None else score + RAISE for check, score in row.items()}


def whole_mode(harmless, malware, others, splits):
    """
    Returns {level: [percent of harmless packages flagged, percent of malware caught, percent of the other malware caught]} for
    light mode as it works: what the rules flag is always flagged, and the other checks share the false alarms that are left.
    Their limits come from one random half of the packages and are judged on the other half, and on all of the other malware.
    Every row is (flagged by rules, scores of the other checks).
    """
    chance, found = random.Random(21), {}
    tables = [{"growths": [0.0], **{side: [(evidence.NOTHING if s[c] is None else s[c], 0.0) for _, s in rows]
                                    for side, rows in (("H", harmless), ("M", malware), ("O", others))}} for c in evidence.CHECKS[:5]]
    for _ in range(splits):
        halves = {side: chance.sample(range(len(rows)), len(rows)) for side, rows in (("H", harmless), ("M", malware))}
        for a in (0, 1):
            fit = {side: halves[side][a::2] for side in halves}
            left = {"H": [i for i in fit["H"] if not harmless[i][0]], "M": [i for i in fit["M"] if not malware[i][0]]}
            for level in LEVELS:
                room = max(0, int(len(fit["H"]) * level / 100) - (len(fit["H"]) - len(left["H"])))
                limits = checks.climb(tables, left["H"], left["M"], 100 * room / len(left["H"]))
                hits = lambda side, rows, which: 100 * sum(rows[i][0] or any(t[side][i][0] > l[0] for t, l in zip(tables, limits)) for i in which) / len(which)
                found.setdefault(level, []).append((hits("H", harmless, halves["H"][1 - a::2]), hits("M", malware, halves["M"][1 - a::2]),
                                                    hits("O", others, range(len(others)))))
    return {level: [sum(x) / len(x) for x in zip(*rows)] for level, rows in found.items()}


def share(rows, every, chosen):
    """Returns how many rows the rules flag, and the percent that this is of every package."""
    count = sum(bool(set_points.flags(r, chosen)) for r in rows)
    return count, 100 * count / every if every else 0.0


def spend(plain, malware, harmless, every, budget, worth, least):
    """
    Starts without any strong rule and adds the one that catches the most names per harmless package that it adds, as long as
    it brings at least worth names for each of those, at least least names, and the rules flag at most budget percent of every
    harmless package. A rule that is added again for larger packages stays only once, with the higher bound. Weak rules keep
    their points from plain. Returns the list of rules as set_points.choose() does.
    """
    weak = {c[1]: c for c in plain if c[2] is not None}
    chosen, room = [], every * budget / 100
    left_m, left_h, spent = list(malware), list(harmless), 0
    while True:
        names, wrong = {}, {}
        for _, name, actions, matched in left_m:
            for own in matched:
                for bound in set_points.BOUNDS:
                    if actions < bound:
                        names.setdefault((own, bound), set()).add(name)
        for _, _, actions, matched in left_h:
            for own in matched:
                for bound in set_points.BOUNDS:
                    if actions < bound:
                        wrong[own, bound] = wrong.get((own, bound), 0) + 1
        best = None
        for (own, bound), owners in names.items():
            gain, cost = len(owners), wrong.get((own, bound), 0)
            if gain >= least and gain >= worth * cost and spent + cost <= room:
                best = max(best or (0,), (gain / (cost + 1), gain, bound, own, cost))
        if best is None:
            break
        _, _, bound, own, cost = best
        chosen.append((own if bound == set_points.BOUNDS[0] else own + "_alone", own, None, bound))
        spent += cost
        left_m = [r for r in left_m if not set_points.flags(r, chosen[-1:])]
        left_h = [r for r in left_h if not set_points.flags(r, chosen[-1:])]
    widest = {}
    for c in chosen:
        if c[1] not in widest or c[3] > widest[c[1]][3]:
            widest[c[1]] = c
    chosen = list(widest.values())
    strong = {c[1] for c in chosen if c[3] == set_points.BOUNDS[0]}
    return chosen + [c for own, c in weak.items() if own not in strong]


def costs(chosen, hard, harmless, every, most):
    """Prints the rules that flag the most harmless packages on their own, with the hard malware names that only they find."""
    alone_h, alone_m, all_h = {}, {}, {}
    for rows, into in ((harmless, alone_h), (hard, alone_m)):
        for row in rows:
            found = set_points.flags(row, chosen)
            if into is alone_h:
                for name in found:
                    all_h[name] = all_h.get(name, 0) + 1
            if len(found) == 1:
                into.setdefault(found[0], set()).add(row[1])
    print("%-36s %9s %9s %11s" % ("strong rule", "harmless", "only it", "hard names"))
    for name, count in sorted(all_h.items(), key=lambda x: -len(alone_h.get(x[0], ())))[:most]:
        print("%-36s %9d %9d %11d" % (name, count, len(alone_h.get(name, ())), len(alone_m.get(name, ()))))
    print("(of %d harmless packages)" % every)


def main():
    """
    Looks for fewer and sharper rules. Judges the rules as they were weighed before, then sets that were chosen on one half of
    all counted harmless packages, on the other half, on the check set and on newer malware, alone and together with the other
    checks of light mode. For the whole mode, limits come from one random half of the check set and are judged on the other.
    With --write it chooses one set on all counted harmless packages and writes it as rules for packguard.
    """
    parser = argparse.ArgumentParser()
    parser.add_argument("rules")
    parser.add_argument("answers", help="folder of try_all.sh")
    parser.add_argument("weighed", help="the rules as they were weighed before")
    parser.add_argument("--leave-out")
    parser.add_argument("--hard", required=True)
    parser.add_argument("--check", required=True, help="table of scores.py for the check set")
    parser.add_argument("--late", required=True, help="table of scores.py for the newest malware, only reported")
    parser.add_argument("--budget", type=float, nargs="+", default=[0.2, 0.4, 0.6, 0.8])
    parser.add_argument("--worth", type=float, nargs="+", default=[1.0, 3.0])
    parser.add_argument("--least", type=int, default=3)
    parser.add_argument("--gain", choices=("all", "hard"), default="all", help="count the names of all malware or only of the malware that the maps miss")
    parser.add_argument("--write", help="choose on all harmless packages with the first budget and worth, strong rules only, and write them here")
    parser.add_argument("--splits", type=int, default=2)
    parser.add_argument("--costs", type=int, default=30)
    args = parser.parse_args()
    left_out = set_points.read_paths(args.leave_out)
    hard_paths, blocks = set_points.read_paths(args.hard), read_blocks(args.rules)
    malware = read_answers(args.answers, "1_malware", left_out)
    sides = {"seen": read_answers(args.answers, "3_seen", left_out), "fresh": read_answers(args.answers, "2_fresh", left_out)}
    every = {k: len(v) for k, v in sides.items()}
    first = [r for v in sides.values() for r in v if is_first_half(r)]
    count_first, count_second = len(first), sum(every.values()) - len(first)
    second = [r for v in sides.values() for r in v if not is_first_half(r) and r[3]]
    hard = [r for r in malware if r[0] in hard_paths]
    scores = {k: {side: [(raised(row), name) for name, row in rows] for side, rows in evidence.read(path).items()}
              for k, path in (("check", args.check), ("late", args.late))}
    tried = {k: {weigh_trial.file_name(r[0]): r for r in read_answers(args.answers, "0_" + k, set())} for k in scores}
    print("%d malware (%d hard), %d harmless to choose on, %d to judge on" % (len(malware), len(hard), count_first, count_second))

    def judge(what, chosen):
        """Prints one line about a set of rules."""
        line = "%-28s %3d strong %3d weak | malware %5.1f%% hard %5.1f%%" % (
            what, sum(c[2] is None for c in chosen), sum(c[2] is not None for c in chosen),
            share(malware, len(malware), chosen)[1], share(hard, len(hard), chosen)[1])
        line += " | harmless not chosen on %.2f%%" % share(second, count_second, chosen)[1]
        now = {k: {side: [(name in tried[k] and bool(set_points.flags(tried[k][name], chosen)), row) for row, name in rows]
                   for side, rows in table.items()} for k, table in scores.items()}
        checked = now["check"]["H"]
        line += ", check %.2f%%" % (100 * sum(r[0] for r in checked) / len(checked))
        points = whole_mode(checked, now["check"]["M"], now["late"]["M"], args.splits).values()
        for column, k in enumerate(("check", "late"), 1):
            line += " | %s %s" % (k, " ".join("%.1f" % curves.between([(p[0], p[column]) for p in points], at) for at in (1.0, 1.5, 2.0, 2.5)))
        print(line, flush=True)

    if args.write:
        both = [r for v in sides.values() for r in v]
        chosen = spend([], hard if args.gain == "hard" else malware, [r for r in both if r[3]], len(both), args.budget[0], args.worth[0], args.least)
        judge("written, chosen on all", chosen)
        print("they flag %d of %d harmless packages (%.2f%%)" % (share(both, len(both), chosen)[0], len(both), share(both, len(both), chosen)[1]))
        with open(args.write, "w", encoding="utf-8", newline="\n") as f:
            f.write("\n".join(set_points.write_rule(blocks[own], name, points, bound) for name, own, points, bound in chosen))
        return
    before = read_weighed(args.weighed, blocks)
    for k, rows in sides.items():
        print("rules as before flag %d of %d %s harmless packages (%.2f%%)" % (*share(rows, every[k], before)[:1], every[k], k, share(rows, every[k], before)[1]))
    judge("as before", before)
    judge("as before, strong only", [c for c in before if c[2] is None])
    with contextlib.redirect_stdout(io.StringIO()):
        plain = set_points.choose(blocks, malware, first)
    judge("weighed again", plain)
    matched = [r for r in first if r[3]]
    for worth in args.worth:
        for budget in args.budget:
            chosen = spend(plain, hard if args.gain == "hard" else malware, matched, count_first, budget, worth, args.least)
            judge("%.2f%% worth %g" % (budget, worth), chosen)
            judge("%.2f%% worth %g strong only" % (budget, worth), [c for c in chosen if c[2] is None])
    costs(before, hard, [r for v in sides.values() for r in v if r[3]], sum(every.values()), args.costs)


if __name__ == "__main__":
    main()
