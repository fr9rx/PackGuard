import argparse
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import maps


def read_rules(path, names):
    """
    Reads rules, one per line: name | group | condition. In a condition A is an action anywhere in the package, A@ one that runs
    at load, A>B a flow from A to B and A>@ any flow out of A, joined by and, or, not and brackets.
    """
    rules = []
    with open(path, encoding="utf-8") as f:
        for line in filter(str.strip, f):
            name, group, condition = (x.strip() for x in line.split("|"))
            words = re.findall(r"[A-Z_]+(?:>[A-Z_]+|>@|@)?|and|or|not|[()]", condition)
            wrong = [x for w in words for x in re.findall(r"[A-Z_]+", w) if x not in names]
            if wrong:
                raise SystemExit("%s: unknown %s" % (name, " ".join(wrong)))
            text = " ".join(w if w in ("and", "or", "not", "(", ")") else "%r in has" % w for w in words)
            rules.append((name, group, compile(text, name, "eval")))
    return rules


def facts(files, names):
    """Returns everything a condition can ask about a package, as a set of words."""
    has = set()
    for actions, load, _, edges in files:
        has.update(names[a] for a in maps.bits(actions))
        has.update(names[a] + "@" for a in maps.bits(load))
        for a, into in edges:
            has.add(names[a] + ">@")
            has.update(names[a] + ">" + names[b] for b in maps.bits(into))
    return has


def main():
    """
    try_rules.py <rules> <folder with outputs of behaviour_trial> [--missed <file>...]: counts for each rule how many counted
    malware and harmless packages it matches, and how many of the check packages, also of those that light mode misses.
    """
    parser = argparse.ArgumentParser()
    parser.add_argument("rules")
    parser.add_argument("folder")
    parser.add_argument("--missed", nargs="*", default=[])
    parser.add_argument("--strong", type=int, default=3, help="most counted harmless packages that a strong rule may match")
    given = parser.parse_args()
    lost = set()
    for path in given.missed:
        with open(path, encoding="utf-8") as f:
            lost |= {line.split("\t")[0] for line in f}
    sets, names = {}, None
    for name in ("count_m", "added_m", "count_h", "check", "late"):
        names, packages = maps.read(os.path.join(given.folder, name + ".tsv"))
        for side, package, files in packages:
            group = name + side if name in ("check", "late") else name
            has = facts(files, names)
            sets.setdefault(group, []).append(has)
            if side == "M" and package in lost:
                sets.setdefault(name + "_missed", []).append(has)
    order = [g for g in ("count_m", "added_m", "count_h", "checkM", "check_missed", "lateM", "late_missed", "checkH") if g in sets]
    print("%-28s" % "rule" + " ".join("%12s" % g for g in order))
    rules, any_strong = read_rules(given.rules, names), {g: set() for g in order}
    print("%-28s" % "packages" + " ".join("%12d" % len(sets[g]) for g in order))
    for name, group, code in rules:
        hits = {g: {i for i, has in enumerate(sets[g]) if eval(code, {"has": has})} for g in order}
        strong = len(hits["count_h"]) <= given.strong and len(hits["count_m"]) + len(hits["added_m"]) >= 3
        print("%-28s" % (("* " if strong else "  ") + name) + " ".join("%12d" % len(hits[g]) for g in order))
        if strong:
            for g in order:
                any_strong[g] |= hits[g]
    print("%-28s" % "any strong rule (*)" + " ".join("%12d" % len(any_strong[g]) for g in order))


if __name__ == "__main__":
    main()
