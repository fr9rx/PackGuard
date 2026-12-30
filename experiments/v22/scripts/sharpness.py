import argparse
import glob
import json
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "v21", "scripts"))
from rule_table import own_name


def read_answers(folder, part):
    """Returns [(path, set of rules that match)] from the finished answers whose name starts with part."""
    rows = []
    for path in sorted(glob.glob(os.path.join(folder, part + "*.jsonl"))):
        with open(path, encoding="utf-8") as f:
            rows += [(x["package"], set(x["matched"])) for x in map(json.loads, f) if "matched" in x]
    return rows


def rule_names(path):
    """Returns the names of the rules in a file, in their order."""
    with open(path, encoding="utf-8") as f:
        return re.findall(r"^rule (\w+)", f.read(), re.M)


def names_of(rows, rule):
    """Returns the names of the packages that a rule matches, and of those that no other rule matches."""
    matched = {own_name(p) for p, x in rows if rule in x}
    others = {own_name(p) for p, x in rows if x - {rule}}
    return matched, matched - others


def per_10000(count, every):
    """Returns a count as a share of 10,000."""
    return 10000 * count / every if every else 0.0


def main():
    """
    Shows how sharp each rule is: how many malware names it matches, how many of those no other rule matches, and how many of
    10,000 harmless packages it matches, apart for packages that the rules were weighed on (seen) and packages that nothing was
    ever chosen on (fresh). Rules that match the most fresh harmless packages for each name that only they find come first.
    """
    parser = argparse.ArgumentParser()
    parser.add_argument("rules")
    parser.add_argument("answers", help="folder of try_all.sh with the finished answers")
    parser.add_argument("--rows", type=int, default=200)
    args = parser.parse_args()
    malware = read_answers(args.answers, "1_malware")
    fresh, seen = read_answers(args.answers, "2_fresh"), read_answers(args.answers, "3_seen")
    check = read_answers(args.answers, "0_check")
    check_m = [r for r in check if "/malware/" in r[0]]
    check_h = [r for r in check if "/benign/" in r[0]]
    print("%d malware, %d fresh and %d seen harmless, check set %d malware and %d harmless" % tuple(map(len, (malware, fresh, seen, check_m, check_h))))
    table = []
    for rule in rule_names(args.rules):
        found, alone = names_of(malware, rule)
        found_check, alone_check = names_of(check_m, rule)
        wrong = {side: sum(rule in x for _, x in rows) for side, rows in (("fresh", fresh), ("seen", seen), ("check", check_h))}
        only = sum(x == {rule} for _, x in fresh)
        table.append((wrong["fresh"] / (len(alone) + 0.5), rule, len(found), len(alone), per_10000(wrong["fresh"], len(fresh)),
                      per_10000(only, len(fresh)), per_10000(wrong["seen"], len(seen)), len(found_check), len(alone_check), wrong["check"]))
    print("%-34s %6s %6s | %7s %7s %7s | %6s %6s %6s" % ("rule", "names", "alone", "fresh", "only it", "seen", "check", "alone", "wrong"))
    for row in sorted(table, reverse=True)[:args.rows]:
        print("%-34s %6d %6d | %7.1f %7.1f %7.1f | %6d %6d %6d" % row[1:])
    for what, rows in (("malware", malware), ("fresh", fresh), ("seen", seen), ("check malware", check_m), ("check harmless", check_h)):
        if rows:
            hits = sum(bool(x) for _, x in rows)
            print("any rule: %d of %d %s (%.2f%%)" % (hits, len(rows), what, 100 * hits / len(rows)))


if __name__ == "__main__":
    main()
