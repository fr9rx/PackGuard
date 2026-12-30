import argparse
import json
import math
import os
import re


def own_name(path):
    """Returns the name of a package without its folder, version and ending."""
    base = re.sub(r"\.(tgz|zip)$", "", path.rsplit("/", 1)[-1])
    at = base.rfind("@")
    return base[:at] if at > 0 else base


def read(paths):
    """Returns {package file: set of the rules that match} from outputs of packguard rules, and the lines themselves."""
    rows, lines = {}, []
    for path in paths:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in map(json.loads, f):
                if "matched" in line:
                    rows[os.path.basename(line["package"])] = set(line["matched"])
                    lines.append(line)
    return rows, lines


def names(rows, chosen):
    """Returns how many different package names the chosen packages have."""
    return len({own_name(p) for p in chosen})


def combinations(rows, only, most):
    """Prints the most common sets of these rules among the packages, which shows what kinds there are."""
    groups = {}
    for package, rules in rows.items():
        groups.setdefault(" ".join(sorted(rules & only)), set()).add(own_name(package))
    for rules, owners in sorted(groups.items(), key=lambda x: -len(x[1]))[:most]:
        print("%5d names: %s" % (len(owners), rules or "none of them"))


def main():
    """
    Prints for every rule how many malware packages, malware names, hard malware names and harmless packages it matches.
    --with and --without keep only packages that have or lack a rule; --sets names rules whose combinations are counted.
    """
    parser = argparse.ArgumentParser()
    parser.add_argument("--malware", nargs="+", required=True)
    parser.add_argument("--harmless", nargs="*", default=[])
    parser.add_argument("--hard")
    parser.add_argument("--with", dest="has", nargs="*", default=[])
    parser.add_argument("--without", nargs="*", default=[])
    parser.add_argument("--sets", nargs="*")
    parser.add_argument("--list", help="print the malware packages that match this rule")
    args = parser.parse_args()
    keep = lambda rows: {p: r for p, r in rows.items() if set(args.has) <= r and not r & set(args.without)}
    malware, lines = read(args.malware)
    harmless, _ = read(args.harmless)
    malware, harmless = keep(malware), keep(harmless)
    hard = set()
    if args.hard:
        with open(args.hard, encoding="utf-8") as f:
            hard = {os.path.basename(line.split("\t")[0].strip()) for line in f}
    print("%d malware packages, %d names, %d hard ones, %d harmless" % (len(malware), names(malware, malware),
                                                                         names(malware, hard & set(malware)), len(harmless)))
    if args.list:
        print("\n".join(sorted(p for p, r in malware.items() if args.list in r)))
        return
    if args.sets:
        combinations(malware, set(args.sets), 40)
        return
    print("%-34s %8s %7s %6s %9s %5s" % ("rule", "malware", "names", "hard", "harmless", "bits"))
    rules = list(dict.fromkeys(r for rows in (malware, harmless) for x in rows.values() for r in x))
    count = {r: ([p for p, x in malware.items() if r in x], sum(r in x for x in harmless.values())) for r in rules}
    every = names(malware, malware)
    for rule, (packages, wrong) in sorted(count.items(), key=lambda x: -len(x[1][0])):
        owners = names(malware, packages)
        bits = math.log2((owners + 0.5) / (every + 1) * (len(harmless) + 1) / (wrong + 0.5))
        print("%-34s %8d %7d %6d %9d %5.1f" % (rule, len(packages), owners, names(malware, hard & set(packages)), wrong, bits))
    for what, rows in (("malware", malware), ("harmless", harmless)):
        print("any rule: %d of %d %s" % (sum(bool(r) for r in rows.values()), len(rows), what))


if __name__ == "__main__":
    main()
