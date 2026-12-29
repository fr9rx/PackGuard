import argparse
import json
import math
import re

from rule_table import own_name

STRONG_ONE_IN = 5000
SURE_NAMES = 5
WEAK_SHARE = 0.5
BOUNDS = (64, 30, 25, 20, 15, 12, 9, 6)
LIMIT = 10


def read_tried(path, left_out):
    """Returns [(path, name, number of actions, set of rules)] from the output of packguard rules --check."""
    rows = []
    with open(path, encoding="utf-8") as f:
        for tried in map(json.loads, f):
            if "matched" in tried and tried["package"] not in left_out:
                rows.append((tried["package"], own_name(tried["package"]), len(tried["actions"]), set(tried["matched"])))
    return rows


def bits(owners, every, wrong, harmless):
    """Returns how many times more common a rule is among malware names than among harmless packages, as a power of two."""
    return math.log2((owners + 0.5) / (every + 1) * (harmless + 1) / (wrong + 0.5))


def write_rule(block, name, points, bound):
    """Returns the text of a rule with this weight (None: strong) that holds only below this number of actions."""
    block = re.sub(r"^ *(points|strength) = .*\n", "", block, flags=re.M)
    if points is not None:
        about = re.search(r"^ *about = .*\n", block, re.M)
        block = block[:about.end()] + "        points = %d\n" % points + block[about.end():]
    if bound < BOUNDS[0]:
        head, condition = block.rsplit("    condition:\n", 1)
        condition = condition.rstrip()[:-1].rstrip()
        block = head + "    condition:\n        actions < %d and (\n%s\n        )\n}\n" % (bound, condition)
        block = re.sub(r'^( *about = "[^"]*)"', r'\1, and does little else"', block, count=1, flags=re.M)
    return re.sub(r"rule \w+", "rule " + name, block, count=1)


def choose(blocks, malware, harmless):
    """Returns [(name, own rule, points or None, bound)]: how strong each rule is for packages of any size and for small ones."""
    every = len({n for _, n, _, _ in malware})
    chosen = []
    for own, block in blocks.items():
        counts = {b: (len({n for _, n, a, x in malware if a < b and own in x}), sum(a < b and own in x for _, _, a, x in harmless))
                  for b in BOUNDS}
        owners, wrong = counts[BOUNDS[0]]
        is_meant = "points =" not in block
        strong = next((b for b in BOUNDS if counts[b][1] * STRONG_ONE_IN <= len(harmless)
                       and (counts[b][0] >= SURE_NAMES or (is_meant and counts[b] >= (1, 0) and counts[b][1] == 0))), None)
        value = min(LIMIT - 1, round(bits(owners, every, wrong, len(harmless)) * WEAK_SHARE))
        if owners < SURE_NAMES:
            value = min(value, 2)
        if strong == BOUNDS[0]:
            chosen.append((own, own, None, strong))
            print("%-32s %5d names %4d harmless  strong" % (own, owners, wrong))
            continue
        said = ""
        if strong is not None:
            chosen.append((own + "_alone", own, None, strong))
            said = "strong below %d actions (%d names, %d harmless), " % ((strong,) + counts[strong])
        if value >= 1:
            chosen.append((own, own, value, BOUNDS[0]))
        print("%-32s %5d names %4d harmless  %s%s" % (own, owners, wrong, said, "%d points" % value if value >= 1 else "no points"))
    return chosen


def flags(row, chosen):
    """Returns the rules in chosen that flag a package, all weak ones together when they reach the limit."""
    _, _, actions, matched = row
    strong = [name for name, own, points, bound in chosen if points is None and own in matched and actions < bound]
    weak = [(name, points) for name, own, points, _ in chosen if points is not None and own in matched]
    return strong or ([name for name, _ in weak] if sum(p for _, p in weak) >= LIMIT else [])


def read_paths(path):
    """Returns the lines of a file as a set, or an empty set without a file."""
    if path is None:
        return set()
    with open(path, encoding="utf-8") as f:
        return {line.strip() for line in f}


def main():
    """
    Gives every rule in a file the weight that the counted packages say. Strong is what at most one in 5,000 harmless
    packages has. A rule that is only that precise among packages that do few kinds of things becomes a strong rule for
    those, next to a weak one for all. Weak ones get half as many points as they are more common in malware, as a power of
    two: signs of one package come together, so their full evidence must not be added up.
    """
    parser = argparse.ArgumentParser()
    parser.add_argument("rules")
    parser.add_argument("--malware", required=True)
    parser.add_argument("--harmless", required=True)
    parser.add_argument("--leave-out", help="paths of counted harmless packages that turned out to be malware")
    parser.add_argument("--hard", help="paths of the malware that the maps miss")
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    left_out, hard = read_paths(args.leave_out), read_paths(args.hard)
    malware, harmless = read_tried(args.malware, left_out), read_tried(args.harmless, left_out)
    with open(args.rules, encoding="utf-8") as f:
        blocks = {re.search(r"rule (\w+)", b).group(1): b for b in re.findall(r"^rule \w+\n\{\n.*?^\}\n", f.read(), re.M | re.S)}
    chosen = choose(blocks, malware, harmless)
    caught = [r for r in malware if flags(r, chosen)]
    wrong = [w for w in (flags(r, chosen) for r in harmless) if w]
    weak = {name for name, _, points, _ in chosen if points is not None}
    print("%d rules; flagged by rules alone: %d of %d malware, %d of %d hard, %d of %d harmless (%.2f%%), %d of those by weak rules" % (
        len(chosen), len(caught), len(malware), sum(r[0] in hard for r in caught), len(hard),
        len(wrong), len(harmless), 100 * len(wrong) / len(harmless), sum(w[0] in weak for w in wrong)))
    with open(args.out, "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(write_rule(blocks[own], name, points, bound) for name, own, points, bound in chosen))


if __name__ == "__main__":
    main()
