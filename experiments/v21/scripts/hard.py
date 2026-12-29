import argparse
import heapq
import multiprocessing
import os
import re
import sys
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import maps

SIDES = {}


def one_map(files):
    """Returns the map of a whole package as one number: 64 bits for actions, 64 for those at load, and 64 per action for flows."""
    number = 0
    for actions, load, _, edges in files:
        number |= actions | load << 64
        for a, into in edges:
            number |= into << (128 + 64 * a)
    return number


def own_name(package):
    """Returns the name of a package without its folder, version and ending, in one spelling."""
    base = re.sub(r"\.(tgz|zip)$", "", package.replace("\\", "/").rsplit("/", 1)[-1])
    at = base.rfind("@")
    return re.sub(r"[/@_]+", "/", base[:at] if at > 0 else base).strip("/").lower()


def load(paths, side):
    """Returns (name, package, map) for every package of one side with a map that is not empty."""
    rows = []
    for path in paths:
        names, packages = maps.read(path)
        rows += [(own_name(p), p, one_map(files)) for s, p, files in packages if s == side]
    return names, rows


def near(number, side, name):
    """Returns the mean likeness of the 5 nearest maps of a side, without packages of the same name."""
    size = number.bit_count()
    like = ((shared := (number & n).bit_count()) / (size + k - shared) for own, n, k in SIDES[side] if own != name)
    return sum(heapq.nlargest(5, like)) / 5


def score(row):
    """Returns how much more like malware than like harmless code a package is, or None when its map is empty."""
    name, _, number = row
    return near(number, "M", name) - near(number, "H", name) if number else None


def prepare(malware, harmless):
    """Gives every worker process the maps of both sides."""
    for side, rows in (("M", malware), ("H", harmless)):
        SIDES[side] = [(name, n, n.bit_count()) for name, _, n in rows if n]


def main():
    """
    Lists the counted malware that its maps alone would miss if no package of its own name had been counted: one line per
    package with its score and actions in the file --out, and a summary.
    """
    parser = argparse.ArgumentParser()
    parser.add_argument("--malware", nargs="+", required=True)
    parser.add_argument("--harmless", nargs="+", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--limit", type=float, default=0.02)
    parser.add_argument("-j", type=int, default=6)
    args = parser.parse_args()
    names, malware = load(args.malware, "M")
    _, harmless = load(args.harmless, "H")
    with multiprocessing.Pool(args.j, prepare, (malware, harmless)) as pool:
        scores = pool.map(score, malware, chunksize=50)
    hard = [(s, row) for s, row in zip(scores, malware) if s is None or s <= args.limit]
    used = Counter()
    with open(args.out, "w", encoding="utf-8", newline="\n") as out:
        for s, (_, package, number) in sorted(hard, key=lambda x: x[1][0]):
            actions = [names[a] for a in maps.bits(number & (1 << 64) - 1)]
            used.update(actions)
            out.write("%s\t%s\t%s\n" % (package, "none" if s is None else "%.3f" % s, " ".join(actions)))
    print(", ".join("%s %d" % x for x in used.most_common(40)))
    own = Counter(name for _, (name, _, _) in hard)
    empty = sum(s is None for s, _ in hard)
    print("%d of %d packages are missed, %d names, %d of them have an empty map" % (len(hard), len(malware), len(own), empty),
          file=sys.stderr)


if __name__ == "__main__":
    main()
