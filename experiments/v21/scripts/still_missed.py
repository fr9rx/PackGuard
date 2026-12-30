import argparse
import heapq
import json
import multiprocessing
import os
import random
import re
import sys
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "tests", "build_light_test"))

SIDES = {}


def own_name(package):
    """Returns the name of a package without its folder, version and ending, in one spelling."""
    base = re.sub(r"\.(tgz|zip)$", "", package.replace("\\", "/").rsplit("/", 1)[-1])
    at = base.rfind("@")
    return re.sub(r"[/@_]+", "/", base[:at] if at > 0 else base).strip("/").lower()


def dump(model, listed, side):
    """Prints one line per map of a side file: the side, the package it comes from and the whole map as one number."""
    from same_table import side_file

    with open(listed, encoding="utf-8") as f:
        paths = [line[2:].rstrip("\n") for line in f]
    maps = side_file(model)["maps"]
    for i, (actions, at_load, flows, facts) in enumerate(maps):
        number = actions | at_load << 64 | facts << 128
        for action, into in flows.items():
            number |= into << (192 + 64 * action)
        name = paths[i] if len(maps) == len(paths) else "map-%d@0" % i
        print("%s\t%s\t%x" % (side, name, number))


def prepare(sides):
    """Gives a worker process the maps of both sides."""
    SIDES.update(sides)


def near(number, side, name):
    """Returns the mean likeness of the 5 nearest maps of a side, without packages of the same name."""
    size = number.bit_count()
    like = ((shared := (number & n).bit_count()) / (size + k - shared) for own, n, k in SIDES[side] if own != name)
    return sum(heapq.nlargest(5, like)) / 5


def score(row):
    """Returns how much more like malware than like harmless code a map is."""
    name, number = row
    return near(number, "M", name) - near(number, "H", name)


def main():
    """
    still_missed.py dump <side file> <list> <M or H>: prints the maps of a side file, for the other form.
    still_missed.py <maps> --tried <answers of packguard rules --check>: lists the counted malware that neither its map finds,
    when nothing of its own name is counted, nor a rule, by group of attack.
    """
    if sys.argv[1] == "dump":
        dump(*sys.argv[2:5])
        return
    parser = argparse.ArgumentParser()
    parser.add_argument("maps", help="output of the form with dump, for both sides")
    parser.add_argument("--tried", help="output of packguard rules --check")
    parser.add_argument("--alarms", type=float, default=1.0, help="percent of harmless packages that the maps may flag")
    parser.add_argument("--sample", type=int, default=2000)
    parser.add_argument("--out", required=True)
    parser.add_argument("-j", type=int, default=6)
    args = parser.parse_args()
    rows = {"M": [], "H": []}
    with open(args.maps, encoding="utf-8") as f:
        for line in f:
            side, path, number = line.rstrip("\n").split("\t")
            rows[side].append((path, int(number, 16)))
    sides = {side: [(own_name(p), n, n.bit_count()) for p, n in x] for side, x in rows.items()}
    sample = random.Random(21).sample(sides["H"], min(args.sample, len(sides["H"])))
    with multiprocessing.Pool(args.j, prepare, (sides,)) as pool:
        harmless = sorted(pool.map(score, [(own, n) for own, n, _ in sample], chunksize=50), reverse=True)
        malware = pool.map(score, [(own, n) for own, n, _ in sides["M"]], chunksize=50)
    limit = harmless[int(len(harmless) * args.alarms / 100)]
    missed = {path for (path, _), s in zip(rows["M"], malware) if s <= limit}
    print("limit %.4f, maps alone miss %d of %d" % (limit, len(missed), len(malware)))
    if args.tried:
        from groups import group_of

        with open(args.tried, encoding="utf-8") as f:
            tried = {x["package"]: x for x in map(json.loads, f)}
        left = [p for p in missed if p in tried and not tried[p].get("flagged")]
        print("no rule flags %d of them, %d names" % (len(left), len({own_name(p) for p in left})))
        everything = Counter(group_of(x.get("actions", [])) for x in tried.values())
        for group, n in Counter(group_of(tried[p].get("actions", [])) for p in left).most_common():
            print("  %-22s %4d of %5d" % (group, n, everything[group]))
        missed = left
    with open(args.out, "w", encoding="utf-8", newline="\n") as f:
        f.writelines(p + "\n" for p in sorted(missed))


if __name__ == "__main__":
    main()
