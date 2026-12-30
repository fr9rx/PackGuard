import argparse
import heapq
import math
import multiprocessing
import os
import random
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import checks
import curves
import maps
import try_rules
import veto

FEWEST = 5
HIDDEN = 99


def features(files, kinds):
    """
    Returns what a package does as a set of features. signs: each action alone. load: those that run at load. flows: one
    action's result goes into another. pairs: two actions anywhere in the package. file: two actions in the same file.
    """
    found, whole = set(), set()
    for actions, load, hidden, edges in files:
        here = maps.bits(actions) + ([HIDDEN] if hidden else [])
        whole.update(here)
        if "load" in kinds:
            found.update(("load", a) for a in maps.bits(load))
        if "flows" in kinds:
            found.update(("flow", a, b) for a, into in edges for b in maps.bits(into))
        if "file" in kinds:
            found.update(("file", a, b) for i, a in enumerate(here) for b in here[i + 1:])
    if "signs" in kinds:
        found.update(("sign", a) for a in whole)
    if "pairs" in kinds:
        ordered = sorted(whole)
        found.update(("pair", a, b) for i, a in enumerate(ordered) for b in ordered[i + 1:])
    return found


def users(rows):
    """Returns how many of the packages have each feature."""
    count = {}
    for row in rows:
        for x in row:
            count[x] = count.get(x, 0) + 1
    return count


def shares(malware, harmless):
    """Returns for every feature that enough packages have the share of malware and of harmless packages with it."""
    a, b = users(malware), users(harmless)
    return {x: ((a.get(x, 0) + 0.5) / (len(malware) + 1), (b.get(x, 0) + 0.5) / (len(harmless) + 1))
            for x in set(a) | set(b) if a.get(x, 0) + b.get(x, 0) >= FEWEST}


def by_counts(malware, harmless, tested):
    """Returns for each tested package how many bits better the malware counts predict all its features than the harmless ones."""
    known = shares(malware, harmless)
    gone = sum(math.log2((1 - p) / (1 - q)) for p, q in known.values())
    there = {x: math.log2(p / q) - math.log2((1 - p) / (1 - q)) for x, (p, q) in known.items()}
    return [gone + sum(there.get(x, 0.0) for x in row) for row in tested]


def by_points(malware, harmless, tested, least=2.0):
    """Returns for each tested package the sum of the points of its features that speak for malware by at least least bits."""
    points = {x: math.log2(p / q) for x, (p, q) in shares(malware, harmless).items()}
    points = {x: p for x, p in points.items() if p >= least}
    return [sum(points.get(x, 0.0) for x in row) for row in tested]


def by_likeness(malware, harmless, tested, near=5, rare=False, least=0.0):
    """
    Returns for each tested package how much more its map is like the nearest malware maps than like the nearest harmless ones.
    Likeness is the number of features that two maps share, divided by how many they have together. With rare set, a feature
    weighs 1 to 8, more the fewer harmless packages have it. least is added to the size of both maps together, so that small
    maps are never very alike.
    """
    known = shares(malware, harmless)
    order = sorted(known, key=lambda x: known[x][1])
    place = {x: i for i, x in enumerate(order)}
    weigh = [min(8, max(1, round(-math.log2(known[x][1]) * 0.7))) if rare else 1 for x in order]
    planes = [(1 << k, sum(1 << i for i, w in enumerate(weigh) if w >> k & 1)) for k in range(4)]
    planes = [(w, mask) for w, mask in planes if mask]
    size_of = (lambda n: sum(w * (n & mask).bit_count() for w, mask in planes)) if rare else int.bit_count
    pack = lambda row: sum(1 << place[x] for x in row if x in place)
    sides = [[(n, size_of(n)) for n in map(pack, rows)] for rows in (malware, harmless)]
    memory, found = {}, []
    for number in map(pack, tested):
        if number not in memory:
            size = size_of(number) + least
            near_by = []
            for side in sides:
                like = ((shared := size_of(number & n)) / (size + k - shared or 1) for n, k in side)
                near_by.append(sum(heapq.nlargest(near, like)) / near)
            memory[number] = near_by[0] - near_by[1]
        found.append(memory[number])
    return found


def likeness(**how):
    """Returns by_likeness() with other settings than the usual ones."""
    return lambda malware, harmless, tested: by_likeness(malware, harmless, tested, **how)


def by_tree(malware, harmless, tested):
    """
    Returns for each tested package how many bits better the malware counts predict it than the harmless ones, where every
    feature is predicted from the one other feature that says most about it on both sides. So signs that always come together
    are not counted twice.
    """
    names = list(shares(malware, harmless))
    sides = []
    for rows in (malware, harmless):
        columns = dict.fromkeys(names, 0)
        for i, row in enumerate(rows):
            for x in row:
                if x in columns:
                    columns[x] |= 1 << i
        sides.append((len(rows), [columns[x] for x in names], [columns[x].bit_count() for x in names]))

    def tie(a, b):
        """Returns how much feature a says about feature b, as the mean over both sides of the bits that knowing it saves."""
        total = 0.0
        for n, bits, sizes in sides:
            both = (bits[a] & bits[b]).bit_count()
            for joint, one, other in ((both, sizes[a], sizes[b]), (sizes[a] - both, sizes[a], n - sizes[b]),
                                      (sizes[b] - both, n - sizes[a], sizes[b]), (n - sizes[a] - sizes[b] + both, n - sizes[a], n - sizes[b])):
                if joint:
                    total += joint / n * math.log2(joint * n / (one * other))
        return total

    parent, best = {0: None}, {b: (tie(0, b), 0) for b in range(1, len(names))}
    while best:
        a = max(best, key=lambda b: best[b][0])
        parent[a] = best.pop(a)[1]
        for b in best:
            t = tie(a, b)
            if t > best[b][0]:
                best[b] = (t, a)
    ratio = {}
    for b, a in parent.items():
        for there in (0, 1):
            p = []
            for n, bits, sizes in sides:
                with_a = n if a is None else sizes[a] if there else n - sizes[a]
                both = sizes[b] if a is None else (bits[a] & bits[b]).bit_count()
                has = both if there or a is None else sizes[b] - both
                p.append((has + sizes[b] / n) / (with_a + 1))
            p = [min(max(x, 0.1 / (n + 1)), 1 - 0.1 / (n + 1)) for x, (n, _, _) in zip(p, sides)]
            ratio[b, there] = (math.log2((1 - p[0]) / (1 - p[1])), math.log2(p[0] / p[1]))
    found = []
    for row in tested:
        has = [x in row for x in names]
        found.append(sum(ratio[b, 0 if a is None else int(has[a])][has[b]] for b, a in parent.items()))
    return found


WAYS = {"counts": by_counts, "points": by_points, "likeness": by_likeness, "tree": by_tree, "near1": likeness(near=1),
        "near3": likeness(near=3), "near10": likeness(near=10), "rare": likeness(rare=True), "rare3": likeness(near=3, rare=True),
        "rare10": likeness(near=10, rare=True), "rare_least": likeness(rare=True, least=8.0)}


def measure(rows, order, extra, splits, levels=(1.0, 1.5, 2.0, 2.5, 3.0)):
    """
    Returns the share of all malware and of that without install scripts caught at real false alarms of 1.5% and 2%, with the
    checks of light mode and the extra ones. The limits are chosen on one random half and judged on the other.
    """
    tables = [curves.table({s: [rows[p] for p in order[s]] for s in "MH"}, c) for c in (*checks.BASE, *extra)]
    quiet = [int(rows[p]["command_bytes"]) == 0 and int(rows[p]["begun_files"]) == 0 for p in order["M"]]
    chance, points = random.Random(21), {level: [] for level in levels}
    share = lambda hits: 100 * sum(hits) / len(hits)
    for _ in range(splits):
        halves = {s: chance.sample(range(len(order[s])), len(order[s])) for s in "MH"}
        for a in (0, 1):
            fit, rest = ({s: halves[s][i::2] for s in "MH"} for i in (a, 1 - a))
            for level in levels:
                limits = checks.climb(tables, fit["H"], fit["M"], level)
                hit = {s: list(map(any, zip(*(veto.flags([t[s][i] for i in rest[s]], l) for t, l in zip(tables, limits))))) for s in "MH"}
                silent = [h for h, i in zip(hit["M"], rest["M"]) if quiet[i]]
                points[level].append((share(hit["H"]), share(hit["M"]), share(silent)))
    middle = [[sum(x) / len(x) for x in zip(*p)] for p in points.values()]
    return [curves.between([(m[0], m[k]) for m in middle], at) for k in (1, 2) for at in (1.5, 2.0)]


def by_rules(known, packages, path, names):
    """
    Returns for each package the points of the rules it matches: how many bits more common the match is among counted malware
    than among counted harmless packages. Rules that say too little, or that hardly any counted malware matches, give nothing.
    """
    rules, points = try_rules.read_rules(path, names), []
    counted = {s: [try_rules.facts(files, names) for files in known[s]] for s in "MH"}
    for _, _, code in rules:
        hits = {s: sum(bool(eval(code, {"has": has})) for has in counted[s]) for s in "MH"}
        bits = math.log2((hits["M"] + 0.5) / (len(counted["M"]) + 1) / ((hits["H"] + 0.5) / (len(counted["H"]) + 1)))
        points.append(bits if hits["M"] >= 3 and bits >= 1 else 0.0)
    return [sum(p for p, (_, _, code) in zip(points, rules) if p and eval(code, {"has": has}))
            for has in (try_rules.facts(files, names) for files in packages)]


def trial(job):
    """Measures one kind of features with one way of scoring on one set of check packages, and returns the line to print."""
    name, rows, order, packages, known, kinds, way, growth, splits, rules, names, out = job
    if way is None:
        label, got = "light mode today", measure(rows, order, (), splits)
    elif way in ("rules", "rules+maps"):
        for p, x in zip(order["M"] + order["H"], by_rules(known, packages, rules, names)):
            rows[p]["rules"] = x
        extra = ["rules:0"]
        if way == "rules+maps":
            counted = [[features(files, kinds) for files in known[s]] for s in "MH"]
            for p, x in zip(order["M"] + order["H"], by_likeness(*counted, [features(files, kinds) for files in packages])):
                rows[p]["dots"] = x
            extra.append("dots:" + growth)
            if out:
                with open(os.path.join(out, name + ".tsv"), "w", encoding="utf-8", newline="\n") as f:
                    columns = list(rows[order["M"][0]])
                    f.write("\t".join(columns) + "\n")
                    f.writelines("\t".join(str(rows[p][c]) for c in columns) + "\n" for s in "MH" for p in order[s])
        label, got = way + " " + "+".join(kinds), measure(rows, order, extra, splits)
    elif way in ("each", "both"):
        counted = [[set(x) for x in {frozenset(features([f], kinds)) for files in known[s] for f in files}] for s in "MH"]
        parts = [[frozenset(features([f], kinds)) for f in files] for files in packages]
        different = list(set().union(*parts))
        score = dict(zip(different, by_likeness(*counted, different)))
        for p, some in zip(order["M"] + order["H"], parts):
            rows[p]["each"] = max((score[x] for x in some), default=-1.0)
        extra = ["each:" + growth]
        if way == "both":
            counted = [[features(files, kinds) for files in known[s]] for s in "MH"]
            for p, x in zip(order["M"] + order["H"], by_likeness(*counted, [features(files, kinds) for files in packages])):
                rows[p]["dots"] = x
            extra.append("dots:" + growth)
        label, got = way + " " + "+".join(kinds), measure(rows, order, extra, splits)
    else:
        counted = [[features(files, kinds) for files in known[s]] for s in "MH"]
        tested = [features(files, kinds) for files in packages]
        for p, score in zip(order["M"] + order["H"], WAYS[way](*counted, tested)):
            rows[p]["dots"] = score
        label, got = way + " " + "+".join(kinds), measure(rows, order, ("dots:" + growth,), splits)
    return "%-14s %-42s all %.1f%% %.1f%%   without install script %.1f%% %.1f%%" % (name, label, *got)


def main():
    """
    dots.py <folder with the outputs of behaviour_trial> --check <maps>=<output of veto_trial>...: counts the maps of known
    malware and harmless packages and scores those of the check packages in several ways, then measures what each score adds to
    the checks of light mode at the same real false alarms, 1.5% and 2%.
    """
    parser = argparse.ArgumentParser()
    parser.add_argument("folder")
    parser.add_argument("--malware", nargs="+", default=["count_m"])
    parser.add_argument("--harmless", nargs="+", default=["count_h"])
    parser.add_argument("--check", nargs="+", required=True)
    parser.add_argument("--kinds", nargs="+", default=["signs", "signs+load+flows", "signs+load+flows+pairs", "signs+load+flows+pairs+file"])
    parser.add_argument("--ways", nargs="+", default=list(WAYS))
    parser.add_argument("--part", type=float, nargs=2, default=[1.0, 1.0], help="use only this part of the malware and harmless maps")
    parser.add_argument("--out", help="folder for the tables with the new scores, written by the way rules+maps")
    parser.add_argument("--rules", help="rules as try_rules.py reads them, for the ways rules and rules+maps")
    parser.add_argument("--growth", default="0")
    parser.add_argument("--splits", type=int, default=2)
    parser.add_argument("--jobs", type=int, default=4)
    given = parser.parse_args()
    load = lambda name: maps.read(os.path.join(given.folder, name + ".tsv"))[1]
    names = maps.read(os.path.join(given.folder, given.malware[0] + ".tsv"))[0]
    known = {s: [p[2] for name in names for p in load(name)] for s, names in (("M", given.malware), ("H", given.harmless))}
    for s, part in zip("MH", given.part):
        known[s] = random.Random(3).sample(known[s], int(len(known[s]) * part))
    print("counted", len(known["M"]), "malware and", len(known["H"]), "harmless maps", flush=True)
    jobs = []
    for pair in given.check:
        name, scores = pair.split("=")
        rows = {(r["side"], os.path.basename(r["path"])): r for r in curves.read(scores).values()}
        found = {p[:2]: p[2] for part in name.split("+") for p in load(part)}
        order = {s: sorted(p for p in rows if p[0] == s and p in found) for s in "MH"}
        packages = [found[p] for s in "MH" for p in order[s]]
        print("%-14s %d malware, %d harmless" % (name, len(order["M"]), len(order["H"])), flush=True)
        jobs.append((name, rows, order, packages, known, (), None, given.growth, given.splits, given.rules, names, None))
        jobs += [(name, rows, order, packages, known, tuple(kinds.split("+")), way, given.growth, given.splits, given.rules, names, given.out)
                 for kinds in given.kinds for way in given.ways]
    with multiprocessing.Pool(given.jobs) as pool:
        for line in pool.imap(trial, jobs):
            print(line, flush=True)


if __name__ == "__main__":
    main()
