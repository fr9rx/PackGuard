import argparse
import collections
import csv
import itertools
import json
import math
import os
import random
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "v15", "scripts"))

from judge import BUDGET, value, wilson

WINDOWS = (64, 256, 1024)
SETTINGS = {"tokens": [(0, order, window) for order in (3, 4, 6) for window in WINDOWS],
            "rules": [(rules, order, window) for rules in (256, 1024, 4096) for order in (1, 2, 3) for window in WINDOWS]}
SHIPPED = (0, 3, 1024)
BENIGN_LIMIT = 19
RESAMPLES = 10000
SEED = 1


def setting_name(setting):
    """Returns a setting as text."""
    rules, order, window = setting
    return "%sorder %d, window %d" % ("%d rules, " % rules if rules else "", order, window)


def read_run(folder, variant, run):
    """Returns {rules: {package number: row}} of one split; tokens have 0 rules."""
    names = {0: "tokens_%s.csv" % run} if variant == "tokens" else \
            {rules: "rules_%s.r%d.csv" % (run, rules) for rules in (256, 1024, 4096)}
    rows = {}
    for rules, name in names.items():
        with open(os.path.join(folder, name), newline="") as f:
            rows[rules] = {int(r["package"]): r for r in csv.DictReader(f)}
    return rows


def score(rows, i, setting):
    """Returns the score of package i under setting, minus infinity when it holds no JavaScript."""
    return value(rows[setting[0]].get(i), setting[1:])


def limit_for(scores, floor=-math.inf):
    """Returns the lowest limit, but not below floor, that at most 0.6% of scores, rounded down, are above."""
    top = sorted(scores, reverse=True)
    allowed = int(len(top) * BUDGET)
    return max(top[allowed], floor) if len(top) > allowed else floor


def choose(variant, rows, targets, benign):
    """
    Returns (setting, limit, caught, every setting's result) for the setting
    that catches most targets when 0.6% of benign are flagged. The settings
    are in the order in which ties are settled: fewer rules, then the shorter
    context, then the shorter window.
    """
    best, every = None, {}
    for setting in SETTINGS[variant]:
        limit = limit_for([score(rows, i, setting) for i in benign], 0.0)
        caught = sum(score(rows, i, setting) > limit for i in targets)
        every[setting_name(setting)] = {"limit": round(limit, 4), "caught": caught}
        if best is None or caught > best[2]:
            best = (setting, limit, caught)
    return (*best, every)


def merge_inner(folder, variant, packages, out, parts):
    """Returns the scores of the packages in the four parts other than out, each from the run that left out its part too."""
    merged = collections.defaultdict(dict)
    for other in parts:
        if other != out:
            for rules, rows in read_run(folder, variant, "parts_%d_%d" % tuple(sorted((out, other)))).items():
                merged[rules].update({i: r for i, r in rows.items() if packages[i]["part"] == other})
    return merged


def weighted_catch(targets, benign, weight):
    """
    Returns the weight of the targets, given as (score, group), above the limit
    that 0.6% of the benign weight, rounded down, may be above. benign is
    sorted, highest score first.
    """
    allowed = int(sum(weight[g] for _, g in benign) * BUDGET)
    limit, above = -math.inf, 0
    for s, g in benign:
        above += weight[g]
        if above > allowed:
            limit = s
            break
    return sum(weight[g] for s, g in targets if s > limit)


def interval(parts):
    """
    Returns the 95% interval of how many more targets the first variant
    catches than the second. Whole groups of related packages are drawn with
    replacement within each part, because every part has its own models and
    limits, and all limits are set anew for every draw. parts holds, for every
    part, (groups, [(targets, benign) of the first and of the second variant]).
    """
    rng = random.Random(SEED)
    differences = []
    for _ in range(RESAMPLES):
        total = 0
        for groups, (first, second) in parts:
            weight = collections.Counter(rng.choices(groups, k=len(groups)))
            total += weighted_catch(*first, weight) - weighted_catch(*second, weight)
        differences.append(total)
    differences.sort()
    return [differences[int(RESAMPLES * 0.025)], differences[int(RESAMPLES * 0.975) - 1]]


def compare(first, second, targets, benign, packages, parts):
    """
    Compares two sets of outer scores, given as {part: function from package
    number to score}, at the same number of flagged benign packages per part.
    """
    caught, alarms, drawn = [set(), set()], [[], []], []
    for part in parts:
        own = [i for i in targets if packages[i]["part"] == part]
        calm = [i for i in benign if packages[i]["part"] == part]
        sides = []
        for k, of in enumerate((first[part], second[part])):
            limit = limit_for([of(i) for i in calm])
            caught[k] |= {i for i in own if of(i) > limit}
            alarms[k].append(sum(of(i) > limit for i in calm))
            sides.append(([(of(i), packages[i]["group"]) for i in own],
                          sorted(((of(i), packages[i]["group"]) for i in calm), reverse=True)))
        drawn.append((sorted({packages[i]["group"] for i in own + calm}), sides))
    return {"packages": len(targets), "caught": [len(c) for c in caught], "benign_flagged": alarms,
            "only_first": len(caught[0] - caught[1]), "only_second": len(caught[1] - caught[0]),
            "difference": len(caught[0]) - len(caught[1]), "interval": interval(drawn)}, caught


def by_time(folder, packages, targets):
    """Returns v15's check by time for both variants: limits from older malware, applied to the newest."""
    result = {}
    calm, missed = set(targets["calm"]), set(targets["missed"])
    for variant in SETTINGS:
        inner, final = read_run(folder, variant, "time_threshold"), read_run(folder, variant, "time_final")
        first = next(iter(inner))
        newer = [i for i in inner[first] if packages[i]["side"] == "malware"]
        setting, limit, _, _ = choose(variant, inner, newer, [i for i in inner[first] if i in calm])
        newest = [i for i in final[first] if packages[i]["side"] == "malware"]
        quiet = [i for i in final[first] if i in calm]
        flagged = {i for i in newest + quiet if score(final, i, setting) > limit}
        result[variant] = {"setting": setting_name(setting), "limit": round(limit, 4),
                           "newest_malware": wilson(len(flagged & set(newest)), len(newest)),
                           "newest": len(newest), "caught": len(flagged & set(newest)),
                           "missed_by_stage1": len(missed & set(newest)), "missed_caught": len(missed & flagged),
                           "benign": len(quiet), "benign_flagged": len(flagged & set(quiet))}
    return result


def main():
    """Judges rules against tokens by the rule fixed in the spec, and picks the setting of the shipped model."""
    ap = argparse.ArgumentParser()
    for name in ("data", "runs", "targets", "out"):
        ap.add_argument("--" + name, required=True)
    args = ap.parse_args()
    packages = json.load(open(os.path.join(args.data, "packages.json")))
    targets = json.load(open(args.targets))
    deciding, calm = targets["deciding"], targets["calm"]
    parts = sorted({p["part"] for p in packages})
    result = {"targets": {name: len(own) for name, own in targets.items()}, "chosen": [], "inner": {}}
    outer = {name: {} for name in ("tokens", "rules", "shipped")}
    pooled = {variant: collections.defaultdict(dict) for variant in SETTINGS}
    scan = {variant: {"caught": 0, "caught_all_missed": 0, "benign_flagged": 0} for variant in SETTINGS}
    for part, variant in itertools.product(parts, SETTINGS):
        inner = merge_inner(args.runs, variant, packages, part, parts)
        setting, limit, caught, every = choose(variant, inner, [i for i in deciding if packages[i]["part"] != part],
                                               [i for i in calm if packages[i]["part"] != part])
        result["chosen"].append({"part": part, "variant": variant, "setting": setting_name(setting),
                                 "limit": round(limit, 4), "caught_inside": caught})
        result["inner"]["part %d, %s" % (part, variant)] = every
        rows = read_run(args.runs, variant, "parts_%d" % part)
        for rules in rows:
            pooled[variant][rules].update({i: r for i, r in rows[rules].items() if packages[i]["part"] == part})
        outer[variant][part] = lambda i, rows=rows, setting=setting: score(rows, i, setting)
        if variant == "tokens":
            outer["shipped"][part] = lambda i, rows=rows: score(rows, i, SHIPPED)
        for name, own in (("caught", deciding), ("caught_all_missed", targets["missed"]), ("benign_flagged", calm)):
            scan[variant][name] += sum(packages[i]["part"] == part and outer[variant][part](i) > limit for i in own)
    main_result, caught = compare(outer["rules"], outer["tokens"], deciding, calm, packages, parts)
    result["rules_against_tokens"] = main_result
    result["on_all_missed"] = compare(outer["rules"], outer["tokens"], targets["missed"], calm, packages, parts)[0]
    result["on_tool_output"] = compare(outer["rules"], outer["tokens"], targets["tool"], calm, packages, parts)[0]
    result["rules_against_v17_setting"] = compare(outer["rules"], outer["shipped"], deciding, calm, packages, parts)[0]
    result["limits_of_a_scan"] = scan
    result["proven_gain"] = {
        "interval_above_0": main_result["difference"] > 0 and main_result["interval"][0] > 0,
        "benign_at_most_19": scan["rules"]["benign_flagged"] <= BENIGN_LIMIT}
    result["proven_gain"]["both"] = all(result["proven_gain"].values())
    result["by_time"] = by_time(args.runs, packages, targets)
    result["to_ship"] = {}
    for variant in SETTINGS:
        setting, limit, count, every = choose(variant, pooled[variant], deciding, calm)
        result["to_ship"][variant] = {
            "rules": setting[0], "order": setting[1], "window": setting[2], "threshold": round(limit, 4),
            "caught": count, "caught_all_missed": sum(score(pooled[variant], i, setting) > limit for i in targets["missed"]),
            "benign_flagged": sum(score(pooled[variant], i, setting) > round(limit, 4) for i in calm), "every": every}
    result["packages"] = {"only_rules": sorted(packages[i]["folder"] for i in caught[0] - caught[1]),
                          "only_tokens": sorted(packages[i]["folder"] for i in caught[1] - caught[0]),
                          "both": sorted(packages[i]["folder"] for i in caught[0] & caught[1])}
    with open(args.out, "w") as f:
        json.dump(result, f, indent=1)
    print(json.dumps({k: v for k, v in result.items() if k not in ("inner", "packages")}, indent=1))


if __name__ == "__main__":
    main()
