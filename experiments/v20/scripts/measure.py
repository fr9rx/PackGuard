import argparse
import collections
import concurrent.futures
import csv
import json
import math
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "v15", "scripts"))

import judge
import run_folds

PARTS = 5
FIXED_ORDERS = (3,)
MIN_GROUPS = 5
LEAST_POINTS = (0.0, 2.0, 4.0)
ALARM_BUDGETS = (0.001, 0.002, 0.003, 0.006)
WANTED_INSIDE = 24
LIMITS = {"loss": 20, "alarms": 19, "gain": 20, "points_alarms": 19, "starters": 33}


def load_json(path):
    """Returns the parsed JSON file at path."""
    with open(path) as f:
        return json.load(f)


def write_json(path, value):
    """Writes value as JSON to path and prints it."""
    text = json.dumps(value, indent=1)
    with open(path, "w") as f:
        f.write(text + "\n")
    print(text)


def rate(count, total):
    """Returns count of total with its share and 95% Wilson interval."""
    return {"count": count, "of": total, "share": judge.wilson(count, total)}


def folds(args):
    """
    Counts and scores the fixed syntax trees in the 15 runs of v15: five that
    leave out one part and ten that leave out two.
    """
    packages = load_json(os.path.join(args.old, "packages.json"))
    scored = run_folds.sampled(args.earlier)
    runs = os.path.join(args.work, "runs")
    os.makedirs(runs, exist_ok=True)
    letters = [run_folds.side_letter(p, "js") for p in packages]

    def run(job):
        """Runs count_score with one or two parts held out and returns its log."""
        name, role = job
        base = os.path.join(runs, "js_" + name)
        if os.path.exists(base + ".csv"):
            return name + " exists\n"
        with open(base + ".roles", "w") as f:
            f.write("".join(role(p, letter) if letter else "-" for p, letter in zip(packages, letters)) + "\n")
        start = time.time()
        done = subprocess.run([os.path.join(args.bin, "count_score"), os.path.join(args.work, "js"), base + ".roles",
                               base + ".part", "1", *run_folds.WINDOWS["js"]], capture_output=True, text=True)
        if done.returncode != 0:
            raise SystemExit("%s failed: %s" % (name, done.stderr))
        os.replace(base + ".part", base + ".csv")
        return "%s %.0f s\n%s" % (name, time.time() - start, done.stdout)

    with concurrent.futures.ThreadPoolExecutor(args.jobs) as pool:
        for log in pool.map(run, list(run_folds.fold_runs(packages, scored))):
            print(log, end="", flush=True)
    print("FOLDS DONE", flush=True)


def read_views(path):
    """
    Returns ({view: {(sample, package): flagged}}, problems) from what
    measure_views wrote. A package that the old view does not flag but the
    earlier run did is flagged by the raw view, which does not change; where
    the raw view was measured it must agree with that.
    """
    verdicts, problems = {"hidden": {}, "fixed": {}}, []
    with open(path, newline="") as f:
        for r in csv.DictReader(f):
            key = (r["sample"], r["package"])
            earlier, hidden, fixed, raw = (int(r[k]) for k in ("earlier", "hidden", "fixed", "raw"))
            if earlier < 0 or (hidden and not earlier) or (raw >= 0 and earlier != (hidden or raw)):
                problems.append(r)
            if raw < 0 and not hidden:
                raw = earlier
            if raw < 0 and not fixed:
                problems.append(r)
            verdicts["hidden"][key] = bool(hidden or raw == 1)
            verdicts["fixed"][key] = bool(fixed or raw == 1)
    return verdicts, problems


def leave_out(packages, data, corpus, orders, calm, missed):
    """
    Judges every part of the five with the order, window and threshold chosen
    inside the other four, as v15 does. Returns (numbers flagged among calm,
    missed and all other scored packages, what was chosen).
    """
    judge.ORDERS = orders
    flagged, chosen = set(), []
    for out in range(PARTS):
        inner = {}
        for other in range(PARTS):
            if other != out:
                rows = judge.read_scores(data, corpus, "parts_%d_%d" % tuple(sorted((out, other))))
                inner.update({i: r for i, r in rows.items() if packages[i]["part"] == other})
        setting, threshold, inside = judge.choose(corpus, inner, [i for i in calm if packages[i]["part"] != out],
                                                  [i for i in missed if packages[i]["part"] != out])
        chosen.append({"part": out, "order": setting[0], "window": setting[1], "threshold": round(threshold, 4),
                       "caught_inside": inside})
        rows = judge.read_scores(data, corpus, "parts_%d" % out)
        flagged |= {i for i, r in rows.items() if packages[i]["part"] == out and judge.value(r, setting) > threshold}
    return flagged, chosen


def script_flags(args):
    """
    Returns the numbers of the packages that v19's model of install scripts
    flags in the five parts. It reads no JavaScript, so no view changes it, and
    it was built on what the scanner missed before v19.
    """
    packages = load_json(os.path.join(args.scripts, "packages.json"))
    missed_names = {p for (side, p), flagged in earlier_verdicts(args.earlier).items() if side == "malware" and not flagged}
    missed = [i for i, p in enumerate(packages) if p["side"] == "malware" and p["folder"] in missed_names and p["script"]]
    calm = [i for i, p in enumerate(packages) if p["side"] == "benign_scripts" and p["script"]]
    counted = [dict(p, part=-1 if p["part"] is None else p["part"]) for p in packages]
    return leave_out(counted, args.scripts, "scripts", (3, 4, 6), calm, missed)


def earlier_verdicts(path):
    """Returns {(sample, package): flagged} by rule R1 from calibrate's CSV of v13."""
    with open(path, newline="") as f:
        return {(r["sample"], r["package"]): r["R1"] == "1" for r in csv.DictReader(f)
                if r["held_out"] == "name" or r["sample"] == "benign"}


def judge_view(args, packages, verdict, data, orders, scripts):
    """Returns what the scanner flags with one view: the distance, the count model of that view and the script model."""
    number = {(p["side"], p["folder"]): i for i, p in enumerate(packages)}
    sampled = {side: [number[k] for k in verdict if k[0] == side] for side in ("malware", "benign")}
    distance = {number[k] for k, flagged in verdict.items() if flagged}
    missed = [i for i in sampled["malware"] if i not in distance]
    calm = [i for i in sampled["benign"] if i not in distance]
    habits, chosen = leave_out(packages, data, "js", orders, calm, missed)
    flagged = distance | habits | scripts
    result = {"distance": {side: rate(len(distance & set(own)), len(own)) for side, own in sampled.items()},
              "count_model_adds": {"malware": len(habits & set(missed)), "benign": len(habits & set(calm))},
              "script_model_adds": {"malware": len((scripts - habits) & set(missed)), "benign": len((scripts - habits) & set(calm))},
              "all": {side: rate(len(flagged & set(own)), len(own)) for side, own in sampled.items()}, "chosen": chosen}
    return result, {side: {i for i in own if i in flagged} for side, own in sampled.items()}, sampled


def part_one(args):
    """
    Judges the fixed view against its limits, which move with the old view when
    that gives other numbers than v19's, and writes who is flagged by each.
    """
    packages = load_json(os.path.join(args.old, "packages.json"))
    verdicts, problems = read_views(args.views)
    scripts, _ = script_flags(args)
    old, old_flagged, _ = judge_view(args, packages, verdicts["hidden"], args.old, (3, 4, 6), scripts)
    new, new_flagged, sampled = judge_view(args, packages, verdicts["fixed"], args.work, FIXED_ORDERS, scripts)
    least = old["all"]["malware"]["count"] - LIMITS["loss"]
    most = old["all"]["benign"]["count"] + LIMITS["alarms"]
    passed = new["all"]["malware"]["count"] >= least and new["all"]["benign"]["count"] <= most
    result = {"problems": problems, "hidden_names": old, "fixed_names": new,
              "limits": {"malware_at_least": least, "benign_at_most": most}, "pass": passed and not problems}
    for side in sampled:
        result[side] = {"only_with_fixed_names": len(new_flagged[side] - old_flagged[side]),
                        "only_with_hidden_names": len(old_flagged[side] - new_flagged[side])}
    write_json(args.out, result)
    names = {"%s_%s" % (view, side): sorted(packages[i]["folder"] for i in found[side])
             for view, found in (("hidden", old_flagged), ("fixed", new_flagged)) for side in found}
    with open(os.path.join(args.work, "flagged.json"), "w") as f:
        json.dump(names, f)


def read_words(path):
    """Returns {package number: set of its words} from what package_words wrote."""
    words = {}
    with open(path, encoding="ascii") as f:
        for line in f:
            fields = line.rstrip("\n").split("\t")
            words[int(fields[0])] = set(fields[1:])
    return words


def count_points(packages, words, counted):
    """
    Returns {word: points} counted over the packages in counted: log2 of the
    share of unrelated malware groups that use the word over that of harmless
    groups, each share as (n + 0.5) / (groups + 1), only for words that at
    least MIN_GROUPS groups use, and only above 0.
    """
    groups = {"malware": set(), "benign": set()}
    users = {"malware": collections.defaultdict(set), "benign": collections.defaultdict(set)}
    for i in counted:
        side, group = packages[i]["side"], packages[i]["group"]
        groups[side].add(group)
        for word in words[i]:
            users[side][word].add(group)
    points = {}
    for word in set(users["malware"]) | set(users["benign"]):
        bad, good = users["malware"].get(word, set()), users["benign"].get(word, set())
        if len(bad | good) < MIN_GROUPS:
            continue
        value = math.log2((len(bad) + 0.5) / (len(groups["malware"]) + 1)) - math.log2((len(good) + 0.5) / (len(groups["benign"]) + 1))
        if value > 0:
            points[word] = value
    return points


def total(points, words, least):
    """Returns the sum of the points of words, leaving out words with fewer points than least."""
    return sum(points[w] for w in words if points.get(w, 0.0) >= max(least, 1e-12))


def choose_points(scores, calm, missed, wanted):
    """
    Returns the setting for the points from {least points: {package: score}}:
    the strictest budget of false alarms at which some setting still catches
    the wanted number, and there the setting that catches the most, a higher
    least when equal. When none catches enough, the widest budget counts.
    """
    best = None
    for budget in ALARM_BUDGETS:
        allowed = int(len(calm) * budget)
        options = []
        for least in LEAST_POINTS:
            top = sorted((scores[least].get(i, 0.0) for i in calm), reverse=True)
            threshold = max(top[allowed], 0.0) if len(top) > allowed else 0.0
            caught = sum(scores[least].get(i, 0.0) > threshold for i in missed)
            options.append((caught, least, threshold))
        caught, least, threshold = max(options)
        best = {"budget": budget, "least_points": least, "threshold": threshold, "caught_inside": caught}
        if caught >= wanted:
            break
    return best


def score_parts(packages, words, js, out):
    """Returns {least points: {package: score}} of the packages in part out, with the words of the parts not in hidden."""
    held, hidden = out
    points = count_points(packages, words, [i for i in js if packages[i]["part"] not in hidden])
    return {least: {i: total(points, words[i], least) for i in js if packages[i]["part"] == held} for least in LEAST_POINTS}


def part_two(args):
    """
    Judges the points in v15's five parts, words, points and threshold always
    from the other four, next to everything else the scanner has with the view
    that is the default, and writes the setting to ship.
    """
    packages = load_json(os.path.join(args.old, "packages.json"))
    words = read_words(os.path.join(args.work, "words.tsv"))
    verdicts = read_views(args.views)[0]["fixed"]
    number = {(p["side"], p["folder"]): i for i, p in enumerate(packages)}
    names = load_json(os.path.join(args.work, "flagged.json"))
    flagged = {number[(side, name)] for side in ("malware", "benign") for name in names["%s_%s" % (args.view, side)]}
    sampled = {side: [number[k] for k in verdicts if k[0] == side] for side in ("malware", "benign")}
    missed, calm = ([i for i in sampled[side] if i not in flagged] for side in ("malware", "benign"))
    js = [i for i in words if packages[i]["side"] in ("malware", "benign")]
    caught, alarms, chosen, outer = set(), set(), [], {least: {} for least in LEAST_POINTS}
    for out in range(PARTS):
        inner = {least: {} for least in LEAST_POINTS}
        for other in range(PARTS):
            if other != out:
                for least, scores in score_parts(packages, words, js, (other, {out, other})).items():
                    inner[least].update(scores)
        setting = choose_points(inner, [i for i in calm if packages[i]["part"] != out],
                                [i for i in missed if packages[i]["part"] != out], WANTED_INSIDE)
        own = score_parts(packages, words, js, (out, {out}))
        for least in LEAST_POINTS:
            outer[least].update(own[least])
        hits = {i for i, score in own[setting["least_points"]].items() if score > setting["threshold"]}
        caught |= hits & set(missed)
        alarms |= hits & set(calm)
        chosen.append(dict(setting, part=out))
    shipped = choose_points(outer, calm, missed, WANTED_INSIDE * PARTS // (PARTS - 1))
    everything = {side: {i for i in own if i in flagged} for side, own in sampled.items()}
    result = {
        "next_to": args.view, "missed_by_everything_else": len(missed), "missed_with_javascript": sum(i in words for i in missed),
        "caught": rate(len(caught), len(missed)), "caught_groups": len({packages[i]["group"] for i in caught}),
        "benign_added": rate(len(alarms), len(sampled["benign"])), "chosen": chosen, "to_ship": shipped,
        "all": {"malware": rate(len(everything["malware"] | caught), len(sampled["malware"])),
                "benign": rate(len(everything["benign"] | alarms), len(sampled["benign"]))},
        "limits": {"caught_at_least": LIMITS["gain"], "benign_added_at_most": LIMITS["points_alarms"],
                   "starters_at_most": LIMITS["starters"]},
        "pass_in_the_parts": len(caught) >= LIMITS["gain"] and len(alarms) <= LIMITS["points_alarms"]}
    write_json(args.out, result)
    details = {"caught": caught, "alarms": alarms}
    with open(os.path.join(args.work, "points_details.json"), "w") as f:
        json.dump({k: sorted(packages[i]["folder"] for i in v) for k, v in details.items()}, f, indent=1)


def c_text(word):
    """Returns word as a C string literal."""
    return '"' + word.replace("\\", "\\\\").replace('"', '\\"') + '"'


def ship_points(args):
    """
    Counts the words over all five parts and writes the points and the chosen
    threshold as C source and as a table. The threshold is the score of a
    harmless package, so it is written a little higher, by less than 0.0001:
    the order in which a sum is added up must not flag that package.
    """
    packages = load_json(os.path.join(args.old, "packages.json"))
    words = read_words(os.path.join(args.work, "words.tsv"))
    setting = load_json(args.setting)["to_ship"]
    js = [i for i in words if packages[i]["side"] in ("malware", "benign")]
    points = {w: p for w, p in count_points(packages, words, js).items() if p >= setting["least_points"]}
    order = sorted(points, key=lambda w: w.encode())
    lines = ['#include "word_points.h"', "", "static const char *const words[] = {"]
    lines += ["    %s," % c_text(w) for w in order]
    lines += ["};", "", "static const double points[] = {"]
    lines += ["    " + " ".join("%.12f," % points[w] for w in order[i:i + 8]) for i in range(0, len(order), 8)]
    threshold = (math.floor(setting["threshold"] * 10000) + 1) / 10000
    lines += ["};", "", "const word_points_data js_word_points = {", "    .words = words,", "    .points = points,",
              "    .count = sizeof words / sizeof words[0],", "    .threshold = %.4f," % threshold, "};"]
    with open(args.source, "w", newline="\n") as f:
        f.write("\n".join(lines) + "\n")
    with open(args.out, "w", newline="") as f:
        rows = csv.writer(f)
        rows.writerow(["word", "points"])
        rows.writerows([w, "%.6f" % points[w]] for w in sorted(order, key=lambda w: -points[w]))
    print(len(order), "words, threshold %.4f" % threshold)


def ship_setting(args):
    """
    Chooses the window and threshold of the count model of fixed names to ship
    by v17's rule, from scores that every package got while it was not counted,
    and writes the roles that count every package.
    """
    judge.ORDERS = FIXED_ORDERS
    packages = load_json(os.path.join(args.old, "packages.json"))
    verdict = read_views(args.views)[0]["fixed"]
    number = {(p["side"], p["folder"]): i for i, p in enumerate(packages)}
    missed = [number[k] for k, flagged in verdict.items() if k[0] == "malware" and not flagged]
    calm = [number[k] for k, flagged in verdict.items() if k[0] == "benign" and not flagged]
    scores = {}
    for part in range(PARTS):
        scores.update(judge.read_scores(args.work, "js", "parts_%d" % part))
    setting, threshold, caught = judge.choose("js", scores, calm, missed)
    with open(os.path.join(args.work, "all.roles"), "w") as f:
        f.write("".join({"malware": "m", "benign": "b"}.get(p["side"], "-") for p in packages) + "\n")
    write_json(args.out, {"order": setting[0], "window": setting[1], "threshold": round(threshold, 4), "caught": caught,
                          "missed": len(missed), "benign": len(calm),
                          "benign_flagged": sum(judge.value(scores.get(i), setting) > round(threshold, 4) for i in calm)})


def main():
    """Runs one step of measuring the fixed view and the points in v15's five parts."""
    steps = {"folds": folds, "part1": part_one, "part2": part_two, "ship-setting": ship_setting, "ship-points": ship_points}
    base = os.path.expanduser("~/pg-fixed-names")
    ap = argparse.ArgumentParser()
    ap.add_argument("step", choices=steps)
    ap.add_argument("--work", default=base + "/count", help="corpus and runs of the fixed names")
    ap.add_argument("--bin", default=base + "/bin")
    ap.add_argument("--old", default=os.path.expanduser("~/pg-count/data"), help="v15's data folder, only read")
    ap.add_argument("--scripts", default=os.path.expanduser("~/pg-install-trace/work/model"), help="v19's data, only read")
    ap.add_argument("--earlier", default=os.path.join(HERE, "..", "..", "v13", "results", "calibrate", "packages.csv"))
    ap.add_argument("--views", default=base + "/results/views.csv")
    ap.add_argument("--view", choices=["hidden", "fixed"], default="fixed", help="the default view that part 1 left")
    ap.add_argument("--setting", help="result of part 2")
    ap.add_argument("--source", help="C file to write")
    ap.add_argument("--jobs", type=int, default=2)
    ap.add_argument("--out")
    args = ap.parse_args()
    steps[args.step](args)


if __name__ == "__main__":
    main()
