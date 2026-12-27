import argparse
import collections
import concurrent.futures
import csv
import hashlib
import json
import os
import random
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "v15", "scripts"))

import judge
import run_folds
from prepare import MIN_SHARED, PARTS, SCRIPTS_FILE, SPACE, authored_scripts, norm_name
from build_dataset import trivial_scripts

SEED = 19
LIMITS = {"caught": 183, "benign": 18, "new_share": 0.01}
NEW_SIDES = ("benign_scripts", "measured")


def content_key(text):
    """Returns the hash v15 groups files by, whitespace ignored, or None for a text shorter than MIN_SHARED bytes."""
    text = text.translate(None, SPACE)
    return hashlib.sha256(text).hexdigest() if len(text) >= MIN_SHARED else None


def script_text(package):
    """Returns the install scripts of a package as saved."""
    with open(os.path.join(package["path"], SCRIPTS_FILE), "rb") as f:
        return f.read()


def new_packages(args, known):
    """Writes the scripts of the randomly drawn packages, half of them to be counted, and returns their entries."""
    rows, skipped = [], collections.Counter()
    with open(os.path.join(args.random, "benign_scripts_random.jsonl"), encoding="utf-8") as f:
        for line in f:
            row = json.loads(line)
            text = authored_scripts(row, os.path.join(args.random, "metadata")).encode("utf-8")
            if not text:
                skipped["only the line npm adds"] += 1
            elif trivial_scripts(text):
                skipped["only starts a .js file"] += 1
            elif norm_name(row["name"]) in known:
                skipped["already in v15's scripts"] += 1
            else:
                rows.append((row, text))
    rows.sort(key=lambda r: r[0]["name"])
    random.Random(SEED).shuffle(rows)
    packages = []
    for i, (row, text) in enumerate(rows):
        folder = "%s@%s" % (row["name"].replace("/", "_"), row["version"])
        path = os.path.join(args.work, "random_scripts", folder)
        os.makedirs(path, exist_ok=True)
        with open(os.path.join(path, SCRIPTS_FILE), "wb") as f:
            f.write(text)
        packages.append({"side": NEW_SIDES[i % 2], "folder": folder, "name": norm_name(row["name"]), "path": path,
                         "date": row["published"], "js": 0, "script": 1, "trivial_script": 0, "drawn": 1})
    return packages, dict(skipped)


def give_parts(packages, old_count):
    """
    Gives every new package the part of the older packages that share its name
    or text, or else one at random together with the new ones that share its
    text. One that shares with two parts gets none and is not counted.
    """
    parts = collections.defaultdict(set)
    for p in packages[:old_count]:
        parts["name:" + p["name"]].add(p["part"])
        key = content_key(script_text(p)) if p["script"] else None
        if key:
            parts[key].add(p["part"])
    draw = random.Random(SEED)
    for p in packages[old_count:]:
        key = content_key(script_text(p))
        found = parts["name:" + p["name"]] | (parts[key] if key else set())
        if not found:
            found = {draw.randrange(PARTS)}
            if key:
                parts[key] |= found
        p["part"] = min(found) if len(found) == 1 else None


def prepare(args):
    """Adds the new packages to v15's, writes the lists of all scripts and turns them into a corpus."""
    with open(os.path.join(args.old, "packages.json")) as f:
        packages = json.load(f)
    old_count = len(packages)
    added, skipped = new_packages(args, {p["name"] for p in packages if p["side"] == "benign_scripts"})
    packages += added
    give_parts(packages, old_count)
    for p in packages:
        if p["side"] == "benign_scripts" and p["part"] is None:
            p["side"] = "left_out"
    with open(os.path.join(args.work, "packages.json"), "w") as f:
        json.dump(packages, f, indent=0)
    with open(os.path.join(args.work, "scripts.list"), "w") as f:
        for i, p in enumerate(packages):
            if p["script"]:
                f.write("%d\t%s\n" % (i, os.path.join(p["path"], SCRIPTS_FILE)))
    done = subprocess.run([os.path.join(args.bin, "script_symbols"), os.path.join(args.work, "scripts.list"),
                           os.path.join(args.work, "scripts")], capture_output=True, text=True, check=True)
    sides = collections.Counter(p["side"] for p in packages if p["script"])
    print(json.dumps({"skipped": skipped, "with_a_script": sides, "corpus": done.stdout.strip()}, indent=1))


def folds(args):
    """Counts and scores the five runs that hold out one part and the ten that hold out two, as v15 did."""
    with open(os.path.join(args.work, "packages.json")) as f:
        packages = json.load(f)
    scored = run_folds.sampled(args.calibrated)
    os.makedirs(os.path.join(args.work, "runs"), exist_ok=True)
    letters = [run_folds.side_letter(p, "scripts") for p in packages]

    def run(job):
        """Runs count_score with one or two parts held out."""
        name, role = job
        base = os.path.join(args.work, "runs", "scripts_" + name)
        with open(base + ".roles", "w") as f:
            f.write("".join(role(p, letter) if letter else "-" for p, letter in zip(packages, letters)) + "\n")
        subprocess.run([os.path.join(args.count_score), os.path.join(args.work, "scripts"), base + ".roles",
                        base + ".csv", "1", *run_folds.WINDOWS["scripts"]], check=True, stdout=subprocess.DEVNULL)

    counted = [p for p in packages if p["part"] is not None]
    with concurrent.futures.ThreadPoolExecutor(3) as pool:
        list(pool.map(run, run_folds.fold_runs(counted, scored)))
    print("15 runs done")


def load_sides(args):
    """Returns (packages, numbers of the missed calibrate packages with a script, the counted benign ones)."""
    with open(os.path.join(args.work, "packages.json")) as f:
        packages = json.load(f)
    missed_names = set()
    with open(args.calibrated, newline="") as f:
        for r in csv.DictReader(f):
            if r["sample"] == "malware" and r["held_out"] == "name" and r["R1"] != "1":
                missed_names.add(r["package"])
    missed = [i for i, p in enumerate(packages) if p["side"] == "malware" and p["folder"] in missed_names and p["script"]]
    calm = [i for i, p in enumerate(packages) if p["side"] == "benign_scripts" and p["script"]]
    return packages, missed, calm


def choose_setting(args):
    """Chooses the setting to ship from scores every package got while it was not counted, and writes all roles."""
    packages, missed, calm = load_sides(args)
    scores = {}
    for part in range(PARTS):
        scores.update(judge.read_scores(args.work, "scripts", "parts_%d" % part))
    setting, threshold, _ = judge.choose("scripts", scores, calm, missed)
    letters = {"malware": "m", "benign_scripts": "b"}
    with open(os.path.join(args.work, "all.roles"), "w") as f:
        f.write("".join(letters.get(p["side"], "-") for p in packages) + "\n")
    chosen = {"order": setting[0], "window": setting[1], "threshold": round(threshold, 4)}
    with open(os.path.join(args.work, "setting.json"), "w") as f:
        json.dump(chosen, f)
    print(chosen["order"], chosen["window"], "%.4f" % chosen["threshold"])


def share(count, total):
    """Returns count of total with its 95% interval."""
    return {"count": count, "of": total, "share": judge.wilson(count, total)}


def result(args):
    """
    Judges the count model against its limits: the five parts, each with the
    setting chosen inside the other four, and the shipped model on the half of
    the new packages that was never counted.
    """
    packages, missed, calm = load_sides(args)
    with open(os.path.join(args.work, "scores.csv"), newline="") as f:
        shipped = {int(r["package"]): r for r in csv.DictReader(f)}
    chosen, caught, alarms = [], set(), set()
    for out in range(PARTS):
        inner = {}
        for other in range(PARTS):
            if other != out:
                rows = judge.read_scores(args.work, "scripts", "parts_%d_%d" % tuple(sorted((out, other))))
                inner.update({i: r for i, r in rows.items() if packages[i]["part"] == other})
        setting, threshold, inside = judge.choose("scripts", inner, [i for i in calm if packages[i]["part"] != out],
                                                  [i for i in missed if packages[i]["part"] != out])
        chosen.append({"part": out, "order": setting[0], "window": setting[1], "threshold": round(threshold, 4),
                       "caught_inside": inside})
        rows = judge.read_scores(args.work, "scripts", "parts_%d" % out)
        flagged = {i for i in missed + calm if packages[i]["part"] == out and judge.value(rows.get(i), setting) > threshold}
        caught |= flagged & set(missed)
        alarms |= flagged & set(calm)
    old = [i for i in calm if not packages[i].get("drawn")]
    drawn = [i for i in calm if packages[i].get("drawn")]
    measured = [i for i, p in enumerate(packages) if p["side"] == "measured"]
    new_flagged = [i for i in measured if shipped[i]["flagged"] == "1"]
    counted_texts = {content_key(script_text(packages[i])) or script_text(packages[i]) for i in calm}
    unseen = [i for i in measured
              if (content_key(script_text(packages[i])) or script_text(packages[i])) not in counted_texts]
    by_rule = {name: [i for i in group if shipped[i]["rule"] == "1"] for name, group in
               (("missed", missed), ("old", old), ("drawn", drawn), ("measured", measured))}
    result = {
        "caught": share(len(caught), len(missed)),
        "caught_by_the_keyword_rule": share(len(by_rule["missed"]), len(missed)),
        "caught_by_the_keyword_rule_whole_script": sum(shipped[i]["rule_whole"] == "1" for i in missed),
        "caught_by_the_model_only": len(caught - set(by_rule["missed"])),
        "caught_by_the_rule_only": len(set(by_rule["missed"]) - caught),
        "missed_without_a_command_of_their_own": sum(int(shipped[i]["bytes"]) == 0 for i in missed),
        "benign_flagged": share(len(alarms & set(old)), len(old)),
        "benign_flagged_by_the_keyword_rule": share(len(by_rule["old"]), len(old)),
        "benign_flagged_by_the_keyword_rule_whole_script": sum(shipped[i]["rule_whole"] == "1" for i in old),
        "drawn_counted_half_flagged": share(len(alarms & set(drawn)), len(drawn)),
        "new_flagged": share(len(new_flagged), len(measured)),
        "new_flagged_by_the_keyword_rule": share(len(by_rule["measured"]), len(measured)),
        "new_with_a_text_not_counted": share(len(set(new_flagged) & set(unseen)), len(unseen)),
        "chosen": chosen, "shipped": json.load(open(os.path.join(args.work, "setting.json")))}
    result["pass"] = (len(caught) >= LIMITS["caught"] and len(alarms & set(old)) <= LIMITS["benign"]
                      and len(new_flagged) <= LIMITS["new_share"] * len(measured))
    names = {"new_flagged": new_flagged, "benign_flagged": sorted(alarms & set(old)),
             "drawn_counted_half_flagged": sorted(alarms & set(drawn)), "caught": sorted(caught),
             "not_caught": sorted(set(missed) - caught)}
    with open(os.path.join(args.work, "details.json"), "w") as f:
        json.dump({k: [packages[i]["folder"] for i in v] for k, v in names.items()}, f, indent=1)
    with open(args.out, "w") as f:
        json.dump(result, f, indent=1)
    print(json.dumps(result, indent=1))


def names(args):
    """Writes the names, versions and dates of the randomly drawn packages with a script, and which half each is in."""
    with open(os.path.join(args.work, "packages.json")) as f:
        drawn = [p for p in json.load(f) if p.get("drawn")]
    with open(args.out, "w", newline="") as f:
        rows = csv.writer(f)
        rows.writerow(["package", "published", "half", "part"])
        for p in sorted(drawn, key=lambda p: p["folder"]):
            half = {"benign_scripts": "counted", "measured": "measured"}.get(p["side"], "left out")
            rows.writerow([p["folder"], p["date"], half, p["part"]])


def main():
    """Runs one step of building and judging the count model of install scripts."""
    steps = {"prepare": prepare, "folds": folds, "setting": choose_setting, "result": result, "names": names}
    ap = argparse.ArgumentParser()
    ap.add_argument("step", choices=steps)
    ap.add_argument("--work", required=True)
    ap.add_argument("--old", default=os.path.expanduser("~/pg-count/data"), help="v15's data folder")
    ap.add_argument("--random", default=os.path.expanduser("~/pg-install-trace/random"))
    ap.add_argument("--bin", default=os.path.expanduser("~/pg-install-trace/bin"))
    ap.add_argument("--count-score", default=os.path.expanduser("~/pg-count/bin/count_score"))
    ap.add_argument("--calibrated", required=True)
    ap.add_argument("--out")
    args = ap.parse_args()
    steps[args.step](args)


if __name__ == "__main__":
    main()
