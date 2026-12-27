import argparse
import collections
import csv
import importlib.util
import json
import os
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "v15", "scripts"))
SPEC = importlib.util.spec_from_file_location("measure_v16", os.path.join(HERE, "..", "..", "v16", "scripts", "measure.py"))
v16 = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(v16)

import fetch_benign_scripts as v15
from judge import read_scores, value, wilson

BATCH = 16
LIMITS = {"malware": 20, "benign_share": 35 / 620}
OPTIONS = ["-n", "0", "--count-model", "0", "--trace", "1", "--script-model", "1", "-p", "1", "-j", "3"]


def share(count, total):
    """Returns count of total with its 95% interval."""
    return {"count": count, "of": total, "share": wilson(count, total)}


def scan(args, label, packages):
    """
    Returns {package: report} with tracing on, against one tiny harmless
    reference: the keyword rule and the count model never look at references.
    """
    tiny = os.path.join(args.work, "tiny", "pkg@1.0.0")
    os.makedirs(tiny, exist_ok=True)
    with open(os.path.join(tiny, "index.js"), "w") as f:
        f.write(v16.TINY)
    out = os.path.join(args.work, "reports", label)
    shutil.rmtree(out, ignore_errors=True)
    os.makedirs(out)
    reports = {}
    for i in range(0, len(packages), BATCH):
        batch = packages[i:i + BATCH]
        done = v16.subprocess.run([os.path.join(args.bin, "packguard"), "--mode", "known", *OPTIONS, "-d", out,
                                   os.path.dirname(tiny), *batch], capture_output=True, text=True, errors="replace")
        for path in batch:
            name = os.path.basename(path)
            name = name[:-4] if name.endswith(".tgz") else name
            report = os.path.join(out, name + ".json")
            if os.path.exists(report):
                with open(report, encoding="utf-8") as f:
                    reports[name] = json.load(f)
            else:
                print("no report for", name, [line for line in done.stderr.splitlines() if name in line][:2])
    return reports


def packed(folder):
    """Returns the sorted paths of the package files in folder."""
    return [os.path.join(folder, name) for name in sorted(os.listdir(folder)) if name.endswith(".tgz")]


def popular_names(args):
    """Returns the names on the most-downloaded list that v15 used, as folder names write them."""
    return {name.replace("/", "_") for name in v15.registry.high_impact_names(args.saved)}


def by_kind(reports):
    """Counts what the install scripts of the packages start, and why some of it cannot be read."""
    kinds, reasons = collections.Counter(), collections.Counter()
    for report in reports.values():
        items = report["install_trace"]["items"]
        kinds.update({item["kind"] for item in items} or {"nothing"})
        reasons.update({item["reason"] for item in items if item["kind"] == "unread"})
    return {"packages_by_kind": dict(kinds), "packages_by_reason": dict(reasons)}


def flagged_benign(reports, popular):
    """Returns how many benign packages each check flags, and which."""
    checks = {"rule_on_started_files": lambda r: r["install_trace"]["flagged"],
              "keyword_rule_on_commands": lambda r: r["script_model"]["keywords"],
              "count_model_on_commands": lambda r: r["script_model"]["flagged"]}
    out = {}
    for name, flags in checks.items():
        own = sorted(p for p, r in reports.items() if flags(r))
        out[name] = {**share(len(own), len(reports)), "packages": own,
                     "on_the_most_downloaded_list": [p for p in own if p.rsplit("@", 1)[0] in popular]}
    return out


def npm_run_packages(args):
    """Writes a package.json with the scripts and main file of every saved package that uses npm run, and returns the folders."""
    with open(args.kinds) as f:
        wanted = {p.replace("/", "_") for p in json.load(f)["npm run"]["packages"]}
    root = os.path.join(args.work, "npm_run")
    shutil.rmtree(root, ignore_errors=True)
    folders = []
    for name in os.listdir(os.path.join(args.saved, "metadata")):
        with open(os.path.join(args.saved, "metadata", name)) as f:
            doc = json.load(f)
        for version, manifest in (doc.get("versions") or {}).items():
            folder = "%s@%s" % (doc["name"].replace("/", "_"), version)
            if folder in wanted:
                folders.append(os.path.join(root, folder))
                os.makedirs(folders[-1])
                with open(os.path.join(folders[-1], "package.json"), "w") as f:
                    json.dump({k: manifest[k] for k in ("scripts", "main") if k in manifest}, f)
    return sorted(folders)


def benign(args):
    """Measures the benign packages that only start a .js file, and next to them the three other kinds."""
    popular = popular_names(args)
    with open(args.kinds) as f:
        kinds = json.load(f)
    others = scan(args, "others", packed(os.path.join(args.packages, "others")))
    npm_run = scan(args, "npm_run", npm_run_packages(args))
    result = {"starters": scan(args, "starters", packed(os.path.join(args.packages, "starters")))}
    for name in ("shell file", "node on another name"):
        wanted = {p.replace("/", "_") for p in kinds[name]["packages"]}
        result[name] = {p: r for p, r in others.items() if p in wanted}
    result["npm run"] = npm_run
    out = {}
    for name, reports in result.items():
        out[name] = {**flagged_benign(reports, popular), **by_kind(reports)}
        if name != "starters":
            out[name]["keyword_rule_today"] = share(kinds[name]["flagged_by_the_keyword_rule"], kinds[name]["scripts"])
    count = out["starters"]["rule_on_started_files"]["count"]
    out["pass"] = count <= LIMITS["benign_share"] * len(result["starters"])
    with open(args.out, "w") as f:
        json.dump(out, f, indent=1)
    print(json.dumps(out, indent=1))


def malware(args):
    """
    Measures the calibrate packages that all of today's checks miss, each on
    its original archive when there is one in --archives, otherwise on its
    stored copy, and what both parts catch together among all 498 that distance
    misses. The count model's verdicts are those of the five parts.
    """
    with open(args.left) as f:
        left = json.load(f)
    archives = {os.path.basename(p)[:-4]: p for p in packed(args.archives)} if args.archives else {}
    reports = scan(args, "malware", [archives.get(row["folder"], row["path"]) for row in left])
    caught = sorted(p for p, r in reports.items() if r["install_trace"]["flagged"])
    with open(args.model_details) as f:
        model = set(json.load(f)["caught"])
    with open(os.path.join(args.data, "packages.json")) as f:
        packages = json.load(f)
    number = {p["folder"]: i for i, p in enumerate(packages) if p["side"] == "malware"}
    with open(args.js_setting) as f:
        js = json.load(f)
    scores = {}
    for part in range(5):
        scores.update(read_scores(args.data, "js", "parts_%d" % part))
    with open(args.calibrated, newline="") as f:
        sample = [r for r in csv.DictReader(f) if r["sample"] == "malware" and r["held_out"] == "name"]
    far = {r["package"] for r in sample if r["R1"] != "1"}
    by_js = {p for p in far if value(scores.get(number[p]), (js["order"], js["window"])) > js["threshold"]}
    with open(args.targets) as f:
        by_rule = far - {packages[i]["folder"] for i in json.load(f)["missed"]}
    today, both = by_rule | by_js, by_js | model | set(caught)
    near = len(sample) - len(far)
    kinds = collections.Counter(row["kind"] for row in left)
    out = {"missed_by_todays_checks": len(left), "kinds": dict(kinds), "on_original_archives": len(archives),
           "caught_by_the_rule_on_started_files": len(caught), "packages": caught,
           "caught_by_kind": dict(collections.Counter(row["kind"] for row in left if row["folder"] in set(caught))),
           **by_kind(reports), "missed_by_distance": len(far),
           "of_them_caught_today": share(len(today), len(far)), "of_them_caught_with_both_parts": share(len(both), len(far)),
           "gained": len(both - today), "lost": len(today - both),
           "sample_caught_today": share(near + len(today), len(sample)),
           "sample_caught_with_both_parts": share(near + len(both), len(sample)),
           "sample_caught_with_the_keyword_rule_kept": share(near + len(both | by_rule), len(sample)),
           "pass": len(caught) >= LIMITS["malware"]}
    with open(args.out, "w") as f:
        json.dump(out, f, indent=1)
    print(json.dumps(out, indent=1))


def main():
    """Measures the keyword rule on the files that install scripts start."""
    base, home = os.path.expanduser("~/pg-install-trace"), os.path.expanduser
    experiments = os.path.join(HERE, "..", "..")
    ap = argparse.ArgumentParser()
    ap.add_argument("side", choices=["benign", "malware"])
    ap.add_argument("--work", default=base + "/work/started")
    ap.add_argument("--bin", default=base + "/bin")
    ap.add_argument("--packages", default=base + "/benign_tgz")
    ap.add_argument("--kinds", default=base + "/results/saved_kinds.json")
    ap.add_argument("--saved", default=home("~/pg-count/scripts-data"), help="v15's registry data, only read")
    ap.add_argument("--data", default=home("~/pg-count/data"), help="v15's data folder, only read")
    ap.add_argument("--targets", default=home("~/pg-grammar/work/targets.json"), help="v18's list, only read")
    ap.add_argument("--left", default=base + "/work/started/left.json")
    ap.add_argument("--archives", help="folder with original archives as .tgz")
    ap.add_argument("--model-details", default=base + "/work/model/details.json")
    ap.add_argument("--js-setting", default=os.path.join(experiments, "v17", "results", "setting.json"))
    ap.add_argument("--calibrated", default=os.path.join(experiments, "v13", "results", "calibrate", "packages.csv"))
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    {"benign": benign, "malware": malware}[args.side](args)


if __name__ == "__main__":
    main()
