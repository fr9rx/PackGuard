import argparse
import csv
import json
import math
import os
import random
import subprocess

RULE_FIELDS = ("primitive_score", "primitive_flagged", "primitive_hits")
TINY = "module.exports = function add(a, b) { return a + b; };\n" * 8


def wilson(k, n):
    """Returns 'share% (k of n; low-high%)' with the 95% Wilson interval."""
    z, p = 1.959964, k / n
    mid, half = p + z * z / (2 * n), z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n))
    low, high = (mid - half) / (1 + z * z / n), (mid + half) / (1 + z * z / n)
    return "%.1f%% (%d of %d; %.1f-%.1f%%)" % (100 * p, k, n, 100 * low, 100 * high)


def scan(binary, options, references, packages, out):
    """Scans packages into the folder out, 500 at a time, and returns {package folder: report}."""
    os.makedirs(out, exist_ok=True)
    for i in range(0, len(packages), 500):
        done = subprocess.run([binary, "scan", "--mode", "known", *options, "-d", out, references, *packages[i:i + 500]],
                              stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
        if done.returncode != 0:
            raise SystemExit("scan failed: " + done.stderr[-600:])
    reports = {}
    for path in packages:
        name = os.path.basename(path)
        with open(os.path.join(out, name + ".json"), encoding="utf-8") as f:
            reports[name] = json.load(f)
    return reports


def rule_verdicts(args, label, packages):
    """
    Returns {package folder: report} with --script-rule 1 against one tiny
    harmless reference. The rule never looks at references, so its fields are
    those of a full scan.
    """
    tiny = os.path.join(args.work, "tiny", "pkg@1.0.0")
    os.makedirs(tiny, exist_ok=True)
    with open(os.path.join(tiny, "index.js"), "w") as f:
        f.write(TINY)
    return scan(args.bin, ["--script-rule", "1", "-p", "1", "-j", "3"], os.path.dirname(tiny), packages,
                os.path.join(args.work, "rule", label))


def folders(root):
    """Returns the sorted paths of the package folders in root."""
    return [os.path.join(root, d) for d in sorted(os.listdir(root))]


def full_check(args, old, rule, changed):
    """
    Scans every package whose verdict changes and 60 random others against
    all references with the rule on. Returns how many were scanned and those
    whose report differs from the old one in more than the rule's fields and
    the verdict, or whose verdict is not 'old or rule'.
    """
    picked = {package: name for name, package in changed}
    if len(picked) != len(changed):
        raise SystemExit("two changed packages have the same folder name")
    rest = sorted(k for k in old if k[1] not in picked)
    random.Random(1).shuffle(rest)
    while rest and len(picked) < len(changed) + 60:
        name, package = rest.pop()
        picked.setdefault(package, name)
    options = ["-C", args.calibration, "--script-rule", "1", "-j", "3", "-B", os.path.join(args.references, "benign")]
    reports = scan(args.bin, options, os.path.join(args.references, "malware"),
                   [os.path.join(args.sets, name, package) for package, name in sorted(picked.items())],
                   os.path.join(args.work, "full"))
    wrong = []
    for package, report in reports.items():
        before, fields = old[(picked[package], package)], rule[(picked[package], package)]
        same = {k: v for k, v in report.items() if k not in RULE_FIELDS + ("flagged", "seconds")} == \
               {k: v for k, v in before.items() if k not in ("flagged", "seconds")}
        if not same or any(report[k] != fields[k] for k in RULE_FIELDS) or \
                report["flagged"] != (before["flagged"] or fields["primitive_flagged"]):
            wrong.append([picked[package], package])
    return len(picked), wrong


def main():
    """Measures --script-rule 1 on the test sets, on the calibrate sample and on benign install scripts."""
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", required=True)
    ap.add_argument("--sets", required=True)
    ap.add_argument("--old", required=True, help="reports of the last version, one folder per set")
    ap.add_argument("--references", required=True)
    ap.add_argument("--calibration", required=True)
    ap.add_argument("--calibrated", required=True, help="packages.csv of v13's calibrate run")
    ap.add_argument("--disjoint", required=True, help="v14's list of test packages that share nothing with the references")
    ap.add_argument("--benign-scripts", required=True)
    ap.add_argument("--work", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--full", action="store_true", help="also scan a sample against all references")
    args = ap.parse_args()

    old, rule, result = {}, {}, {"sets": {}}
    for name in sorted(d for d in os.listdir(args.sets) if os.path.isdir(os.path.join(args.sets, d))):
        for package, report in rule_verdicts(args, name, folders(os.path.join(args.sets, name))).items():
            rule[(name, package)] = report
            with open(os.path.join(args.old, name, package + ".json"), encoding="utf-8") as f:
                old[(name, package)] = json.load(f)
    before = {k for k, r in old.items() if r["flagged"]}
    after = before | {k for k, r in rule.items() if r["primitive_flagged"]}
    for name in sorted({s for s, _ in old}):
        own = [k for k in old if k[0] == name]
        result["sets"][name] = {"before": wilson(len(before & set(own)), len(own)),
                                "after": wilson(len(after & set(own)), len(own))}
    malware = {k for k in old if k[0] != "benign"}
    result["malware"] = {"before": wilson(len(before & malware), len(malware)),
                         "after": wilson(len(after & malware), len(malware))}
    apart = {(p["set"], p["package"]) for p in json.load(open(args.disjoint))["packages"]}
    if not apart <= malware:
        raise SystemExit("the list of packages that share nothing does not fit the test sets")
    result["malware_sharing_nothing"] = {"before": wilson(len(before & apart), len(apart)),
                                         "after": wilson(len(after & apart), len(apart))}
    changed = sorted(after - before)
    result["newly_flagged"] = [[s, p, rule[(s, p)]["primitive_hits"]] for s, p in changed]
    still = sorted(malware - after)
    result["still_missed"] = [[s, p, sorted({c["kind"] for c in old[(s, p)]["chunks"]})] for s, p in still]

    with open(args.calibrated, newline="") as f:
        rows = [r for r in csv.DictReader(f) if r["held_out"] == "name" or r["sample"] == "benign"]
    for side in ("malware", "benign"):
        own = {r["package"]: r["R1"] == "1" for r in rows if r["sample"] == side}
        got = rule_verdicts(args, "calibrate_" + side, [os.path.join(args.references, side, p) for p in sorted(own)])
        both = {p for p in own if own[p] or got[p]["primitive_flagged"]}
        result["calibrate_" + side] = {"before": wilson(sum(own.values()), len(own)), "after": wilson(len(both), len(own))}

    got = rule_verdicts(args, "benign_scripts", folders(args.benign_scripts))
    hits = sorted(p for p, r in got.items() if r["primitive_flagged"])
    result["benign_scripts"] = {"flagged": wilson(len(hits), len(got)), "packages": [[p, got[p]["primitive_hits"]] for p in hits]}

    if args.full:
        count, wrong = full_check(args, old, rule, changed)
        result["full_check"] = {"scanned": count, "wrong": wrong}
    os.makedirs(os.path.dirname(args.out), exist_ok=True)
    with open(args.out, "w") as f:
        json.dump(result, f, indent=1)
    print(json.dumps(result, indent=1))


if __name__ == "__main__":
    main()
