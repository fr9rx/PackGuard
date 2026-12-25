import argparse
import concurrent.futures
import csv
import importlib.util
import json
import os
import random

HERE = os.path.dirname(os.path.abspath(__file__))
SPEC = importlib.util.spec_from_file_location("measure_v16", os.path.join(HERE, "..", "..", "v16", "scripts", "measure.py"))
v16 = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(v16)
TINY, folders, scan, wilson = v16.TINY, v16.folders, v16.scan, v16.wilson

COUNT_FIELDS = ("count_score", "count_threshold", "count_flagged", "count_match")
RULE_FIELDS = ("primitive_score", "primitive_flagged", "primitive_hits")


def quick(args, label, packages):
    """
    Returns {package folder: report} of a known-mode scan against one tiny
    harmless reference. The count model and the script rule never look at
    references, so their fields are those of a full scan.
    """
    tiny = os.path.join(args.work, "tiny", "pkg@1.0.0")
    os.makedirs(tiny, exist_ok=True)
    with open(os.path.join(tiny, "index.js"), "w") as f:
        f.write(TINY)
    out = os.path.join(args.work, "quick", label)
    os.makedirs(out, exist_ok=True)
    pieces = [packages[i::3] for i in range(3)]
    reports = {}
    with concurrent.futures.ThreadPoolExecutor(3) as ex:
        for part in ex.map(lambda p: scan(args.bin, ["-p", "1", "-j", "1"], os.path.dirname(tiny), p, out), pieces):
            reports.update(part)
    return reports


def test_sets(args, result):
    """Measures the six test sets: v16's verdict, and that or the count model. Returns (v13 reports, quick reports)."""
    old, new = {}, {}
    for name in sorted(d for d in os.listdir(args.sets) if os.path.isdir(os.path.join(args.sets, d))):
        for package, report in quick(args, name, folders(os.path.join(args.sets, name))).items():
            new[(name, package)] = report
            with open(os.path.join(args.old, name, package + ".json"), encoding="utf-8") as f:
                old[(name, package)] = json.load(f)
    before = {k for k in old if old[k]["flagged"] or new[k]["primitive_flagged"]}
    model = {k for k in new if new[k]["count_flagged"]}
    apart = {(p["set"], p["package"]) for p in json.load(open(args.disjoint))["packages"]}
    groups = {name: {k for k in old if k[0] == name} for name in sorted({s for s, _ in old})}
    groups["all malware"] = {k for k in old if k[0] != "benign"}
    groups["malware sharing nothing"] = apart
    result["sets"] = {name: {"before": wilson(len(before & own), len(own)),
                             "after": wilson(len((before | model) & own), len(own)),
                             "model alone": wilson(len(model & own), len(own))} for name, own in groups.items()}
    changed = sorted(model - before)
    result["newly_flagged"] = [[s, p, new[(s, p)]["count_score"], new[(s, p)]["count_match"]] for s, p in changed]
    return old, new, changed


def compare_scores(args, result):
    """Compares the scanner's scores of the calibrate sample with those v15's code gave from the same counts."""
    packages = json.load(open(args.packages))
    number = {(p["side"], p["folder"]): i for i, p in enumerate(packages)}
    with open(args.scores, newline="") as f:
        scores = {int(r["package"]): float(r["o3_w1024"]) for r in csv.DictReader(f)}
    with open(args.calibrated, newline="") as f:
        sample = {(r["sample"], r["package"]) for r in csv.DictReader(f) if r["held_out"] == "name" or r["sample"] == "benign"}
    wrong = []
    for side in ("malware", "benign"):
        own = sorted(p for s, p in sample if s == side)
        for package, report in quick(args, "sample_" + side, [os.path.join(args.references, side, p) for p in own]).items():
            want, got = scores.get(number[(side, package)]), report["count_score"]
            if (want is None) != (got is None) or (want is not None and abs(want - got) > 0.0000511):
                wrong.append([side, package, want, got])
    result["same_scores"] = {"packages": len(sample), "different": wrong}


def real_tools(args, result):
    """Measures the count model on packages rewritten by real minifiers and obfuscators."""
    result["real_tools"] = {}
    for name in sorted(os.listdir(os.path.join(args.tools, "targets"))):
        got = quick(args, "tools_" + name, folders(os.path.join(args.tools, "targets", name)))
        model = {p for p, r in got.items() if r["count_flagged"]}
        before = set()
        for package in got:
            with open(os.path.join(args.tools, "reports", name, package + ".json"), encoding="utf-8") as f:
                if json.load(f)["flagged"] or got[package]["primitive_flagged"]:
                    before.add(package)
        result["real_tools"][name] = {"packages": len(got), "before": len(before), "model alone": len(model),
                                      "after": len(before | model)}


def full_check(args, old, new, changed, result):
    """
    Scans every package whose verdict changes and 40 random others against
    all references and lists those whose report is not the old one plus the
    fields of the rule and the model.
    """
    picked = {package: name for name, package in changed}
    rest = sorted(k for k in old if k[1] not in picked)
    random.Random(1).shuffle(rest)
    for name, package in rest[:40]:
        picked.setdefault(package, name)
    options = ["-C", args.calibration, "-j", "3", "-B", os.path.join(args.references, "benign")]
    reports = scan(args.bin, options, os.path.join(args.references, "malware"),
                   [os.path.join(args.sets, name, package) for package, name in sorted(picked.items())],
                   os.path.join(args.work, "full"))
    own = COUNT_FIELDS + RULE_FIELDS
    wrong = []
    for package, report in reports.items():
        before, fields = old[(picked[package], package)], new[(picked[package], package)]
        same = {k: v for k, v in report.items() if k not in own + ("flagged", "seconds")} == \
               {k: v for k, v in before.items() if k not in ("flagged", "seconds")}
        if not same or any(report.get(k) != fields.get(k) for k in own) or \
                report["flagged"] != (before["flagged"] or fields["primitive_flagged"] or fields["count_flagged"]):
            wrong.append([picked[package], package])
    result["full_check"] = {"scanned": len(reports), "wrong": wrong}


def main():
    """Measures the count model in the scanner's known mode."""
    ap = argparse.ArgumentParser()
    for name in ("bin", "sets", "old", "references", "calibration", "calibrated", "disjoint", "packages", "scores",
                 "tools", "work", "out"):
        ap.add_argument("--" + name, required=True)
    args = ap.parse_args()
    result = {}
    old, new, changed = test_sets(args, result)
    compare_scores(args, result)
    real_tools(args, result)
    full_check(args, old, new, changed, result)
    with open(args.out, "w") as f:
        json.dump(result, f, indent=1)
    print(json.dumps(result, indent=1))
    print("DONE")


if __name__ == "__main__":
    main()
