import argparse
import importlib.util
import json
import os
import random

HERE = os.path.dirname(os.path.abspath(__file__))
SPEC = importlib.util.spec_from_file_location("measure_v17", os.path.join(HERE, "..", "..", "v17", "scripts", "measure.py"))
v17 = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(v17)

BOTH_ON = ["--trace", "1", "--script-model", "1"]
OWN = v17.COUNT_FIELDS + v17.RULE_FIELDS + ("script_model", "install_trace", "flagged", "seconds")


def with_options(more):
    """Returns v16's scan() with more scan options."""
    plain = v17.v16.scan
    return lambda binary, options, *rest: plain(binary, [*options, *more], *rest)


def verdicts(old, new):
    """Returns {check: packages it flags} for today's checks and the two parts of v19."""
    return {"distance": {k for k in old if old[k]["flagged"]},
            "javascript count model": {k for k in new if new[k]["count_flagged"]},
            "keyword rule": {k for k in new if new[k]["script_model"]["keywords"]},
            "script model": {k for k in new if new[k]["script_model"]["flagged"]},
            "started files": {k for k in new if new[k]["install_trace"]["flagged"]}}


def full_check(args, old, new, changed):
    """
    Scans the packages whose verdict changes and 40 random others against all
    references as the scanner ships and lists those whose report is not v13's
    plus the fields of the later checks.
    """
    picked = {package: name for name, package in changed}
    rest = sorted(k for k in old if k[1] not in picked)
    random.Random(1).shuffle(rest)
    for name, package in rest[:40]:
        picked.setdefault(package, name)
    reports = v17.v16.scan(args.bin, ["-C", args.calibration, "-j", "3", "-B", os.path.join(args.references, "benign")],
                           os.path.join(args.references, "malware"),
                           [os.path.join(args.sets, name, package) for package, name in sorted(picked.items())],
                           os.path.join(args.work, "full"))
    wrong = []
    for package, report in reports.items():
        before, fields = old[(picked[package], package)], new[(picked[package], package)]
        votes = [before["flagged"], report["count_flagged"],
                 report["script_model"]["flagged"] if "script_model" in report else report["primitive_flagged"],
                 report.get("install_trace", {"flagged": False})["flagged"]
                 and report.get("install_trace", {}).get("votes", False)]
        same = all(before.get(k) == report.get(k) for k in set(before) | set(report) if k not in OWN)
        same_model = "script_model" not in report or report["script_model"] == fields["script_model"]
        if not same or not same_model or report["flagged"] != any(votes):
            wrong.append([picked[package], package])
    return {"scanned": len(reports), "wrong": wrong}


def main():
    """Scores the six test sets once: today's checks, each part of v19 and both together."""
    ap = argparse.ArgumentParser()
    for name in ("bin", "sets", "old", "references", "calibration", "disjoint", "work", "out"):
        ap.add_argument("--" + name, required=True)
    args = ap.parse_args()
    old, new = {}, {}
    v17.scan = with_options(BOTH_ON)
    for name in sorted(d for d in os.listdir(args.sets) if os.path.isdir(os.path.join(args.sets, d))):
        for package, report in v17.quick(args, name, v17.folders(os.path.join(args.sets, name))).items():
            new[(name, package)] = report
            with open(os.path.join(args.old, name, package + ".json"), encoding="utf-8") as f:
                old[(name, package)] = json.load(f)
    by = verdicts(old, new)
    others = by["distance"] | by["javascript count model"]
    today, rule = others | by["keyword rule"], by["keyword rule"]
    variants = {"today": today, "script model": others | by["script model"], "tracing": today | by["started files"],
                "both": others | by["script model"] | by["started files"],
                "both and the keyword rule": today | by["script model"] | by["started files"]}
    with open(args.disjoint) as f:
        apart = {(p["set"], p["package"]) for p in json.load(f)["packages"]}
    groups = {name: {k for k in old if k[0] == name} for name in sorted({s for s, _ in old})}
    groups["all malware"] = {k for k in old if k[0] != "benign"}
    groups["malware sharing nothing"] = apart
    result = {"sets": {name: {label: v17.wilson(len(flagged & own), len(own)) for label, flagged in variants.items()}
                       for name, own in groups.items()},
              "with_an_install_script": sum(new[k]["script_model"]["score"] is not None for k in new),
              "script_model_alone": v17.wilson(len(by["script model"] & groups["all malware"]), len(groups["all malware"])),
              "keyword_rule_alone": v17.wilson(len(rule & groups["all malware"]), len(groups["all malware"])),
              "gained": sorted(map(list, variants["both"] - today)), "lost": sorted(map(list, today - variants["both"]))}
    changed = sorted(variants["both"] ^ today)
    result["full_check"] = full_check(args, old, new, changed)
    with open(args.out, "w") as f:
        json.dump(result, f, indent=1)
    print(json.dumps(result, indent=1))


if __name__ == "__main__":
    main()
