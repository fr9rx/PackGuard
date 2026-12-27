import argparse
import collections
import importlib.util
import json
import os
import random

HERE = os.path.dirname(os.path.abspath(__file__))
SPEC = importlib.util.spec_from_file_location("measure_v17", os.path.join(HERE, "..", "..", "v17", "scripts", "measure.py"))
v17 = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(v17)

BOTH_OFF, BOTH_ON = ["--trace", "0", "--script-model", "0"], ["--trace", "1", "--script-model", "1"]
MODEL_ON = ["--trace", "0", "--script-model", "1"]
PLAIN_SCAN = v17.v16.scan
OWN = v17.COUNT_FIELDS + v17.RULE_FIELDS + ("script_model", "install_trace", "flagged", "seconds")


def with_options(more):
    """Returns v16's scan() with more scan options."""
    return lambda binary, options, *rest: PLAIN_SCAN(binary, [*options, *more], *rest)


def scan_sets(args, label, more):
    """Returns {(set, package): report} of all sets with more scan options and one tiny reference."""
    v17.scan = with_options(more)
    reports = {}
    for name in sorted(d for d in os.listdir(args.sets) if os.path.isdir(os.path.join(args.sets, d))):
        for package, report in v17.quick(args, label + "_" + name, v17.folders(os.path.join(args.sets, name))).items():
            reports[(name, package)] = report
    return reports


def choose_variants(old, before, alone, new):
    """
    Returns {variant: packages it flags}: today's checks, taken from a scan
    with both parts off, each part added alone, where the model's answer comes
    from the scan alone without tracing, both as the scanner ships, and what
    the rule on started files or the keyword rule would add with a vote.
    """
    distance = {k for k in old if old[k]["flagged"]}
    js_before, js_after = ({k for k in run if run[k]["count_flagged"]} for run in (before, new))
    rule = {k for k in before if before[k]["primitive_flagged"]}
    traced_rule = {k for k in new if new[k]["script_model"]["keywords"]}
    model, model_alone = ({k for k in run if run[k]["script_model"]["flagged"]} for run in (new, alone))
    started = {k for k in new if new[k]["install_trace"]["flagged"]}
    shipped = distance | js_after | model
    return {"today": distance | js_before | rule, "script model": distance | js_before | model_alone,
            "tracing": distance | js_after | traced_rule, "as shipped": shipped,
            "with a vote for the rule on started files": shipped | started,
            "with a vote for the keyword rule": shipped | traced_rule}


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
    """Scores the six test sets once: today's checks, each part of v19 and the scanner as it ships."""
    ap = argparse.ArgumentParser()
    for name in ("bin", "sets", "old", "references", "calibration", "disjoint", "work", "out"):
        ap.add_argument("--" + name, required=True)
    args = ap.parse_args()
    before, alone, new = (scan_sets(args, label, more) for label, more in (("off", BOTH_OFF), ("model", MODEL_ON),
                                                                           ("on", BOTH_ON)))
    old = {}
    for name, package in new:
        with open(os.path.join(args.old, name, package + ".json"), encoding="utf-8") as f:
            old[(name, package)] = json.load(f)
    variants = choose_variants(old, before, alone, new)
    today, shipped = variants["today"], variants["as shipped"]
    with open(args.disjoint) as f:
        apart = {(p["set"], p["package"]) for p in json.load(f)["packages"]}
    groups = {name: {k for k in old if k[0] == name} for name in sorted({s for s, _ in old})}
    groups["all malware"] = {k for k in old if k[0] != "benign"}
    groups["malware sharing nothing"] = apart
    result = {"sets": {name: {label: v17.wilson(len(flagged & own), len(own)) for label, flagged in variants.items()}
                       for name, own in groups.items()},
              "with_an_install_script": sum(new[k]["script_model"]["score"] is not None for k in new),
              "alone": {name: v17.wilson(sum(flags(new[k]) for k in groups["all malware"]), len(groups["all malware"]))
                        for name, flags in (("script model", lambda r: r["script_model"]["flagged"]),
                                            ("keyword rule", lambda r: r["script_model"]["keywords"]))},
              "items": dict(collections.Counter(i["kind"] for r in new.values() for i in r["install_trace"]["items"])),
              "gained": sorted(map(list, shipped - today)), "lost": sorted(map(list, today - shipped))}
    changed = sorted(shipped ^ today)
    result["full_check"] = full_check(args, old, new, changed)
    with open(args.out, "w") as f:
        json.dump(result, f, indent=1)
    print(json.dumps(result, indent=1))


if __name__ == "__main__":
    main()
