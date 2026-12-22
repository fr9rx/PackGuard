"""Summarises the one final test run: per set, against v11 and against calibrate's prediction."""

import argparse
import json
import math
import os
import sys

V11_SECONDS = 2118


def wilson(k, n, z=1.96):
    """Returns the 95% Wilson interval of k/n in percent, or None when n is zero."""
    if n == 0:
        return None
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [100.0 * (c - h), 100.0 * (c + h)]


def load(path):
    """Returns the JSON object at path."""
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def rate(k, n):
    """Returns hits, total, percent and interval of k/n as a dict."""
    return {"flagged": k, "total": n, "percent": 100.0 * k / n if n else None, "interval": wilson(k, n)}


def cell(r):
    """Returns one rate as table text."""
    return "%.2f%% (%d/%d; %.2f–%.2f%%)" % (r["percent"], r["flagged"], r["total"], *r["interval"])


def prediction(rule, key):
    """Returns one of calibrate's rates in the shape of rate()."""
    r = rule[key]
    return {"flagged": r.get("caught", r.get("flagged")), "total": r["total"], "percent": r["percent"],
            "interval": r["interval"]}


def read_run(tests, old_dir, new_dir, rule):
    """Returns per category the flagged counts of both runs, the packages that changed and the scan seconds."""
    cats = {}
    for cat in sorted(d for d in os.listdir(tests) if os.path.isdir(os.path.join(tests, d))):
        names = sorted(os.listdir(os.path.join(tests, cat)))
        old_flagged = new_flagged = 0
        lost, gained = [], []
        for name in names:
            old = load(os.path.join(old_dir, cat, name + ".json"))
            new = load(os.path.join(new_dir, cat, name + ".json"))
            if new.get("rule") != rule:
                sys.exit("%s/%s was judged by %s, not %s" % (cat, name, new.get("rule"), rule))
            was, now = bool(old.get("flagged")), bool(new.get("flagged"))
            old_flagged += was
            new_flagged += now
            if was and not now:
                lost.append(name)
            if now and not was:
                gained.append(name)
        with open(os.path.join(new_dir, cat + ".done"), encoding="utf-8") as f:
            seconds = int(f.read().split()[0])
        cats[cat] = {"total": len(names), "v11": old_flagged, "v12": new_flagged, "no_longer_flagged": lost,
                     "newly_flagged": gained, "seconds": seconds}
    return cats


def main():
    """Reads the final reports, the v11 reports and calibration.json and writes JSON and Markdown."""
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--curve", required=True)
    ap.add_argument("--old", required=True)
    ap.add_argument("--new", required=True)
    ap.add_argument("--calibration", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    calibration = load(args.calibration)
    rule = calibration["rule"]
    measured = {r["rule"]: r for r in calibration["rules"]}
    cats = read_run(os.path.join(args.curve, "test"), args.old, args.new, rule)
    mal = [c for c in cats if c != "benign"]
    n_mal = sum(cats[c]["total"] for c in mal)
    n_ben = cats["benign"]["total"]
    result = {
        "rule": rule,
        "categories": cats,
        "v11": {"recall": rate(sum(cats[c]["v11"] for c in mal), n_mal),
                "false_alarms": rate(cats["benign"]["v11"], n_ben), "seconds": V11_SECONDS},
        "v12": {"recall": rate(sum(cats[c]["v12"] for c in mal), n_mal),
                "false_alarms": rate(cats["benign"]["v12"], n_ben),
                "seconds": sum(c["seconds"] for c in cats.values())},
        "predicted": {r: {"recall": prediction(measured[r], "package_recall"),
                          "false_alarms": prediction(measured[r], "false_alarms")} for r in dict.fromkeys(["R1", rule])},
        "calibrate_seconds": calibration["seconds"],
    }
    os.makedirs(args.out, exist_ok=True)
    with open(os.path.join(args.out, "final.json"), "w", encoding="utf-8") as f:
        json.dump(result, f, indent=1, sort_keys=True)

    lines = ["| | Recall (95% interval) | Benign flagged (95% interval) | Scan time |", "|---|---|---|---|"]
    lines.append("| v11, rule R1 | %s | %s | %d s |" % (
        cell(result["v11"]["recall"]), cell(result["v11"]["false_alarms"]), V11_SECONDS))
    lines.append("| v12, rule %s | %s | %s | %d s |" % (
        rule, cell(result["v12"]["recall"]), cell(result["v12"]["false_alarms"]), result["v12"]["seconds"]))
    for r, p in result["predicted"].items():
        lines.append("| calibrate's leave-one-out, %s | %s | %s | |" % (r, cell(p["recall"]), cell(p["false_alarms"])))
    lines += ["", "| Test set | v11 (R1) | v12 (%s) | No longer flagged | Newly flagged |" % rule, "|---|---|---|---|---|"]
    for name, c in cats.items():
        lines.append("| `%s` | %d/%d | %d/%d | %d | %d |" % (
            name, c["v11"], c["total"], c["v12"], c["total"], len(c["no_longer_flagged"]), len(c["newly_flagged"])))
    same = calibration["group_holdout_equals_package_holdout"]
    lines += ["", "| Rule | Package recall | %sFalse alarms |" % ("" if same else "Group recall | "),
              "|---|---|---|" + ("" if same else "---|")]
    for r in calibration["rules"]:
        lines.append("| %s%s | %s | %s%s |" % (
            r["rule"], " (chosen)" if r["rule"] == rule else "", cell(prediction(r, "package_recall")),
            "" if same else cell(prediction(r, "group_recall")) + " | ", cell(prediction(r, "false_alarms"))))
    if same:
        lines += ["", "Group recall is not listed: every group here is one package name, so holding the group out "
                      "is the same scan as holding the package out."]
    text = "\n".join(lines) + "\n"
    with open(os.path.join(args.out, "final.md"), "w", encoding="utf-8") as f:
        f.write(text)
    print(text)


if __name__ == "__main__":
    main()
