"""Recomputes Stage 1 verdicts from existing reports for several normalised-chunk minimums."""

import argparse
import json
import math
import os
import sys


def wilson(k, n, z=1.96):
    """Returns the 95% Wilson interval of k/n in percent, or None when n is zero."""
    if n == 0:
        return None
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [100.0 * (c - h), 100.0 * (c + h)]


def expected_sets(test_manifest):
    """Returns the malware test folders per category and the benign test folders."""
    cats = {}
    for item in test_manifest["malware"]:
        cats.setdefault("%s_%s" % (item["set"], item["category"]), []).append(item["dir"])
    return {k: sorted(v) for k, v in cats.items()}, sorted(test_manifest["benign"])


def verdict(report, minimum):
    """
    Returns whether a package is flagged when normalised chunks shorter than
    minimum bytes are left out: a non-ignored flagged raw chunk, a flagged
    normalised chunk of at least minimum bytes, or the primitive rule.
    """
    for c in report.get("chunks") or []:
        if c.get("flagged") and not c.get("ignored"):
            return True
    for c in report.get("normalized_chunks") or []:
        if c.get("flagged") and c.get("length", 0) >= minimum:
            return True
    return bool(report.get("primitive_flagged"))


def load_reports(report_dir, dirs):
    """Returns {folder: report} for every expected folder that has a readable report."""
    out = {}
    for name in dirs:
        path = os.path.join(report_dir, name + ".json")
        try:
            with open(path, encoding="utf-8") as f:
                out[name] = json.load(f)
        except (OSError, ValueError):
            continue
    return out


def sweep_run(run_dir, mal_cats, benign_dirs, minima):
    """
    Returns the sweep of one run: per minimum, flagged counts per category,
    malware and benign totals and the packages whose verdict changes from
    minimum 0. Exits with an error when minimum 0 does not reproduce a
    package's stored verdict or a report is missing.
    """
    cats = dict(mal_cats)
    cats["benign"] = benign_dirs
    reports = {}
    for cat, dirs in cats.items():
        reports[cat] = load_reports(os.path.join(run_dir, "reports", cat), dirs)
        if len(reports[cat]) != len(dirs):
            sys.exit("%s/%s: %d of %d reports readable" % (run_dir, cat, len(reports[cat]), len(dirs)))
        for name, rep in reports[cat].items():
            if verdict(rep, 0) != bool(rep.get("flagged")):
                sys.exit("%s/%s/%s: minimum 0 does not reproduce the stored verdict" % (run_dir, cat, name))
    result = {}
    for m in minima:
        per_cat = {}
        changed = {}
        for cat, reps in reports.items():
            flagged = 0
            lost = []
            for name, rep in sorted(reps.items()):
                v = verdict(rep, m)
                flagged += v
                if rep.get("flagged") and not v:
                    lost.append(name)
            per_cat[cat] = {"flagged": flagged, "total": len(reps)}
            if lost:
                changed[cat] = lost
        mal_flagged = sum(per_cat[c]["flagged"] for c in mal_cats)
        mal_total = sum(per_cat[c]["total"] for c in mal_cats)
        ben = per_cat["benign"]
        result[str(m)] = {
            "categories": per_cat,
            "malware_flagged": mal_flagged,
            "malware_total": mal_total,
            "recall": 100.0 * mal_flagged / mal_total,
            "recall_ci": wilson(mal_flagged, mal_total),
            "benign_flagged": ben["flagged"],
            "benign_total": ben["total"],
            "false_alarms": 100.0 * ben["flagged"] / ben["total"],
            "false_alarms_ci": wilson(ben["flagged"], ben["total"]),
            "unflagged_vs_0": changed,
        }
    return result, reports


def expected_verdicts(reports, minimum):
    """Returns {category: {folder: flagged}} for one minimum."""
    return {cat: {name: verdict(rep, minimum) for name, rep in sorted(reps.items())}
            for cat, reps in reports.items()}


def render_md(sweep, mal_cats):
    """Returns the sweep as Markdown tables, one per run."""
    lines = []
    for run, rows in sweep.items():
        lines.append("## %s" % run)
        lines.append("")
        head = ["Minimum (B)", "Recall % (95% CI)", "Malware flagged"]
        head += [c for c in sorted(mal_cats)]
        head += ["False alarms % (95% CI)", "Benign flagged", "Malware lost vs 0", "Benign removed vs 0"]
        lines.append("| " + " | ".join(head) + " |")
        lines.append("|" + "---|" * len(head))
        base = rows["0"]
        for m, r in rows.items():
            cells = [m, "%.1f (%.1f–%.1f)" % (r["recall"], r["recall_ci"][0], r["recall_ci"][1]),
                     "%d/%d" % (r["malware_flagged"], r["malware_total"])]
            cells += ["%d/%d" % (r["categories"][c]["flagged"], r["categories"][c]["total"])
                      for c in sorted(mal_cats)]
            cells += ["%.2f (%.2f–%.2f)" % (r["false_alarms"], r["false_alarms_ci"][0], r["false_alarms_ci"][1]),
                      "%d/%d" % (r["benign_flagged"], r["benign_total"]),
                      str(base["malware_flagged"] - r["malware_flagged"]),
                      str(base["benign_flagged"] - r["benign_flagged"])]
            lines.append("| " + " | ".join(cells) + " |")
        lines.append("")
    return "\n".join(lines)


def main():
    """Runs the sweep over the given runs and writes JSON, Markdown and expected verdicts."""
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--curve", default=os.path.expanduser("~/pg-curve"))
    ap.add_argument("--seed", default="20261114")
    ap.add_argument("--runs", nargs="+", default=["p100", "p125"])
    ap.add_argument("--minima", nargs="+", type=int, default=[0, 32, 64, 128, 256])
    ap.add_argument("--expect", type=int, default=256)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    with open(os.path.join(args.curve, "test", "manifest.json"), encoding="utf-8") as f:
        test_manifest = json.load(f)
    mal_cats, benign_dirs = expected_sets(test_manifest)
    os.makedirs(args.out, exist_ok=True)
    sweep = {}
    for run in args.runs:
        run_dir = os.path.join(args.curve, "seed" + args.seed, run)
        sweep[run], reports = sweep_run(run_dir, mal_cats, benign_dirs, args.minima)
        if args.expect in args.minima:
            with open(os.path.join(args.out, "expected_%s_m%d.json" % (run, args.expect)), "w",
                      encoding="utf-8") as f:
                json.dump(expected_verdicts(reports, args.expect), f, indent=1, sort_keys=True)
    with open(os.path.join(args.out, "sweep.json"), "w", encoding="utf-8") as f:
        json.dump(sweep, f, indent=1, sort_keys=True)
    md = render_md(sweep, mal_cats)
    with open(os.path.join(args.out, "sweep.md"), "w", encoding="utf-8") as f:
        f.write(md + "\n")
    print(md)


if __name__ == "__main__":
    main()
