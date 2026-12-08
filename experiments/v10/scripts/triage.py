import argparse
import csv
import json
import os
import re
import sys

SHORT_BYTES = 256
TEMPLATE_NCD = 0.30
CONFIG_NAME = re.compile(
    r"(^|/)(next|nuxt|vite|vitest|webpack|rollup|postcss|tailwind|babel|jest|eslint|prettier|"
    r"svelte|astro|tsup|playwright|karma|metro|craco|commitlint|stylelint|remix|gatsby-[a-z]+|"
    r"ecosystem|vue)\.config\.[cm]?[jt]s$|(^|/)\.?(eslintrc|babelrc|prettierrc)(\.[cm]?js)?$"
)


def load_reports(report_dir):
    """Returns a dict mapping each report's package id (file name without .json) to its parsed JSON."""
    reports = {}
    for name in sorted(os.listdir(report_dir)):
        if not name.endswith(".json"):
            continue
        with open(os.path.join(report_dir, name), encoding="utf-8") as f:
            reports[name[:-5]] = json.load(f)
    return reports


def flagged_ids(reports):
    """Returns the sorted package ids whose package-level flag is set, as summarize_curve.py counts them."""
    return sorted(pid for pid, r in reports.items() if isinstance(r, dict) and r.get("flagged"))


def minified_text(text):
    """Returns True when text looks minified or bundled: very long lines or almost no line breaks."""
    if not text:
        return False
    lines = text.split("\n")
    longest = max(len(line) for line in lines)
    return longest >= 1000 or (len(text) >= 2000 and len(text) / len(lines) >= 300)


def read_source(test_root, pid, rel):
    """Returns the text of a benign test file, or an empty string when it cannot be read."""
    path = os.path.join(test_root, pid, rel)
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return ""


def ref_package(match_file):
    """Returns the reference package folder of a match path such as pkg@1.0.0/lib/a.js."""
    return match_file.split("/", 1)[0] if match_file else ""


def flagging_chunks(report, test_root, pid):
    """Returns the chunks that set the package flag: raw chunks that are flagged and not ignored, and
    flagged normalised chunks, each as a dict of view, file, start, length, ncd, benign_ncd, gap,
    match file and package, benign match and text (raw view only)."""
    rows = []
    for c in report.get("chunks", []):
        if not c.get("flagged") or c.get("ignored"):
            continue
        match = c.get("match", {})
        text = c.get("text", "")
        rows.append({
            "view": "raw",
            "kind": c.get("kind", ""),
            "file": c.get("file", ""),
            "start": c.get("start", 0),
            "length": len(text.encode("utf-8")),
            "ncd": c.get("ncd"),
            "benign_ncd": c.get("benign_ncd"),
            "match_file": match.get("file", ""),
            "match_start": match.get("start", 0),
            "match_package": match.get("package", "") or ref_package(match.get("file", "")),
            "benign_match": c.get("benign_match", ""),
            "text": text,
        })
    for c in report.get("normalized_chunks", []):
        if not c.get("flagged"):
            continue
        rows.append({
            "view": "normalized",
            "kind": "js",
            "file": c.get("file", ""),
            "start": c.get("start", 0),
            "length": c.get("length", 0),
            "ncd": c.get("ncd"),
            "benign_ncd": c.get("benign_ncd"),
            "match_file": c.get("match", ""),
            "match_start": None,
            "match_package": ref_package(c.get("match", "")),
            "benign_match": c.get("benign_match", ""),
            "text": "",
        })
    for row in rows:
        b = row["benign_ncd"]
        row["gap"] = round(b - row["ncd"], 4) if isinstance(b, (int, float)) and b < 1e9 else None
        source = row["text"] or read_source(test_root, pid, row["file"])
        row["minified"] = minified_text(source)
        row["config_name"] = bool(CONFIG_NAME.search(row["file"]))
    return rows


def propose_cause(chunks, runs, new_refs):
    """Returns (cause number, reason) proposed from the flagging chunks of the earliest run that flagged
    the package. new_refs is the set of matched reference packages that are not in the 100% set."""
    if runs == ["p125"] and chunks and all(c["match_package"] in new_refs for c in chunks):
        return 6, "flagged only at 125% and every flagging match is a reference added at 125%"
    refs = {c["match_package"] for c in chunks}
    best = min(chunks, key=lambda c: c["ncd"])
    if best["ncd"] <= TEMPLATE_NCD and (best["config_name"] or best["length"] < SHORT_BYTES * 4):
        return 1, "near-identical match (ncd %.2f) on a config or small file" % best["ncd"]
    if all(c["minified"] for c in chunks):
        return 4, "every flagging chunk comes from minified or bundled code"
    if all(c["length"] < SHORT_BYTES for c in chunks):
        return 3, "every flagging chunk is shorter than %d bytes" % SHORT_BYTES
    if len(chunks) == 1 and len(refs) == 1:
        return 2, "one chunk matched one reference"
    return 2, "%d chunks matched %d references, none near-identical" % (len(chunks), len(refs))


def summarize(pid, runs, by_run, new_refs):
    """Returns the per-package signal row used for the tables, from the flagging chunks of each run."""
    first = runs[0]
    chunks = by_run[first]
    cause, reason = propose_cause(chunks, runs, new_refs)
    views = sorted({c["view"] for c in chunks})
    refs = sorted({c["match_package"] for c in chunks})
    best = min(chunks, key=lambda c: c["ncd"])
    gaps = [c["gap"] for c in chunks if c["gap"] is not None]
    per_run = {}
    for run in ("p100", "p125"):
        cs = by_run.get(run, [])
        per_run["chunks_" + run] = len(cs)
        per_run["norm_short_only_" + run] = bool(cs) and all(
            c["view"] == "normalized" and c["length"] < SHORT_BYTES for c in cs)
        per_run["raw_short_" + run] = any(c["view"] == "raw" and c["length"] < SHORT_BYTES for c in cs)
    return {
        "package": pid,
        "runs": "+".join(runs),
        "first_run": first,
        "flag_chunks": len(chunks),
        "views": "+".join(views),
        "files": " ".join(sorted({c["file"] for c in chunks})),
        "ref_packages": len(refs),
        "refs": " ".join(refs),
        "best_view": best["view"],
        "best_file": best["file"],
        "best_ncd": round(best["ncd"], 4),
        "best_benign_ncd": round(best["benign_ncd"], 4) if best["gap"] is not None else "",
        "best_match": best["match_file"],
        "max_gap": max(gaps) if gaps else "",
        "min_length": min(c["length"] for c in chunks),
        "max_length": max(c["length"] for c in chunks),
        "all_short": all(c["length"] < SHORT_BYTES for c in chunks),
        "all_norm_short": all(c["view"] == "normalized" and c["length"] < SHORT_BYTES for c in chunks),
        "all_minified": all(c["minified"] for c in chunks),
        "any_config": any(c["config_name"] for c in chunks),
        "single_match": len(chunks) == 1 and len(refs) == 1,
        "new_ref_at_125": any(c["match_package"] in new_refs for c in by_run.get("p125", [])),
        "proposed_cause": cause,
        "proposed_reason": reason,
        **per_run,
    }


def main():
    """Reproduces the benign false-alarm totals of the step 6 learning curve, records the signals of
    every flagged benign package, proposes a cause for each and writes the results to --out."""
    ap = argparse.ArgumentParser()
    ap.add_argument("--curve", default="~/pg-curve/seed20261114")
    ap.add_argument("--test", default="~/pg-curve/test/benign")
    ap.add_argument("--runs", nargs="+", default=["p100", "p125"])
    ap.add_argument("--expect", nargs="+", type=int, default=[69, 92])
    ap.add_argument("--total", type=int, default=600)
    ap.add_argument("--out", default="~/pg-fa-triage/out")
    args = ap.parse_args()
    curve = os.path.expanduser(args.curve)
    test_root = os.path.expanduser(args.test)
    out = os.path.expanduser(args.out)
    if len(args.expect) != len(args.runs):
        sys.exit("--expect needs one count per run")

    reports = {}
    flagged = {}
    for run, expect in zip(args.runs, args.expect):
        reports[run] = load_reports(os.path.join(curve, run, "reports", "benign"))
        flagged[run] = flagged_ids(reports[run])
        got, total = len(flagged[run]), len(reports[run])
        print("%s: %d/%d benign flagged (expected %d/%d)" % (run, got, total, expect, args.total))
        if got != expect or total != args.total:
            sys.exit("totals do not reproduce the step 6 result for " + run)

    ref_root = os.path.join(curve, args.runs[0], "malware")
    if not os.path.isdir(ref_root):
        sys.exit("reference folder missing, cannot tell new references apart: " + ref_root)
    base_refs = set(os.listdir(ref_root))
    union = sorted(set().union(*flagged.values()))
    detail = []
    rows = []
    for pid in union:
        runs = [run for run in args.runs if pid in flagged[run]]
        by_run = {run: flagging_chunks(reports[run][pid], test_root, pid) for run in runs}
        new_refs = {c["match_package"] for cs in by_run.values() for c in cs if c["match_package"] not in base_refs}
        row = summarize(pid, runs, by_run, new_refs)
        rows.append(row)
        detail.append({"package": pid, "runs": runs, "summary": row, "chunks": by_run})

    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "triage_detail.json"), "w", encoding="utf-8") as f:
        json.dump(detail, f, indent=1)
    with open(os.path.join(out, "triage_signals.csv"), "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)
    both = sum(1 for r in rows if "+" in r["runs"])
    print("union %d: both %d, only %s %d, only %s %d" % (
        len(rows), both, args.runs[0], sum(1 for r in rows if r["runs"] == args.runs[0]),
        args.runs[-1], sum(1 for r in rows if r["runs"] == args.runs[-1])))
    for run in args.runs:
        counts = {}
        for r in rows:
            if run in r["runs"].split("+"):
                counts[r["proposed_cause"]] = counts.get(r["proposed_cause"], 0) + 1
        print(run, "proposed causes:", dict(sorted(counts.items())), "sum", sum(counts.values()))


if __name__ == "__main__":
    main()
