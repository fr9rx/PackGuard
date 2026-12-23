"""Explains the AST view's verdicts in one set of runs: what it adds, what it repeats, and why it misses the rest."""

import argparse
import json
import os


def load(path):
    """Returns the JSON object at path."""
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def counted(chunks):
    """Returns the chunks that may flag a package."""
    return [c for c in chunks or [] if not c.get("ignored")]


def reason(report):
    """Returns why the AST view did not flag a report, from its closest counted chunk."""
    chunks = counted(report.get("ast_chunks"))
    if not chunks:
        return "no AST chunk of 256 bytes or more"
    if any(c["ncd"] <= report["ast_threshold"] for c in chunks):
        return "within the threshold, but not closer to malware than to benign code by the margin"
    return "above the threshold"


def describe(name, report):
    """Returns the chunks for which the AST view flagged a package, without their text."""
    keep = ("file", "start", "length", "ncd", "match", "benign_ncd", "benign_match")
    flagged = [c for c in counted(report.get("ast_chunks")) if c.get("flagged")]
    return {"package": name, "score_raw": report.get("score_raw"), "score_normalized": report.get("score_normalized"),
            "score_ast": report.get("score_ast"), "chunks": [{k: c.get(k) for k in keep} for c in flagged]}


def js_bytes(folder):
    """Returns how many bytes of JavaScript a package folder holds."""
    return sum(os.path.getsize(os.path.join(d, f)) for d, _, files in os.walk(folder)
               for f in files if f.endswith((".js", ".mjs", ".cjs")))


def read_set(folder, targets):
    """Returns how often each view flags the packages of one set, what the AST view adds, and why it misses."""
    out = {"packages": 0, "flagged_by": {"other views only": 0, "both": 0, "AST only": 0, "none": 0},
           "added": [], "missed": {}, "missed_js_bytes": []}
    for file in sorted(n for n in os.listdir(folder) if n.endswith(".json")):
        report = load(os.path.join(folder, file))
        name = file[:-5]
        other = any(c.get("flagged") for c in counted(report.get("chunks")) + counted(report.get("normalized_chunks")))
        ast = bool(report.get("ast_flagged"))
        out["packages"] += 1
        key = "both" if other and ast else "AST only" if ast else "other views only" if other else "none"
        out["flagged_by"][key] += 1
        if key == "AST only":
            out["added"].append(describe(name, report))
        if key == "none":
            why = reason(report)
            out["missed"][why] = out["missed"].get(why, 0) + 1
            if why.startswith("no AST chunk"):
                out["missed_js_bytes"].append(js_bytes(os.path.join(targets, name)))
    out["missed_js_bytes"].sort()
    return out


def main():
    """Reads every set below --reports and writes one JSON object to --out."""
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--reports", required=True, help="folder with one folder of reports per set")
    ap.add_argument("--targets", required=True, help="folder with one folder of packages per set")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    names = sorted(n[:-5] for n in os.listdir(args.reports) if n.endswith(".done"))
    result = {n: read_set(os.path.join(args.reports, n), os.path.join(args.targets, n)) for n in names}
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=1)
    for name, s in result.items():
        print(name, s["flagged_by"], "| not flagged:", s["missed"])
        for a in s["added"]:
            print("   +", a["package"], "raw", a["score_raw"], "norm", a["score_normalized"], "ast", a["score_ast"])


if __name__ == "__main__":
    main()
