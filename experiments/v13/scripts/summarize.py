"""Summarises v13: calibrate's AST thresholds, the final test run against v12, and the real-tools test."""

import argparse
import json
import math
import os

MALWARE_VARIANTS = ("original", "terser", "esbuild", "obfuscator", "obfuscator-high")


def wilson(k, n, z=1.96):
    """Returns the 95% Wilson interval of k/n in percent."""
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
    return {"flagged": k, "total": n, "percent": 100.0 * k / n, "interval": wilson(k, n)}


def cell(r):
    """Returns one rate as table text."""
    return "%.1f%% (%d/%d; %.1f–%.1f%%)" % (r["percent"], r["flagged"], r["total"], *r["interval"])


def measured(r):
    """Returns one of calibrate's rates in the shape of rate()."""
    return {"flagged": r.get("caught", r.get("flagged")), "total": r["total"], "percent": r["percent"],
            "interval": r["interval"]}


def verdicts(report):
    """Returns whether a report is flagged without the AST view and with it."""
    chunks = (report.get("chunks") or []) + (report.get("normalized_chunks") or [])
    without = any(c.get("flagged") and not c.get("ignored") for c in chunks)
    return without, bool(report.get("flagged"))


def read_set(folder):
    """Returns the counts of one set of reports, the packages only the AST view flags, and the scan seconds."""
    names = sorted(n for n in os.listdir(folder) if n.endswith(".json"))
    without = with_ast = 0
    added = []
    for name in names:
        report = load(os.path.join(folder, name))
        before, after = verdicts(report)
        without += before
        with_ast += after
        if after and not before:
            match = report.get("ast_match") or {}
            added.append({"package": name[:-5], "score_ast": report.get("score_ast"), "match": match.get("file")})
    with open(folder + ".done", encoding="utf-8") as f:
        seconds = int(f.read().split()[0])
    return {"total": len(names), "without": without, "with": with_ast, "added": added, "seconds": seconds}


def calibrate_lines(calibration):
    """Returns the table of calibrate's AST thresholds as Markdown lines."""
    ast = calibration["ast"]
    base = {k: measured(v) for k, v in ast["base"].items()}
    lines = ["| AST threshold | Package recall | False alarms | Added false alarms |", "|---|---|---|---|",
             "| off (base) | %s | %s | |" % (cell(base["package_recall"]), cell(base["false_alarms"]))]
    for c in ast["candidates"]:
        alarms = measured(c["false_alarms"])
        chosen = ast["threshold"] is not None and abs(ast["threshold"] - c["threshold"]) < 1e-9
        lines.append("| %.2f%s | %s | %s | %+.2f points |" % (
            c["threshold"], " (chosen)" if chosen else "", cell(measured(c["package_recall"])), cell(alarms),
            alarms["percent"] - base["false_alarms"]["percent"]))
    return lines


def final_lines(sets):
    """Returns the final run against v12 as Markdown lines, and its totals."""
    mal = [c for n, c in sets.items() if n != "benign"]
    n_mal = sum(c["total"] for c in mal)
    ben = sets["benign"]
    totals = {
        "v12": {"recall": rate(sum(c["without"] for c in mal), n_mal), "benign": rate(ben["without"], ben["total"])},
        "v13": {"recall": rate(sum(c["with"] for c in mal), n_mal), "benign": rate(ben["with"], ben["total"])},
        "seconds": sum(c["seconds"] for c in sets.values()),
    }
    lines = ["| | Recall (95% interval) | Benign flagged (95% interval) |", "|---|---|---|"]
    for name, label in (("v12", "v12 (AST view off)"), ("v13", "v13 (AST view on)")):
        lines.append("| %s | %s | %s |" % (label, cell(totals[name]["recall"]), cell(totals[name]["benign"])))
    lines += ["", "| Test set | v12 | v13 | Scan time |", "|---|---|---|---|"]
    for name, c in sets.items():
        lines.append("| `%s` | %d/%d | %d/%d | %d s |" % (
            name, c["without"], c["total"], c["with"], c["total"], c["seconds"]))
    return lines, totals


def tools_lines(sets):
    """Returns the real-tools table as Markdown lines."""
    lines = ["| Rewritten by | Malware, view off | Malware, view on | Benign, view off | Benign, view on |",
             "|---|---|---|---|---|"]
    for v in MALWARE_VARIANTS:
        m, b = sets["malware-" + v], sets["benign-" + v]
        lines.append("| %s | %s | %s | %s | %s |" % (
            v, cell(rate(m["without"], m["total"])), cell(rate(m["with"], m["total"])),
            cell(rate(b["without"], b["total"])), cell(rate(b["with"], b["total"]))))
    return lines


def read_run(folder):
    """Returns read_set() for every finished set below folder, by name."""
    names = sorted(n[:-5] for n in os.listdir(folder) if n.endswith(".done"))
    return {n: read_set(os.path.join(folder, n)) for n in names}


def main():
    """Reads whichever results are given and writes summary.json and summary.md to --out."""
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--calibration")
    ap.add_argument("--final", help="reports of the final run, one folder per set")
    ap.add_argument("--tools", help="reports of the real-tools test, one folder per side and variant")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    result = {}
    lines = []
    if args.calibration:
        calibration = load(args.calibration)
        result["calibrate"] = {"rule": calibration["rule"], "ast": calibration["ast"],
                               "seconds": calibration["seconds"]}
        lines += ["## Calibrate", ""] + calibrate_lines(calibration)
    if args.final:
        sets = read_run(args.final)
        table, totals = final_lines(sets)
        result["final"] = {"sets": sets, "totals": totals}
        lines += ["", "## Final run", ""] + table
    if args.tools:
        sets = read_run(args.tools)
        result["tools"] = sets
        lines += ["", "## Real tools", ""] + tools_lines(sets)
    os.makedirs(args.out, exist_ok=True)
    with open(os.path.join(args.out, "summary.json"), "w", encoding="utf-8") as f:
        json.dump(result, f, indent=1, sort_keys=True)
    text = "\n".join(lines).strip() + "\n"
    with open(os.path.join(args.out, "summary.md"), "w", encoding="utf-8") as f:
        f.write(text)
    print(text)


if __name__ == "__main__":
    main()
