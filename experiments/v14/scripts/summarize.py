"""Summarises v14: the choice of mode, the final run next to v13, the real tools, the cost and the cleaning itself."""

import argparse
import json
import math
import os
import re

VARIANTS = ("original", "v5.12.2-default", "v2.19.1-default", "v5.12.2-base64-flat", "v5.12.2-high")
BASE_CAUGHT = 1502
ONLY_NEEDS = 1482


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
    return {"flagged": k, "total": n, "percent": 100.0 * k / n if n else None,
            "interval": wilson(k, n) if n else None}


def cell(r):
    """Returns one rate as table text."""
    if not r["total"]:
        return "-"
    return "%.1f%% (%d/%d; %.1f–%.1f%%)" % (r["percent"], r["flagged"], r["total"], *r["interval"])


def fixed_rule(calibration):
    """Returns recall and false alarms of R1, the rule the spec fixes, and which rule the calibration chose."""
    rule = next(r for r in calibration["rules"] if r["rule"] == "R1")
    return {"rule": "R1", "calibration_chose": calibration["rule"], "seconds": calibration.get("seconds"),
            "recall": rate(rule["package_recall"]["caught"], rule["package_recall"]["total"]),
            "false_alarms": rate(rule["false_alarms"]["flagged"], rule["false_alarms"]["total"])}


def calibrate(paths):
    """Returns the calibrations given by mode, the mode the owner's rule picks from R1's recall, and the table."""
    runs = {mode: fixed_rule(load(path)) for mode, path in paths.items() if path}
    mode = None
    if "only" in runs:
        mode = "only" if runs["only"]["recall"]["flagged"] >= ONLY_NEEDS else "both"
    lines = ["| Cleaning | Rule | Package recall | False alarms |", "|---|---|---|---|"]
    for name, r in runs.items():
        lines.append("| %s | %s | %s | %s |" % (name, r["rule"], cell(r["recall"]), cell(r["false_alarms"])))
    for name, r in runs.items():
        if r["calibration_chose"] != "R1":
            lines += ["", "The calibration with cleaning `%s` chose %s: a scan with its file does not use R1." % (
                name, r["calibration_chose"])]
    if mode:
        lines += ["", "`only` catches %d of 2,000; it needs %d (baseline %d). Mode: **%s**." % (
            runs["only"]["recall"]["flagged"], ONLY_NEEDS, BASE_CAUGHT, mode)]
    return {"runs": runs, "mode": mode}, lines


def read_set(folder):
    """Returns the flagged packages of one set of reports, its size, the scan seconds and the cleaned-file counts."""
    out = {"flagged": {}, "seconds": None, "clean": {"changed": 0, "solved": 0, "unsolved": 0}, "without_ast": 0}
    for name in sorted(n for n in os.listdir(folder) if n.endswith(".json")):
        report = load(os.path.join(folder, name))
        out["flagged"][name[:-5]] = bool(report.get("flagged"))
        out["without_ast"] += any(c.get("flagged") and not c.get("ignored")
                                  for key in ("chunks", "normalized_chunks") for c in report.get(key) or [])
        clean = report.get("clean") or {}
        for key in out["clean"]:
            out["clean"][key] += clean.get(key, 0)
    if os.path.exists(folder + ".done"):
        with open(folder + ".done", encoding="utf-8") as f:
            out["seconds"] = int(f.read().split()[0])
    return out


def read_run(folder):
    """Returns read_set() for every finished set below folder, by name."""
    names = sorted(n[:-5] for n in os.listdir(folder) if n.endswith(".done"))
    return {n: read_set(os.path.join(folder, n)) for n in names}


def totals(sets, disjoint):
    """Returns recall, benign flagged and, when the list is given, recall on the disjoint packages of one run."""
    mal = [f for n, s in sets.items() if n != "benign" for f in s["flagged"].values()]
    ben = list(sets["benign"]["flagged"].values())
    out = {"recall": rate(sum(mal), len(mal)), "benign": rate(sum(ben), len(ben))}
    if disjoint:
        hits = [sets[p["set"]]["flagged"][p["package"]] for p in disjoint["packages"]]
        out["disjoint"] = rate(sum(hits), len(hits))
    return out


def final(baseline, new, disjoint):
    """Returns the final run next to v13's reports with the view off."""
    old_sets, new_sets = read_run(baseline), read_run(new)
    runs = {"v13, cleaning off": totals(old_sets, disjoint), "v14, cleaning on": totals(new_sets, disjoint)}
    lines = ["| | Recall (95% interval) | Benign flagged | Packages sharing nothing with the references |",
             "|---|---|---|---|"]
    for name, t in runs.items():
        lines.append("| %s | %s | %s | %s |" % (
            name, cell(t["recall"]), cell(t["benign"]), cell(t["disjoint"]) if "disjoint" in t else "-"))
    lines += ["", "| Test set | v13 | v14 | Scan time, v14 |", "|---|---|---|---|"]
    for name, s in new_sets.items():
        old = old_sets[name]
        lines.append("| `%s` | %d/%d | %d/%d | %s s |" % (
            name, sum(old["flagged"].values()), len(old["flagged"]), sum(s["flagged"].values()), len(s["flagged"]),
            s["seconds"]))
    changes = {n: {"gained": sorted(p for p, f in s["flagged"].items() if f and not old_sets[n]["flagged"].get(p)),
                   "lost": sorted(p for p, f in s["flagged"].items() if not f and old_sets[n]["flagged"].get(p))}
               for n, s in new_sets.items()}
    clean = {n: s["clean"] for n, s in new_sets.items()}
    return {"totals": runs, "changed_verdicts": changes, "clean": clean}, lines


def real_tools(off, on, matches_off, matches_on):
    """Returns flagged packages per side and variant, without and with cleaning, and the own-code matches."""
    runs = {"off": read_run(off), "on": read_run(on)}
    result = {}
    lines = ["| Rewritten by | Side | Cleaning off | without AST view | Cleaning on | without AST view |",
             "|---|---|---|---|---|---|"]
    for v in VARIANTS:
        for side in ("malware", "benign"):
            name = side + "-" + v
            if name not in runs["off"] or name not in runs["on"]:
                continue
            row = {}
            for label, sets in runs.items():
                n = len(sets[name]["flagged"])
                row[label] = {"with_ast": rate(sum(sets[name]["flagged"].values()), n),
                              "without_ast": rate(sets[name]["without_ast"], n)}
            result[name] = row
            lines.append("| %s | %s | %s | %s | %s | %s |" % (
                v, side, cell(row["off"]["with_ast"]), cell(row["off"]["without_ast"]), cell(row["on"]["with_ast"]),
                cell(row["on"]["without_ast"])))
    if matches_off and matches_on:
        matches = {"off": load(matches_off)["variants"], "on": load(matches_on)["variants"]}
        lines += ["", "Malware packages flagged by a match with their own original:", "",
                  "| Rewritten by | Cleaning off | without AST view | Cleaning on | without AST view |",
                  "|---|---|---|---|---|"]
        for v in VARIANTS:
            name = "malware-" + v
            if name not in matches["off"] or name not in matches["on"]:
                continue
            own = {label: {k: m[name][k]["own"] for k in ("with_ast", "without_ast")} for label, m in matches.items()}
            result.setdefault(name, {})["own"] = own
            lines.append("| %s | %d | %d | %d | %d |" % (
                v, own["off"]["with_ast"], own["off"]["without_ast"], own["on"]["with_ast"],
                own["on"]["without_ast"]))
    return result, lines


def cost(path):
    """Returns the mean times and the highest peak memory of the cost runs, off and on, from run_cost.sh's log."""
    runs = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            if line.startswith("run="):
                fields = dict(re.findall(r"(\w+)=(\S+)", line))
                runs.setdefault(fields["run"], []).append(fields)
    result = {}
    for label, list_ in runs.items():
        result[label] = {k: sum(float(r[k]) for r in list_) / len(list_) for k in ("total", "loading", "scan")}
        result[label]["peak_mib"] = max(int(r["peak_kb"]) for r in list_) / 1024
        result[label]["runs"] = [{k: r[k] for k in ("pass", "status", "total", "loading", "scan", "peak_kb")}
                                 for r in list_]
    lines = ["| | Whole run | Loading the references | Scanning | Peak memory |", "|---|---|---|---|---|"]
    for label in ("off", "on"):
        r = result[label]
        lines.append("| Cleaning %s | %.1f s | %.1f s | %.1f s | %.0f MiB |" % (
            label, r["total"], r["loading"], r["scan"], r["peak_mib"]))
    change = {k: 100.0 * (result["on"][k] / result["off"][k] - 1)
              for k in ("total", "loading", "scan", "peak_mib") if result["off"][k]}
    result["change_percent"] = change
    lines.append("| Difference | %s |" % " | ".join(
        "%+.1f%%" % change[k] if k in change else "-" for k in ("total", "loading", "scan", "peak_mib")))
    return result, lines


def quality(path):
    """Returns how many strings came back and where the tool's code went, per version and setting."""
    data = load(path)
    lines = ["| Version and setting | Strings back in place | In place before cleaning | Present in any form "
             "before | Tool's code gone | No longer parse |", "|---|---|---|---|---|---|"]
    for name, r in list(data["rows"].items()) + [("all", data["total"])]:
        lines.append("| %s | %s | %s | %s | %d/%d | %d |" % (
            name, cell(rate(r["back"], r["strings"])), cell(rate(r["placed"], r["strings"])),
            cell(rate(r["visible"], r["strings"])), r["all_gone"], r["tables"], r["broken"]))
    lines += ["", "%d of the strings that are back are part of a longer one, because the cleaner joins strings. "
              "Of %d lookup objects %d are left; a string in one does not count as back in place." % (
                  data["total"]["joined"], data["total"]["lookups"], data["total"]["lookups_left"])]
    return {"rows": data["rows"], "total": data["total"], "packages": data["packages"]}, lines


def solved(path):
    """Returns how many real malware packages with a rotated table are solved, and why the others are not."""
    data = load(path)
    lines = ["Solved: %s." % cell(rate(data["solved"], data["packages"]))]
    if data["unsolved_packages_by_reason"]:
        lines += ["", "| Reason | Packages |", "|---|---|"]
        for reason, count in sorted(data["unsolved_packages_by_reason"].items(), key=lambda kv: (-kv[1], kv[0])):
            lines.append("| %s | %d |" % (reason, count))
    return {k: data[k] for k in ("packages", "solved", "unsolved_packages_by_reason")}, lines


def parses(path):
    """Returns, per folder, how many files cleaning changed, solved, left unsolved and broke."""
    data = load(path)
    keys = ("changed", "solved", "unsolved", "broken", "failed")
    result = {n: {"packages": s["packages"], "files": s["files"], "reasons": s["reasons"],
                  **{k: len(s[k]) for k in keys}} for n, s in data.items()}
    lines = ["| Folder | Packages | Files | Changed | Solved | Unsolved | No longer parse | Failed |",
             "|---|---|---|---|---|---|---|---|"]
    for name, r in result.items():
        lines.append("| %s | %d | %d | %s |" % (name, r["packages"], r["files"], " | ".join(str(r[k]) for k in keys)))
    return result, lines


def main():
    """Reads whichever results are given and writes summary.json and summary.md to --out."""
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--calibrate-off", help="v13's calibration.json")
    ap.add_argument("--calibrate-only")
    ap.add_argument("--calibrate-both")
    ap.add_argument("--baseline", help="v13's reports with the view off, one folder per set")
    ap.add_argument("--final", help="reports of the final run, one folder per set")
    ap.add_argument("--disjoint", help="disjoint.py's JSON")
    ap.add_argument("--tools-off", help="real-tools reports with cleaning off")
    ap.add_argument("--tools-on", help="real-tools reports with the chosen mode")
    ap.add_argument("--matches-off", help="tool_matches.py's JSON for --tools-off")
    ap.add_argument("--matches-on")
    ap.add_argument("--cost", help="the output of run_cost.sh")
    ap.add_argument("--quality", help="quality.json")
    ap.add_argument("--solved", help="solved_malware.py's JSON")
    ap.add_argument("--check", help="check.json")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    result = {}
    lines = []

    def add(key, title, part):
        result[key] = part[0]
        lines.extend(["", "## " + title, ""] + part[1])

    if args.quality:
        add("quality", "Cleaning obfuscated benign code", quality(args.quality))
    if args.solved:
        add("solved", "Real malware with a rotated table", solved(args.solved))
    if args.check:
        add("check", "Cleaning every file", parses(args.check))
    paths = {"off": args.calibrate_off, "only": args.calibrate_only, "both": args.calibrate_both}
    if any(paths.values()):
        add("calibrate", "Calibrate", calibrate(paths))
    if args.baseline and args.final:
        disjoint = load(args.disjoint) if args.disjoint else None
        add("final", "Final run", final(args.baseline, args.final, disjoint))
    if args.tools_off and args.tools_on:
        add("tools", "Real tools", real_tools(args.tools_off, args.tools_on, args.matches_off, args.matches_on))
    if args.cost:
        add("cost", "Cost", cost(args.cost))
    os.makedirs(args.out, exist_ok=True)
    with open(os.path.join(args.out, "summary.json"), "w", encoding="utf-8") as f:
        json.dump(result, f, indent=1, sort_keys=True)
    text = "\n".join(lines).strip() + "\n"
    with open(os.path.join(args.out, "summary.md"), "w", encoding="utf-8") as f:
        f.write(text)
    print(text)


if __name__ == "__main__":
    main()
