"""Checks a -M re-scan against the sweep's expected verdicts and the original reports."""

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from sweep_floor import wilson


def load(path):
    """Returns the JSON object at path."""
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def check_package(old, new, minimum):
    """
    Returns a list of problems for one package: chunk scores that differ from
    the original report, normalised chunks whose ignored mark does not follow
    the minimum, or an ignored count that does not match.
    """
    problems = []
    if [c.get("ncd") for c in old.get("chunks") or []] != [c.get("ncd") for c in new.get("chunks") or []]:
        problems.append("raw chunk scores differ")
    old_norm = old.get("normalized_chunks") or []
    new_norm = new.get("normalized_chunks") or []
    if [(c.get("length"), c.get("ncd"), c.get("flagged")) for c in old_norm] != \
            [(c.get("length"), c.get("ncd"), c.get("flagged")) for c in new_norm]:
        problems.append("normalised chunk scores differ")
    short = 0
    for c in new_norm:
        is_short = c.get("length", 0) < minimum
        short += is_short
        if bool(c.get("ignored")) != is_short:
            problems.append("normalised chunk of %s bytes has ignored=%s" % (c.get("length"), c.get("ignored")))
            break
    if new.get("ignored_small_norm_chunks", 0) != short:
        problems.append("ignored_small_norm_chunks %s, expected %d" % (new.get("ignored_small_norm_chunks"), short))
    if old.get("score_raw") != new.get("score_raw"):
        problems.append("score_raw differs")
    return problems


def main():
    """Compares every re-scan report with the expected verdict and the original report."""
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--expected", required=True)
    ap.add_argument("--old", required=True)
    ap.add_argument("--new", required=True)
    ap.add_argument("--minimum", type=int, default=256)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    expected = load(args.expected)
    mismatches = []
    problems = []
    counts = {}
    for cat, packages in sorted(expected.items()):
        flagged = 0
        for name, want in sorted(packages.items()):
            new_path = os.path.join(args.new, cat, name + ".json")
            if not os.path.isfile(new_path):
                mismatches.append({"category": cat, "package": name, "issue": "no re-scan report"})
                continue
            new = load(new_path)
            old = load(os.path.join(args.old, cat, name + ".json"))
            got = bool(new.get("flagged"))
            flagged += got
            if got != want:
                mismatches.append({"category": cat, "package": name, "expected": want, "got": got})
            for p in check_package(old, new, args.minimum):
                problems.append({"category": cat, "package": name, "issue": p})
        counts[cat] = {"flagged": flagged, "total": len(packages)}

    mal = [c for c in counts if c != "benign"]
    mal_flagged = sum(counts[c]["flagged"] for c in mal)
    mal_total = sum(counts[c]["total"] for c in mal)
    ben = counts["benign"]
    summary = {
        "minimum": args.minimum,
        "categories": counts,
        "malware_flagged": mal_flagged,
        "malware_total": mal_total,
        "recall": 100.0 * mal_flagged / mal_total,
        "recall_ci": wilson(mal_flagged, mal_total),
        "benign_flagged": ben["flagged"],
        "benign_total": ben["total"],
        "false_alarms": 100.0 * ben["flagged"] / ben["total"],
        "false_alarms_ci": wilson(ben["flagged"], ben["total"]),
        "verdict_mismatches": mismatches,
        "report_problems": problems,
    }
    os.makedirs(args.out, exist_ok=True)
    with open(os.path.join(args.out, "rescan_compare.json"), "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=1, sort_keys=True)
    print("recall %d/%d (%.1f%%), false alarms %d/%d (%.2f%%)" % (
        mal_flagged, mal_total, summary["recall"], ben["flagged"], ben["total"], summary["false_alarms"]))
    for cat in sorted(counts):
        print("  %s %d/%d" % (cat, counts[cat]["flagged"], counts[cat]["total"]))
    print("verdict mismatches: %d" % len(mismatches))
    for m in mismatches[:20]:
        print("  ", m)
    print("report problems: %d" % len(problems))
    for p in problems[:20]:
        print("  ", p)
    return 1 if mismatches or problems else 0


if __name__ == "__main__":
    sys.exit(main())
