"""Checks that new scan reports hold the same scores and verdicts as the v11 re-scan, package by package."""

import argparse
import json
import os
import sys

IGNORED_KEYS = {"seconds", "rule", "rule_ncd", "group", "near"}


def load(path):
    """Returns the JSON object at path."""
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def strip(value):
    """Returns value without the timing, rule and group fields, at any depth."""
    if isinstance(value, dict):
        return {k: strip(v) for k, v in value.items() if k not in IGNORED_KEYS}
    if isinstance(value, list):
        return [strip(v) for v in value]
    return value


def differing_keys(old, new):
    """Returns the top-level keys on which two stripped reports differ."""
    return sorted(k for k in set(old) | set(new) if old.get(k) != new.get(k))


def scores_only(report):
    """Returns the closest distances of a report's chunks, which no decision rule changes."""
    fields = ("file", "start", "ncd", "ignored", "benign_ncd")
    return [[{k: c.get(k) for k in fields} for c in report.get(view) or []] for view in ("chunks", "normalized_chunks")]


def main():
    """Compares every test package's reports and writes a summary; exits 1 on any difference."""
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--curve", required=True)
    ap.add_argument("--old", required=True, help="v11 reports, one folder per category")
    ap.add_argument("--new", required=True, help="new reports, in one folder or one per category")
    ap.add_argument("--scores-only", action="store_true", help="compare distances only, for a run with another rule")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    problems = []
    counts = {}
    tests = os.path.join(args.curve, "test")
    for cat in sorted(d for d in os.listdir(tests) if os.path.isdir(os.path.join(tests, d))):
        by_category = os.path.join(args.new, cat)
        new_dir = by_category if os.path.isdir(by_category) else args.new
        same = flagged = total = 0
        for name in sorted(os.listdir(os.path.join(tests, cat))):
            total += 1
            try:
                old = load(os.path.join(args.old, cat, name + ".json"))
                new = load(os.path.join(new_dir, name + ".json"))
            except (OSError, ValueError) as e:
                problems.append({"category": cat, "package": name, "issue": str(e)})
                continue
            flagged += bool(new.get("flagged"))
            if args.scores_only:
                diff = [] if scores_only(old) == scores_only(new) else ["chunk distances"]
            else:
                diff = differing_keys(strip(old), strip(new))
            if diff:
                problems.append({"category": cat, "package": name, "issue": diff,
                                 "flagged": [old.get("flagged"), new.get("flagged")]})
            else:
                same += 1
        counts[cat] = {"total": total, "identical": same, "flagged": flagged}
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump({"compared": "distances" if args.scores_only else "whole reports", "categories": counts,
                   "problems": problems}, f, indent=1, sort_keys=True)
    for cat, c in counts.items():
        print("%-20s identical %d/%d, flagged %d" % (cat, c["identical"], c["total"], c["flagged"]))
    print("packages that differ from v11: %d" % len(problems))
    for p in problems[:20]:
        print("  ", p)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
