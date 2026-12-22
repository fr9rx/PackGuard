"""Checks that scan reports equal v12's, package by package: whole reports with the AST view off, the rest with it on."""

import argparse
import json
import os
import sys

AST_KEYS = {"score_ast", "ast_threshold", "ast_flagged", "ast_match", "ignored_small_ast_chunks", "ast_chunks"}


def load(path):
    """Returns the JSON object at path."""
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def view_flagged(report):
    """Returns whether a counted raw or normalised chunk of report is flagged."""
    chunks = (report.get("chunks") or []) + (report.get("normalized_chunks") or [])
    return any(c.get("flagged") and not c.get("ignored") for c in chunks)


def differences(old, new, ast):
    """Returns what differs between two reports apart from the time and, when ast is set, what the AST view adds."""
    skip = {"seconds"} | (AST_KEYS | {"flagged"} if ast else set())
    diff = sorted(k for k in set(old) | set(new) if k not in skip and old.get(k) != new.get(k))
    if ast:
        if view_flagged(new) != bool(old.get("flagged")):
            diff.append("verdict without the AST view")
        if bool(new.get("flagged")) != (view_flagged(new) or bool(new.get("ast_flagged"))):
            diff.append("flagged is not the union of the views")
    return diff


def main():
    """Compares every package of every set and writes a summary; exits 1 on any difference."""
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--tests", required=True, help="folder with one folder of packages per set")
    ap.add_argument("--old", required=True, help="v12 reports, one folder per set")
    ap.add_argument("--new", required=True, help="new reports, one folder per set")
    ap.add_argument("--ast", action="store_true", help="the new reports were made with the AST view on")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    problems = []
    counts = {}
    for cat in sorted(d for d in os.listdir(args.tests) if os.path.isdir(os.path.join(args.tests, d))):
        same = flagged = total = 0
        for name in sorted(os.listdir(os.path.join(args.tests, cat))):
            total += 1
            try:
                old = load(os.path.join(args.old, cat, name + ".json"))
                new = load(os.path.join(args.new, cat, name + ".json"))
            except (OSError, ValueError) as e:
                problems.append({"set": cat, "package": name, "issue": str(e)})
                continue
            flagged += bool(new.get("flagged"))
            diff = differences(old, new, args.ast)
            if diff:
                problems.append({"set": cat, "package": name, "issue": diff})
            else:
                same += 1
        counts[cat] = {"total": total, "identical": same, "flagged": flagged}
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump({"ast_view": args.ast, "sets": counts, "problems": problems}, f, indent=1, sort_keys=True)
    for cat, c in counts.items():
        print("%-20s identical %d/%d, flagged %d" % (cat, c["identical"], c["total"], c["flagged"]))
    print("reports that differ from v12: %d of %d" % (len(problems), sum(c["total"] for c in counts.values())))
    for p in problems[:20]:
        print("  ", p)
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
