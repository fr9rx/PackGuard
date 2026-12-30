import argparse
import json
from collections import Counter

CHECKS = {"code": "count_flagged", "words": "word_points", "commands": "script_model", "started": "started_code",
          "behaviour": "behaviour", "rules": "rules"}


# Reads the report lines of "packguard scan --jobs" and returns {path: report}, without the code listed for Stage 2, which can be gigabytes.
def read_reports(path):
    reports, failed = {}, 0
    with open(path, encoding="utf-8", errors="replace") as lines:
        for line in lines:
            entry = json.loads(line)
            if entry.get("event") == "report":
                entry["report"].pop("chunks", None)
                reports[entry["path"]] = entry["report"]
            failed += entry.get("event") == "failed"
    return reports, failed


# Returns the names of the checks that flag the package of report.
def flagged_by(report):
    found = set()
    for name, key in CHECKS.items():
        part = report.get(key)
        if part is True or (isinstance(part, dict) and part.get("flagged")):
            found.add(name)
    return found


# Reads a list of "M path" and "H path" lines into {path: side}.
def read_list(path):
    with open(path, encoding="utf-8") as lines:
        return {line[2:].rstrip("\n"): line[0] for line in lines if line.strip()}


# Prints how many packages of each side are flagged, by which checks, and how many only by one.
def show(name, reports, sides):
    for side, word in (("M", "malware"), ("H", "harmless")):
        chosen = [reports[p] for p, s in sides.items() if s == side and p in reports]
        if not chosen:
            continue
        flagged = [r for r in chosen if r.get("flagged")]
        by, alone = Counter(), Counter()
        for report in flagged:
            checks = flagged_by(report)
            by.update(checks)
            if len(checks) == 1:
                alone.update(checks)
        parts = ", ".join(f"{c} {by[c]} ({alone[c]} alone)" for c in CHECKS if by[c])
        print(f"{name} {word}: {len(flagged)} of {len(chosen)} flagged, {100 * len(flagged) / len(chosen):.1f}%; {parts}")


# Prints the paths of the packages of one side that are flagged or missed, for a closer look on the server.
def list_paths(reports, sides, side, flagged):
    for path, s in sides.items():
        if s == side and path in reports and bool(reports[path].get("flagged")) == flagged:
            print(path)


# Prints a table of what a scan flagged, or with --missed and --alarms the packages behind it.
def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("scan")
    parser.add_argument("list")
    parser.add_argument("--missed", action="store_true")
    parser.add_argument("--alarms", action="store_true")
    args = parser.parse_args()
    (reports, failed), sides = read_reports(args.scan), read_list(args.list)
    if args.missed or args.alarms:
        list_paths(reports, sides, "M" if args.missed else "H", args.alarms)
        return
    show(args.scan, reports, sides)
    if failed:
        print(f"{failed} packages could not be read")


if __name__ == "__main__":
    main()
