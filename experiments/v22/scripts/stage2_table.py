import argparse
import collections
import glob
import json
import os


def read_days(manifest):
    """Returns {file name of a package: day it was reported} from the manifest of the added malware."""
    days = {}
    with open(manifest, encoding="utf-8") as f:
        for line in f:
            row = json.loads(line)
            days["%s@%s.tgz" % (row["name"].replace("/", "__"), row["version"])] = row["published"][:10]
    return days


def read_flags(paths):
    """Returns {file name of a package: whether Stage 1 flags it} from scan outputs with one JSON report per line."""
    flags = {}
    for path in paths:
        with open(path, encoding="utf-8") as f:
            for line in f:
                if line.startswith("{"):
                    row = json.loads(line)
                    report = row.get("report", row)
                    name = os.path.basename(row.get("path") or report.get("path") or report.get("package") or "")
                    flags[name] = bool(report.get("flagged"))
    return flags


def main():
    """
    Compares three ways to use Stage 2 on the answers of stage2_all.py: Stage 1 alone, Stage 2 only on what Stage 1 flags (as
    today), Stage 2 alone on every package, and either of the two. The newest malware is also split by the day it was reported,
    because Stage 2 can have learned from what was known before its release.
    """
    parser = argparse.ArgumentParser()
    parser.add_argument("answers", help="folder with answers_*.jsonl")
    parser.add_argument("--scans", nargs="*", default=[], help="scan outputs of Stage 1 for the same packages")
    parser.add_argument("--manifest", required=True)
    parser.add_argument("--release", default="2026-12-16")
    args = parser.parse_args()
    days, flags = read_days(args.manifest), read_flags(args.scans)
    groups, seconds, errors = collections.defaultdict(list), [], 0
    for path in glob.glob(os.path.join(args.answers, "answers_*.jsonl")):
        with open(path, encoding="utf-8") as f:
            for line in f:
                if not line.endswith("\n"):
                    continue
                row = json.loads(line)
                name = os.path.basename(row["path"])
                errors += "error" in row
                seconds.append(row["seconds"])
                if row["side"] == "H":
                    names = ["harmless"]
                elif "/late/" in row["path"]:
                    names = ["newest malware", "  after Stage 2's release" if days.get(name, "") > args.release else "  before Stage 2's release"]
                else:
                    names = ["check malware"]
                for g in names:
                    groups[g].append((flags.get(name), row.get("flagged", False)))
    print("%d packages read by Stage 2, %d unreadable, %.1f seconds each (median %.1f)" %
          (len(seconds), errors, sum(seconds) / max(1, len(seconds)), sorted(seconds)[len(seconds) // 2] if seconds else 0))
    print("%-28s %6s %9s %12s %9s %9s" % ("", "count", "Stage 1", "1 then 2", "Stage 2", "either"))
    for g in ("harmless", "check malware", "newest malware", "  before Stage 2's release", "  after Stage 2's release"):
        rows = groups[g]
        both = [r for r in rows if r[0] is not None]
        percent = lambda hits, all_rows: "%8.1f%%" % (100 * sum(hits) / len(all_rows)) if all_rows else "        -"
        print("%-28s %6d %s    %s %s %s" % (g, len(rows), percent([a for a, _ in both], both), percent([a and b for a, b in both], both),
                                             percent([b for _, b in rows], rows), percent([a or b for a, b in both], both)))


if __name__ == "__main__":
    main()
