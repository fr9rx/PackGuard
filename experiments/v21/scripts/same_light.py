import argparse
import json
import subprocess
import sys

TIMES = ("seconds",)


def main():
    """
    Checks that a new scanner gives the same reports as an old one in light mode: scans the packages of a list with --jobs
    and compares every report, apart from times, with the lines that the old scanner wrote for the same list and models.
    """
    parser = argparse.ArgumentParser()
    parser.add_argument("new")
    parser.add_argument("old_lines", help="what the old scanner wrote for the list, one JSON line per event")
    parser.add_argument("--model", action="append", required=True)
    parser.add_argument("--packages", required=True, help="the list, each line M or H, a space and a path")
    parser.add_argument("--first", type=int, default=0, help="only so many packages from the top of the list")
    parser.add_argument("--threads", type=int, default=1)
    args = parser.parse_args()
    with open(args.packages, encoding="utf-8") as f:
        packages = [line.strip()[2:] for line in f if line.strip()]
    packages = packages[:args.first or None]
    models = [part for model in args.model for part in ("--model", model)]
    new = subprocess.Popen([args.new, "scan", "--mode", "light", *models, "-j", str(args.threads), "--jobs"],
                           stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    wanted, compared, different, unfinished = set(packages), 0, {}, 0
    with open(args.old_lines, "rb") as old:
        reports = (e for e in map(json.loads, old) if e["event"] in ("report", "failed") and e["path"] in wanted)
        new.stdin.write("".join(p + "\n" for p in packages).encode())
        new.stdin.close()
        for line in new.stdout:
            event = json.loads(line)
            if event["event"] not in ("report", "failed"):
                continue
            before = next(reports)
            a, b = ({k: v for k, v in e.get("report", e).items() if k not in TIMES} for e in (before, event))
            compared += 1
            unfinished += bool(b.get("rules", {}).get("unfinished"))
            for key in a.keys() | b.keys():
                if a.get(key) != b.get(key):
                    different.setdefault(key, []).append(event["path"])
    new.wait()
    print("light: %d of %d packages compared, %s, %d with rules given up" % (compared, len(packages), "different" if different
                                                                              else "all the same", unfinished))
    for key, names in different.items():
        print("   %s differs in %d, such as %s" % (key, len(names), names[0]))
    sys.exit(1 if different or compared != len(packages) else 0)


if __name__ == "__main__":
    main()
