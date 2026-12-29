import argparse
import json
import math
import os
import subprocess
import time

SIZES = (10 << 10, 128 << 10, 1 << 20, 10 << 20, 1 << 62)
CHECKS = {"code": "count_flagged", "commands": "script_flagged", "words": "word_flagged"}


def size_of(path):
    """Returns how many bytes the files of a package have together; a package file counts as it is, packed."""
    if os.path.isfile(path):
        return os.path.getsize(path)
    return sum(os.path.getsize(os.path.join(folder, name)) for folder, _, names in os.walk(path) for name in names)


def interval(hits, total):
    """Returns the 95% Wilson interval of a share in percent."""
    if total == 0:
        return 0.0, 100.0
    z, p = 1.96, hits / total
    middle, spread = p + z * z / (2 * total), z * math.sqrt(p * (1 - p) / total + z * z / (4 * total * total))
    return 100 * (middle - spread) / (1 + z * z / total), 100 * (middle + spread) / (1 + z * z / total)


def flags(report):
    """Returns the names of the checks that flag the package of this report."""
    found = [name for name, key in CHECKS.items() if report.get(key)]
    return found + ["words"] * bool((report.get("word_points") or {}).get("flagged") and "words" not in found)


def line(name, rows):
    """Prints what share of rows is flagged, by every check together and by each."""
    hits = sum(bool(r["report"] and r["report"]["flagged"]) for r in rows)
    low, high = interval(hits, len(rows))
    each = ", ".join("%s %d" % (c, sum(c in r["checks"] for r in rows)) for c in CHECKS)
    print("%-34s %5d of %5d flagged = %5.1f%% (%.1f to %.1f)   %s" % (name, hits, len(rows), 100 * hits / max(1, len(rows)),
                                                                    low, high, each), flush=True)


def main():
    """
    Scans whole sets of packages in light mode with one model file and says
    what share is flagged. A set is name=folder; every entry of the folder is a
    package. --disjoint takes the list of packages that share nothing with the
    references, as v14 made it, and reports those apart.
    """
    ap = argparse.ArgumentParser()
    ap.add_argument("program")
    ap.add_argument("model")
    ap.add_argument("sets", nargs="+")
    ap.add_argument("--threads", type=int, default=2)
    ap.add_argument("--disjoint")
    ap.add_argument("--out", required=True, help="where to write one line per package")
    args = ap.parse_args()
    apart = set()
    if args.disjoint:
        with open(args.disjoint) as f:
            apart = {(p["set"], p["package"]) for p in json.load(f)["packages"]}
    jobs = []
    for item in args.sets:
        name, folder = item.split("=", 1)
        jobs += [(name, entry.name, entry.path) for entry in os.scandir(folder) if not entry.name.endswith(".part")]
    sizes = {path: size_of(path) for _, _, path in jobs}
    jobs.sort(key=lambda j: (j[0], sizes[j[2]], j[1]))
    start = time.time()
    scan = subprocess.Popen([args.program, "scan", "--mode", "light", "--model", args.model, "-j", str(args.threads), "--jobs"],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    paths = "".join(path + "\n" for _, _, path in jobs)
    if os.fork() == 0:
        scan.stdin.write(paths)
        scan.stdin.close()
        os._exit(0)
    scan.stdin.close()
    rows, waiting = [], iter(jobs)
    with open(args.out, "w") as out:
        for text in scan.stdout:
            event = json.loads(text)
            if event["event"] not in ("report", "failed"):
                continue
            name, package, path = next(waiting)
            assert event["path"] == path
            report = event.get("report")
            row = {"set": name, "package": package, "size": sizes[path], "checks": flags(report) if report else [],
                   "report": report, "failed": event.get("message")}
            out.write(json.dumps(row) + "\n")
            rows.append(row)
    assert scan.wait() in (0, 1) and len(rows) == len(jobs), "the scanner stopped after %d of %d" % (len(rows), len(jobs))
    print("%d packages in %.0f s, %d failed" % (len(rows), time.time() - start, sum(r["report"] is None for r in rows)))
    for name in sorted({r["set"] for r in rows}):
        held = [r for r in rows if r["set"] == name]
        line(name, held)
        low = -1
        for high in SIZES if any(r["package"].endswith((".tgz", ".tar.gz")) for r in held) else ():
            part = [r for r in held if low < r["size"] <= high]
            line("   packed up to %s" % ("%d KiB" % (high >> 10) if high < 1 << 40 else "any size"), part)
            low = high
    if apart:
        line("share nothing with the references", [r for r in rows if (r["set"], r["package"]) in apart])
    print("DONE", flush=True)


if __name__ == "__main__":
    main()
