"""Scans the same packages twice and checks that the reports are identical apart from the time.

With the v13 binary and the new one with cleaning off this checks that nothing changed; with one binary
and two thread counts that the threads change nothing.
"""

import argparse
import json
import os
import random
import re
import shlex
import subprocess
import sys

SECONDS = re.compile(rb'^\s*"seconds":[^\n]*\n', re.MULTILINE)


def pick(sets, count, seed):
    """Returns count package folders, the same number from each set as far as it goes, no name twice."""
    names = sorted(d for d in os.listdir(sets) if os.path.isdir(os.path.join(sets, d)))
    draw = random.Random(seed)
    orders = []
    for s in names:
        order = sorted(os.listdir(os.path.join(sets, s)))
        draw.shuffle(order)
        orders.append([(n, os.path.join(sets, s, n)) for n in order])
    taken = {}
    while len(taken) < count and any(orders):
        for order in orders:
            while order:
                name, path = order.pop()
                if name not in taken and len(taken) < count:
                    taken[name] = path
                    break
    return [taken[n] for n in sorted(taken)]


def scan(args, label, binary, threads, extra, packages):
    """Runs one scan of the packages into <out>/<label>/ and returns its exit status and its warnings."""
    reports = os.path.join(args.out, label)
    os.makedirs(reports)
    command = [os.path.abspath(binary), "scan", "--mode", "known", "-C", args.calibration] + shlex.split(extra)
    command += ["-j", str(threads), "-B", os.path.join(args.references, "benign"), "-d", reports,
                os.path.join(args.references, "malware")] + packages
    log = os.path.join(args.out, label + ".log")
    with open(log, "wb") as f:
        status = subprocess.run(command, stdout=subprocess.DEVNULL, stderr=f, check=False).returncode
    with open(log, encoding="utf-8", errors="replace") as f:
        warnings = [line.strip() for line in f if line.startswith("packguard: warning")]
    return status, warnings


def read(path):
    """Returns the bytes of a report without its line of seconds, or None when there is no report."""
    try:
        with open(path, "rb") as f:
            return SECONDS.sub(b"", f.read())
    except OSError:
        return None


def main():
    """Runs both scans, writes <out>/compare.json and exits 1 on any difference or failed scan."""
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--old-bin", required=True)
    ap.add_argument("--new-bin", required=True)
    ap.add_argument("--old-args", default="", help="more scan options of the first run, as one string")
    ap.add_argument("--new-args", default="", help="more scan options of the second run, as one string")
    ap.add_argument("--old-threads", type=int, default=3)
    ap.add_argument("--new-threads", type=int, default=3)
    ap.add_argument("--calibration", required=True)
    ap.add_argument("--references", required=True, help="folder with malware/ and benign/")
    ap.add_argument("--sets", required=True, help="folder with one folder of packages per set")
    ap.add_argument("--count", type=int, default=60)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--out", required=True, help="a new folder for the reports and the result")
    args = ap.parse_args()

    if os.path.exists(args.out):
        sys.exit("%s exists; not writing into an earlier run" % args.out)
    packages = pick(args.sets, args.count, args.seed)
    old = scan(args, "old", args.old_bin, args.old_threads, args.old_args, packages)
    new = scan(args, "new", args.new_bin, args.new_threads, args.new_args, packages)
    problems = []
    flagged = 0
    for package in packages:
        name = os.path.basename(package)
        before = read(os.path.join(args.out, "old", name + ".json"))
        after = read(os.path.join(args.out, "new", name + ".json"))
        if before is None or after is None:
            problems.append({"package": name, "issue": "report missing"})
        elif before != after:
            a, b = json.loads(before), json.loads(after)
            keys = sorted(k for k in set(a) | set(b) if a.get(k) != b.get(k))
            problems.append({"package": name, "issue": keys or "layout"})
        else:
            flagged += bool(json.loads(after).get("flagged"))
    result = {"packages": len(packages), "identical": len(packages) - len(problems), "flagged_identical": flagged,
              "problems": problems, "exit_status": {"old": old[0], "new": new[0]},
              "warnings": {"old": old[1], "new": new[1]}}
    with open(os.path.join(args.out, "compare.json"), "w", encoding="utf-8") as f:
        json.dump(result, f, indent=1)
    print("identical %d of %d, exit status %d and %d, warnings %d and %d" % (
        result["identical"], result["packages"], old[0], new[0], len(old[1]), len(new[1])))
    for p in problems[:20]:
        print("  ", p)
    return 1 if problems or old[0] or new[0] or len(packages) < args.count else 0


if __name__ == "__main__":
    sys.exit(main())
