import json
import os
import shutil
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
LAB = os.path.join(REPO, "docs", "stage1-guide", "lab")
WORK = os.path.join(HERE, "made")


def scan(program, models, packages, *options):
    """Scans packages in light mode and returns {package folder: report} without the model's name and the time."""
    names = [part for model in models for part in ("--model", model)]
    done = subprocess.run([program, "scan", "--mode", "light", *names, *options, "--jobs"],
                          input="".join(p + "\n" for p in packages), capture_output=True, text=True, encoding="utf-8")
    events = [json.loads(line) for line in done.stdout.splitlines()]
    return {os.path.basename(e["path"]): {k: v for k, v in e["report"].items() if k not in ("seconds", "model")}
            for e in events if e["event"] == "report"}


def main():
    """
    same_as_one.py <packguard that writes one file> <packguard that writes two> <folder of packages> <light arguments>...:
    counts the same references with both programs and scans the packages and those of the lab. The one file and the two
    must give the same reports in every view. Without arguments for light the references of the lab are counted.
    """
    before, after = (os.path.abspath(p) for p in sys.argv[1:3])
    more = [e.path for e in sorted(os.scandir(sys.argv[3]), key=lambda e: e.name)] if len(sys.argv) > 3 else []
    counted = sys.argv[4:] or ["-B", os.path.join(LAB, "benign"), os.path.join(LAB, "refs")]
    packages = [e.path for e in sorted(os.scandir(os.path.join(LAB, "targets")), key=lambda e: e.name)] + more
    shutil.rmtree(WORK, ignore_errors=True)
    os.makedirs(WORK)

    def compare(view):
        """Counts and scans in one view with both programs. Returns what to print and whether all reports are the same."""
        out = os.path.join(WORK, view + ".model")
        pair = [os.path.join(WORK, "%s-%s.model" % (view, side)) for side in ("harmless", "malware")]
        for program in (before, after):
            done = subprocess.run([program, "light", "--view", view, "-o", out, *counted], capture_output=True, text=True)
            if done.returncode != 0:
                return "%s: light failed: %s" % (view, done.stderr[-300:]), False
        one, two = scan(before, [out], packages), scan(after, pair, packages)
        same = sum(one[k] == two.get(k) for k in one)
        sizes = [os.path.getsize(p) for p in [out] + pair]
        return "%s: %d of %d reports the same, %d flagged; one file %d bytes, harmless %d, malware %d" % (
            view, same, len(packages), sum(r["flagged"] for r in two.values()), *sizes), same == len(one) == len(packages)

    with ThreadPoolExecutor(3) as pool:
        results = list(pool.map(compare, ("raw", "normalised", "ast")))
    for text, ok in results:
        print("%s %s" % ("PASS" if ok else "FAIL", text))
    raise SystemExit(not all(ok for _, ok in results))


if __name__ == "__main__":
    main()
