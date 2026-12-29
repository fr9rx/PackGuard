import json
import os
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor

REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
LAB = os.path.join(REPO, "docs", "stage1-guide", "lab")
OPTIONS = {"known mode": [], "grammar": ["--grammar", "1"], "hidden names": ["--fixed-names", "0"], "word points": ["--word-points", "1"],
           "words and hidden names": ["--word-points", "1", "--fixed-names", "0"], "words alone": ["--word-points", "1", "--count-model", "0"],
           "no models": ["--count-model", "0", "--script-model", "0"], "cleaned": ["--clean", "both", "--word-points", "1"]}


def without_seconds(x):
    """Returns the report x without how long anything took."""
    if isinstance(x, dict):
        return {k: without_seconds(v) for k, v in x.items() if k != "seconds"}
    return [without_seconds(v) for v in x] if isinstance(x, list) else x


def reports(program, options, malware, benign, packages):
    """Scans packages in known mode with options and returns {file name: report}."""
    with tempfile.TemporaryDirectory() as folder:
        done = subprocess.run([program, "scan", "--mode", "known", *options, "-B", benign, "-d", folder, malware, *packages],
                              capture_output=True, text=True)
        out = {}
        for name in os.listdir(folder):
            with open(os.path.join(folder, name), encoding="utf-8") as f:
                out[name] = without_seconds(json.load(f))
        return done.returncode, out


def main():
    """
    same_reports.py <packguard before> <packguard> [malware] [benign] [folder of packages]: scans packages in known
    mode with both programs and with every option that reads the model file. The reports must be the same, apart
    from seconds. Without folders the packages of the lab are used.
    """
    before, after = (os.path.abspath(p) for p in sys.argv[1:3])
    malware, benign, targets = sys.argv[3:6] if len(sys.argv) > 5 else (os.path.join(LAB, n) for n in ("refs", "benign", "targets"))
    packages = sorted(entry.path for entry in os.scandir(targets))
    failed = 0
    jobs = [(name, program) for name in OPTIONS for program in (before, after)]
    with ThreadPoolExecutor(2 if len(sys.argv) > 5 else 4) as pool:
        found = dict(zip(jobs, pool.map(lambda j: reports(j[1], OPTIONS[j[0]], malware, benign, packages), jobs)))
    for name in OPTIONS:
        (code, a), (new_code, b) = found[(name, before)], found[(name, after)]
        same = sum(a[k] == b.get(k) for k in a)
        ok = code == new_code == 0 and len(a) == len(b) == len(packages) == same
        failed += not ok
        print("%s %s: %d of %d reports the same, %d flagged" % ("PASS" if ok else "FAIL", name, same, len(packages),
                                                               sum(r["flagged"] for r in b.values())))
    raise SystemExit(bool(failed))


if __name__ == "__main__":
    main()
