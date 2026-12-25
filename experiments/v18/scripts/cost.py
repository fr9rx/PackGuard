import argparse
import json
import os
import shutil
import statistics
import subprocess
import time

VARIANTS = {"no count model": ["--count-model", "0", "--grammar", "0"], "tokens": ["--grammar", "0"],
            "rules": ["--grammar", "1"]}
ROUNDS = 3


def run(binary, options, tiny, packages, out):
    """Scans the packages with one thread against one tiny reference. Returns (seconds, peak memory in KiB)."""
    shutil.rmtree(out, ignore_errors=True)
    os.makedirs(out)
    start = time.monotonic()
    child = subprocess.Popen([binary, "--mode", "known", *options, "-p", "1", "-j", "1", "-d", out, tiny, *packages],
                             stderr=subprocess.DEVNULL)
    _, status, usage = os.wait4(child.pid, 0)
    if status != 0:
        raise SystemExit("the scan failed: %s" % options)
    return time.monotonic() - start, usage.ru_maxrss


def main():
    """Measures program size, time per package and peak memory without the count model, with tokens and with rules."""
    ap = argparse.ArgumentParser()
    for name in ("before", "bin", "tiny", "packages", "work", "out"):
        ap.add_argument("--" + name, required=True)
    args = ap.parse_args()
    packages = [os.path.join(args.packages, p) for p in sorted(os.listdir(args.packages))]
    runs = {name: [] for name in VARIANTS}
    for _ in range(ROUNDS):
        for name, options in VARIANTS.items():
            runs[name].append(run(args.bin, options, args.tiny, packages, os.path.join(args.work, "cost")))
    result = {"packages": len(packages), "program_bytes": {"before": os.path.getsize(args.before),
                                                           "now": os.path.getsize(args.bin)}}
    for name, got in runs.items():
        result[name] = {"seconds": [round(s, 2) for s, _ in got],
                        "ms_per_package": round(statistics.median(s for s, _ in got) / len(packages) * 1000, 1),
                        "peak_MiB": round(max(m for _, m in got) / 1024, 1)}
    with open(args.out, "w") as f:
        json.dump(result, f, indent=1)
    print(json.dumps(result, indent=1))


if __name__ == "__main__":
    main()
