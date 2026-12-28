import argparse
import json
import os
import shutil
import statistics
import subprocess
import time

OFF, NAMES, POINTS = ["--fixed-names", "0", "--word-points", "0"], ["--fixed-names", "1"], ["--word-points", "1"]
VARIANTS = {"v19": None, "both off": OFF, "fixed names": NAMES + ["--word-points", "0"],
            "points": ["--fixed-names", "0"] + POINTS, "both on": NAMES + POINTS}


def run(command, out):
    """Runs one scan that writes its reports to out. Returns (seconds, peak memory in KiB)."""
    shutil.rmtree(out, ignore_errors=True)
    os.makedirs(out)
    start = time.monotonic()
    child = subprocess.Popen(command, stderr=subprocess.DEVNULL)
    _, status, usage = os.wait4(child.pid, 0)
    if status != 0:
        raise SystemExit("the scan failed: %s" % command[:12])
    return time.monotonic() - start, usage.ru_maxrss


def scanning_seconds(out):
    """Returns the sum of the seconds that the reports in out give for their packages."""
    total = 0.0
    for name in os.listdir(out):
        with open(os.path.join(out, name), encoding="utf-8") as f:
            total += json.load(f)["seconds"]
    return total


def pick(folder, count, largest):
    """Returns the paths of count packages of at most largest bytes, spread evenly over the sorted names in folder."""
    names = [name for name in sorted(os.listdir(folder)) if os.path.getsize(os.path.join(folder, name)) <= largest]
    return [os.path.join(folder, name) for name in names[::max(1, len(names) // count)][:count]]


def main():
    """
    Measures what a scan costs before and after: with one tiny reference and
    one thread, where only reading and judging the package counts, and with
    all references and three threads, where loading them counts too. The
    packages are .tgz files of at most 2 MB, and 250 KB with all references.
    """
    ap = argparse.ArgumentParser()
    for name in ("before", "program", "tiny", "references", "packages", "work", "out"):
        ap.add_argument("--" + name, required=True)
    ap.add_argument("--rounds", type=int, default=3)
    args = ap.parse_args()
    many, few = pick(args.packages, 200, 2000000), pick(args.packages, 40, 250000)
    benign, malware = (os.path.join(args.references, side) for side in ("benign", "malware"))
    result = {"program_bytes": {"v19": os.path.getsize(args.before), "now": os.path.getsize(args.program)}}
    kinds = {"one tiny reference, 1 thread": (many, ["-p", "1", "-j", "1"], args.tiny, args.rounds, VARIANTS),
             "all references, 3 threads": (few, ["-j", "3", "-B", benign], malware, 2, ("v19", "both off", "fixed names", "both on"))}
    for kind, (packages, options, references, rounds, variants) in kinds.items():
        runs = {name: [] for name in variants}
        for _ in range(rounds):
            for name in variants:
                more = VARIANTS[name]
                program = args.before if more is None else args.program
                out = os.path.join(args.work, "cost")
                seconds, peak = run([program, "--mode", "known", *(more or []), *options, "-d", out, references, *packages], out)
                runs[name].append((seconds, scanning_seconds(out), peak))
        shutil.rmtree(os.path.join(args.work, "cost"), ignore_errors=True)
        result[kind] = {name: {"packages": len(packages), "seconds": [round(r[0], 1) for r in got],
                               "ms_per_package": round(statistics.median(r[1] for r in got) / len(packages) * 1000, 1),
                               "peak_MiB": round(max(r[2] for r in got) / 1024, 1)} for name, got in runs.items()}
        print(kind, json.dumps(result[kind]), flush=True)
    with open(args.out, "w") as f:
        f.write(json.dumps(result, indent=1) + "\n")


if __name__ == "__main__":
    main()
