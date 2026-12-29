import argparse
import json
import os
import subprocess
import sys

TIMES = ("seconds",)


def scan(program, mode, out, references, packages, threads):
    """Scans the packages in one mode and returns {name of the report: report without its times}."""
    os.makedirs(out, exist_ok=True)
    done = subprocess.run([program, "--mode", mode, "-j", str(threads), "-p", "8", "-d", out, *references, *packages],
                          stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    if done.returncode not in (0, 1):
        sys.exit("%s --mode %s ended with %d: %s" % (program, mode, done.returncode, done.stderr[-400:]))
    reports = {}
    for name in os.listdir(out):
        with open(os.path.join(out, name), encoding="utf-8") as f:
            reports[name] = {k: v for k, v in json.load(f).items() if k not in TIMES}
    return reports


def main():
    """
    Checks that a new scanner gives the same reports as an old one in Known and New mode: compares every report, apart from
    times, and names the keys that differ. Options that both understand can be added after --options.
    """
    parser = argparse.ArgumentParser()
    parser.add_argument("old")
    parser.add_argument("new")
    parser.add_argument("--references", required=True, help="a folder of packages, or a zip file of them")
    parser.add_argument("--packages", required=True, help="a file with one path per line")
    parser.add_argument("--every", type=int, default=1)
    parser.add_argument("--work", required=True)
    parser.add_argument("--threads", type=int, default=1)
    parser.add_argument("--options", nargs=argparse.REMAINDER, default=[])
    args = parser.parse_args()
    with open(args.packages, encoding="utf-8") as f:
        packages = [line.strip() for line in f if line.strip()][::args.every]
    references = ["--ref-zip", args.references] if args.references.endswith(".zip") else [args.references]
    different = 0
    for mode in ("known", "new"):
        old, new = (scan(program, mode, os.path.join(args.work, mode + "_" + side), args.options + references, packages, args.threads)
                    for side, program in (("old", args.old), ("new", args.new)))
        wrong = {}
        for name in sorted(old.keys() | new.keys()):
            a, b = old.get(name, {}), new.get(name, {})
            for key in sorted(a.keys() | b.keys()):
                if a.get(key) != b.get(key):
                    wrong.setdefault(key, []).append(name)
        flagged = sum(bool(r.get("flagged")) for r in new.values())
        print("%s: %d reports each, %d flagged, %s" % (mode, len(new), flagged, "all the same" if old and not wrong else "different"))
        for key, names in wrong.items():
            print("   %s differs in %d, such as %s" % (key, len(names), names[0]))
        different += len(wrong) + (not old)
    sys.exit(1 if different else 0)


if __name__ == "__main__":
    main()
