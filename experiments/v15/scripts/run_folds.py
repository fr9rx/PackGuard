import argparse
import concurrent.futures
import csv
import itertools
import json
import os
import subprocess
import time

WINDOWS = {"js": ("64", "256", "1024"), "scripts": ("16", "64", "256")}


def sampled(calibrated):
    """Returns the folder names of the malware packages that calibrate judged."""
    with open(calibrated, newline="") as f:
        return {r["package"] for r in csv.DictReader(f) if r["sample"] == "malware" and r["held_out"] == "name"}


def side_letter(package, corpus):
    """Returns m or b for a package that the corpus counts, or None for one that has no place in it."""
    if package["side"] == "malware":
        return "m"
    return "b" if package["side"] == ("benign" if corpus == "js" else "benign_scripts") else None


def fold_runs(packages, scored):
    """Yields (run name, roles function) for the five outer runs and the ten that leave out two parts."""
    parts = sorted({p["part"] for p in packages})
    for out in [(i,) for i in parts] + list(itertools.combinations(parts, 2)):
        def role(p, letter, out=out):
            """Returns the role of p when the parts in out are held out."""
            if p["part"] not in out:
                return letter
            return "s" if letter == "b" or p["folder"] in scored else "-"
        yield "parts_" + "_".join(map(str, out)), role


def time_runs(packages):
    """Yields the two runs of the check by time: the threshold run inside the older packages, and the final one."""
    cuts = {}
    for side in ("malware", "benign", "benign_scripts"):
        days = sorted(p["date"] for p in packages if p["side"] == side and p["date"])
        if days:
            cuts[side] = (days[int(len(days) * 0.64)], days[int(len(days) * 0.8)])
    print("time cuts", cuts, flush=True)
    for name, until in (("time_threshold", 0), ("time_final", 1)):
        counted = {p["group"] for p in packages if p["side"] in cuts and (p["date"] or "") < cuts[p["side"]][until]}

        def role(p, letter, until=until, counted=counted):
            """Returns the role of p for this cut: older is counted, newer is scored unless a counted package is close."""
            day, limits = p["date"] or "", cuts[p["side"]]
            if day < limits[until]:
                return letter
            if p["group"] in counted or (until == 0 and day >= limits[1]):
                return "-"
            return "s"
        yield name, role


def main():
    """Writes the roles of every run and starts count_score for each, a few at a time."""
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", required=True)
    ap.add_argument("--bin", required=True)
    ap.add_argument("--calibrated", required=True)
    ap.add_argument("--jobs", type=int, default=2)
    ap.add_argument("--time", action="store_true")
    args = ap.parse_args()
    packages = json.load(open(os.path.join(args.data, "packages.json")))
    scored = sampled(args.calibrated)
    runs_dir = os.path.join(args.data, "runs")
    os.makedirs(runs_dir, exist_ok=True)
    runs = list(time_runs(packages) if args.time else fold_runs(packages, scored))

    def run(job):
        """Runs count_score for one (corpus, run) and returns its log."""
        corpus, (name, role) = job
        base = os.path.join(runs_dir, "%s_%s" % (corpus, name))
        letters = [side_letter(p, corpus) for p in packages]
        with open(base + ".roles", "w") as f:
            f.write("".join(role(p, letter) if letter else "-" for p, letter in zip(packages, letters)) + "\n")
        start = time.time()
        done = subprocess.run([os.path.join(args.bin, "count_score"), os.path.join(args.data, corpus), base + ".roles",
                               base + ".csv", "2", *WINDOWS[corpus]], capture_output=True, text=True)
        if done.returncode != 0:
            raise SystemExit("%s failed: %s" % (base, done.stderr))
        return "%s %s %.0f s\n%s" % (corpus, name, time.time() - start, done.stdout)

    with concurrent.futures.ThreadPoolExecutor(args.jobs) as ex:
        for log in ex.map(run, [(c, r) for c in WINDOWS for r in runs]):
            print(log, end="", flush=True)
    print("DONE", flush=True)


if __name__ == "__main__":
    main()
