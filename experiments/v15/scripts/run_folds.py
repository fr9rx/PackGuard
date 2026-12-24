import argparse
import concurrent.futures
import csv
import itertools
import json
import os
import subprocess
import time

WINDOWS = {"js": ("64", "256", "1024"), "scripts": ("16", "64", "256")}
MODELS = {"js": ("js", []), "scripts": ("scripts", []), "scripts_whole": ("scripts", ["whole"])}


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
    """Yields the two runs of the check by time: malware is split by date, benign code, which has no dates, by part."""
    days = sorted(p["date"] for p in packages if p["side"] == "malware" and p["date"])
    cuts = (days[int(len(days) * 0.64)], days[int(len(days) * 0.8)], "9999")
    print("malware cuts", cuts, flush=True)
    for name, until, held_out in (("time_threshold", 0, (0, 1)), ("time_final", 1, (0,))):
        counted = {p["group"] for p in packages
                   if ((p["date"] or "") < cuts[until] if p["side"] == "malware" else p["part"] not in held_out)}

        def role(p, letter, until=until, held_out=held_out, counted=counted):
            """Returns the role of p: what is not counted is scored only when nothing of its group was counted."""
            day = p["date"] or ""
            if day < cuts[until] if letter == "m" else p["part"] not in held_out:
                return letter
            due = day < cuts[until + 1] if letter == "m" else p["part"] == held_out[-1]
            return "s" if due and p["group"] not in counted else "-"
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
        model, (name, role) = job
        corpus, extra = MODELS[model]
        base = os.path.join(runs_dir, "%s_%s" % (model, name))
        letters = [side_letter(p, corpus) for p in packages]
        with open(base + ".roles", "w") as f:
            f.write("".join(role(p, letter) if letter else "-" for p, letter in zip(packages, letters)) + "\n")
        start = time.time()
        done = subprocess.run([os.path.join(args.bin, "count_score"), os.path.join(args.data, corpus), base + ".roles",
                               base + ".csv", "2", *WINDOWS[corpus], *extra], capture_output=True, text=True)
        if done.returncode != 0:
            raise SystemExit("%s failed: %s" % (base, done.stderr))
        return "%s %s %.0f s\n%s" % (model, name, time.time() - start, done.stdout)

    with concurrent.futures.ThreadPoolExecutor(args.jobs) as ex:
        for log in ex.map(run, [(m, r) for m in MODELS for r in runs]):
            print(log, end="", flush=True)
    print("DONE", flush=True)


if __name__ == "__main__":
    main()
