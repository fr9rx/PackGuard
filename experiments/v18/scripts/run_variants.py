import argparse
import concurrent.futures
import json
import os
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "v15", "scripts"))

from run_folds import WINDOWS, fold_runs, sampled, side_letter, time_runs


def main():
    """
    Runs both variants on every split of v15: tokens with v15's count_score,
    rules with grammar_score. The five outer runs leave out one part, the ten
    inner ones two, and the two runs by time split the malware by date.
    """
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", required=True, help="v15's data folder, only read")
    ap.add_argument("--bin", required=True)
    ap.add_argument("--calibrated", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--jobs", type=int, default=2)
    args = ap.parse_args()
    packages = json.load(open(os.path.join(args.data, "packages.json")))
    scored = sampled(args.calibrated)
    os.makedirs(args.out, exist_ok=True)
    groups = os.path.join(args.out, "groups.txt")
    with open(groups, "w") as f:
        f.writelines("%d\n" % p["group"] for p in packages)
    corpus = os.path.join(args.data, "js")

    def run(job):
        """Runs both programs for one split and returns their logs."""
        name, role = job
        letters = [side_letter(p, "js") for p in packages]
        roles = os.path.join(args.out, name + ".roles")
        with open(roles, "w") as f:
            f.write("".join(role(p, letter) if letter else "-" for p, letter in zip(packages, letters)) + "\n")
        log = ""
        for label, command in (
                ("tokens", ["count_score", corpus, roles, os.path.join(args.out, "tokens_%s.csv" % name), "2", *WINDOWS["js"]]),
                ("rules", ["grammar_score", corpus, roles, groups, os.path.join(args.out, "rules_" + name), "2"])):
            start = time.time()
            done = subprocess.run([os.path.join(args.bin, command[0]), *command[1:]], capture_output=True, text=True)
            if done.returncode != 0:
                raise SystemExit("%s %s failed: %s %s" % (label, name, done.stdout, done.stderr))
            log += "%s %s %.0f s\n%s" % (label, name, time.time() - start, done.stdout)
        return log

    with concurrent.futures.ThreadPoolExecutor(args.jobs) as ex:
        for log in ex.map(run, list(fold_runs(packages, scored)) + list(time_runs(packages))):
            print(log, end="", flush=True)
    print("DONE", flush=True)


if __name__ == "__main__":
    main()
