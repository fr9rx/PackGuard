import argparse
import csv
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "v15", "scripts"))

from judge import ORDERS, WINDOWS, choose, read_scores, value


def main():
    """
    Chooses the order, window and threshold of the shipped JavaScript model by
    v15's rule, from scores that every package got while it was not counted,
    and writes the roles that count every package.
    """
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", required=True)
    ap.add_argument("--calibrated", required=True)
    ap.add_argument("--roles", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    packages = json.load(open(os.path.join(args.data, "packages.json")))
    verdict = {}
    with open(args.calibrated, newline="") as f:
        for r in csv.DictReader(f):
            if r["held_out"] == "name" or r["sample"] == "benign":
                verdict[(r["sample"], r["package"])] = r["R1"] == "1"
    number = {(p["side"], p["folder"]): i for i, p in enumerate(packages)}
    missed = [number[k] for k, flagged in verdict.items() if k[0] == "malware" and not flagged]
    calm = [number[k] for k, flagged in verdict.items() if k[0] == "benign" and not flagged]
    scores = {}
    for part in sorted({p["part"] for p in packages}):
        scores.update(read_scores(args.data, "js", "parts_%d" % part))
    setting, threshold, caught = choose("js", scores, calm, missed)
    every = {}
    for order in ORDERS:
        for window in WINDOWS["js"]:
            top = sorted((value(scores.get(i), (order, window)) for i in calm), reverse=True)
            limit = max(top[int(len(calm) * 0.006)], 0.0)
            every["order %d window %d" % (order, window)] = {
                "threshold": round(limit, 4), "caught": sum(value(scores.get(i), (order, window)) > limit for i in missed)}
    result = {"order": setting[0], "window": setting[1], "threshold": round(threshold, 4), "caught": caught,
              "missed": len(missed), "benign": len(calm),
              "benign_flagged": sum(value(scores.get(i), setting) > round(threshold, 4) for i in calm), "every": every}
    with open(args.roles, "w") as f:
        f.write("".join({"malware": "m", "benign": "b"}.get(p["side"], "-") for p in packages) + "\n")
    with open(args.out, "w") as f:
        json.dump(result, f, indent=1)
    print(json.dumps(result, indent=1))


if __name__ == "__main__":
    main()
