import argparse
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from score_sets import rate

KINDS = {"count model of JavaScript": ("count_model",), "model of install commands": ("script_model",), "points": ("word_points",),
         "both models": ("count_model", "script_model"), "both models and the points": ("count_model", "script_model", "word_points"),
         "distance": ("distance",)}


def main():
    """
    Sums up what the checks that need no references flag on the test sets, by
    themselves and together, from the rows that score_sets.py wrote.
    """
    ap = argparse.ArgumentParser()
    ap.add_argument("--scan", required=True)
    ap.add_argument("--disjoint", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    with open(args.scan) as f:
        rows = [json.loads(line) for line in f]
    with open(args.disjoint) as f:
        apart = {(p["set"], p["package"]) for p in json.load(f)["packages"]}
    groups = {"all malware": [r for r in rows if r["set"] != "benign"],
              "malware sharing nothing": [r for r in rows if (r["set"], r["package"]) in apart],
              "benign": [r for r in rows if r["set"] == "benign"]}
    result = {kind: {name: rate(sum(any(r[c] for c in checks) for r in own), len(own)) for name, own in groups.items()}
              for kind, checks in KINDS.items()}
    with open(args.out, "w") as f:
        f.write(json.dumps(result, indent=1) + "\n")
    for kind, own in result.items():
        print("%-28s" % kind, "  ".join("%s %d of %d (%.1f%%; %.1f-%.1f)" % (name, r["count"], r["of"], *(100 * s for s in r["share"]))
                                        for name, r in own.items()))


if __name__ == "__main__":
    main()
