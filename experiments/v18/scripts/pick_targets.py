import argparse
import collections
import csv
import importlib.util
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "v14", "scripts"))
SPEC = importlib.util.spec_from_file_location("measure_v16", os.path.join(HERE, "..", "..", "v16", "scripts", "measure.py"))
v16 = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(v16)

from count_tricks import is_tool_output


def main():
    """
    Writes which packages the comparison is about: the malware that neither
    calibrate's run of v13 nor the install-script rule flags, split into the
    deciding packages, those with output of javascript-obfuscator and those
    without JavaScript; and the benign packages that are not flagged yet.
    """
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", required=True, help="v15's data folder, only read")
    ap.add_argument("--calibrated", required=True)
    ap.add_argument("--bin", required=True, help="the scanner, for the install-script rule")
    ap.add_argument("--work", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    packages = json.load(open(os.path.join(args.data, "packages.json")))
    number = {(p["side"], p["folder"]): i for i, p in enumerate(packages)}
    files = collections.defaultdict(list)
    for line in open(os.path.join(args.data, "js.list")):
        i, path = line.rstrip("\n").split("\t")
        files[int(i)].append(path)
    quiet = {"malware": [], "benign": []}
    with open(args.calibrated, newline="") as f:
        for r in csv.DictReader(f):
            if r["held_out"] == "name" or r["sample"] == "benign":
                if r["R1"] == "0":
                    quiet[r["sample"]].append(number[(r["sample"], r["package"])])
    flagged = {}
    for side in quiet:
        reports = v16.rule_verdicts(args, side, [packages[i]["path"] for i in quiet[side]])
        flagged[side] = {i for i in quiet[side] if reports[packages[i]["folder"]]["primitive_flagged"]}
    missed = sorted(set(quiet["malware"]) - flagged["malware"])
    tool = [i for i in missed if any(is_tool_output(open(path, "rb").read()) for path in files[i])]
    no_js = [i for i in missed if not files[i]]
    targets = {"missed": missed, "tool": tool, "no_js": no_js,
               "deciding": sorted(set(missed) - set(tool) - set(no_js)),
               "calm": sorted(set(quiet["benign"]) - flagged["benign"])}
    with open(args.out, "w") as f:
        json.dump(targets, f)
    print("missed by calibrate", len(quiet["malware"]), "of them flagged by the script rule", len(flagged["malware"]),
          "| benign not flagged", len(quiet["benign"]), "of them flagged by the script rule", len(flagged["benign"]))
    print({name: len(own) for name, own in targets.items()})
    for name in ("deciding", "calm"):
        print(name, "per part", sorted(collections.Counter(packages[i]["part"] for i in targets[name]).items()),
              "groups", len({packages[i]["group"] for i in targets[name]}))


if __name__ == "__main__":
    main()
