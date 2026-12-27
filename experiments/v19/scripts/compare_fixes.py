import argparse
import collections
import json
import os
import subprocess
from types import SimpleNamespace

import started

SETS = ("starters", "others", "npm_run", "malware")


def judged_texts(binary, scripts, out):
    """Returns {number of the script: the text judged as commands, in hexadecimal} as binary's script_symbols writes it."""
    subprocess.run([os.path.join(binary, "script_symbols"), scripts, out], check=True, stdout=subprocess.DEVNULL)
    with open(out + ".texts") as f:
        return dict(line.rstrip("\n").split("\t") for line in f)


def compare_texts(args):
    """Compares the judged text of every install script that was counted or measured, by the side it is on."""
    with open(os.path.join(args.model, "packages.json")) as f:
        packages = json.load(f)
    scripts = os.path.join(args.model, "scripts.list")
    before, after = (judged_texts(getattr(args, name), scripts, os.path.join(args.work, name)) for name in ("before", "bin"))
    result = {"scripts": dict(collections.Counter(packages[int(i)]["side"] for i in before)), "different": []}
    for i in sorted(before, key=int):
        if before[i] != after[i]:
            old, new = (bytes.fromhex(t[i]).decode("utf-8", "replace") for t in (before, after))
            result["different"].append({"side": packages[int(i)]["side"], "package": packages[int(i)]["folder"],
                                        "before": old, "after": new})
    return result


def package_paths(args):
    """Returns {set: the paths that started.py scanned}."""
    with open(os.path.join(args.started, "left.json")) as f:
        left = json.load(f)
    npm_run = os.path.join(args.started, "npm_run")
    return {"starters": started.packed(os.path.join(args.packages, "starters")),
            "others": started.packed(os.path.join(args.packages, "others")),
            "npm_run": sorted(os.path.join(npm_run, name) for name in os.listdir(npm_run)),
            "malware": [row["path"] for row in left]}


def verdict(report):
    """Returns what each check says about one package."""
    return [report["flagged"], report["script_model"]["flagged"], report["script_model"]["keywords"],
            report["install_trace"]["flagged"]]


def compare_reports(args, paths):
    """Compares the reports of both programs on the packages of one set, with tracing and the count model on."""
    label, packages = paths
    before, after = (started.scan(SimpleNamespace(work=os.path.join(args.work, name), bin=getattr(args, name)), label, packages)
                     for name in ("before", "bin"))
    result = {"packages": len(before), "missing": sorted(set(before) ^ set(after)), "different": []}
    for name in sorted(set(before) & set(after)):
        old, new = before[name], after[name]
        fields = [k for k in sorted(set(old) | set(new)) if k != "seconds" and old.get(k) != new.get(k)]
        if fields:
            result["different"].append({"package": name, "fields": fields, "same_verdicts": verdict(old) == verdict(new),
                                        "before": old["install_trace"]["items"], "after": new["install_trace"]["items"]})
    return result


def main():
    """Compares two builds on everything that was measured, to see whether the numbers still hold for the second one."""
    base = os.path.expanduser("~/pg-install-trace")
    ap = argparse.ArgumentParser()
    ap.add_argument("--before", default=base + "/bin_before", help="folder with the measured programs")
    ap.add_argument("--bin", default=base + "/bin", help="folder with the changed programs")
    ap.add_argument("--model", default=base + "/work/model")
    ap.add_argument("--started", default=base + "/work/started")
    ap.add_argument("--packages", default=base + "/benign_tgz")
    ap.add_argument("--work", default=base + "/work/compare")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    os.makedirs(args.work, exist_ok=True)
    result = {"judged_texts": compare_texts(args)}
    paths = package_paths(args)
    result["reports"] = {name: compare_reports(args, (name, paths[name])) for name in SETS}
    with open(args.out, "w") as f:
        json.dump(result, f, indent=1)
    print("judged texts:", result["judged_texts"]["scripts"], len(result["judged_texts"]["different"]), "different")
    for name, r in result["reports"].items():
        print("%s: %d packages, %d missing, %d different, %d of them with another verdict"
              % (name, r["packages"], len(r["missing"]), len(r["different"]),
                 sum(not d["same_verdicts"] for d in r["different"])))


if __name__ == "__main__":
    main()
