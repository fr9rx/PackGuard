import argparse
import json
import os
import random
import subprocess
import time


def only_by_model(reports, before):
    """Yields the reports in the folder reports that the count model flags and that nothing flagged before."""
    for name in sorted(os.listdir(reports)):
        with open(os.path.join(reports, name), encoding="utf-8") as f:
            report = json.load(f)
        with open(os.path.join(before, name), encoding="utf-8") as f:
            old = json.load(f)
        if report["count_flagged"] and not report["primitive_flagged"] and not old["flagged"]:
            yield name[:-len(".json")], report


def main():
    """Asks the unchanged Stage 2, through the app's bridge, about every package that only the count model flags."""
    ap = argparse.ArgumentParser()
    ap.add_argument("--python", required=True)
    ap.add_argument("--app", required=True, help="folder with bridge.py and the Stage 2 files")
    ap.add_argument("--model", required=True)
    ap.add_argument("--quick", required=True, help="the reports measure.py made")
    ap.add_argument("--tools", required=True)
    ap.add_argument("--sets", required=True, help="v13's reports of the test sets")
    ap.add_argument("--each", type=int, default=12, help="packages asked about per group, drawn at random")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    groups = {name: list(only_by_model(os.path.join(args.quick, "tools_" + name), os.path.join(args.tools, name)))
              for name in ("benign-obfuscator", "benign-obfuscator-high", "malware-obfuscator", "malware-obfuscator-high")}
    groups["benign test set"] = list(only_by_model(os.path.join(args.quick, "benign"), os.path.join(args.sets, "benign")))
    result = {group: {"only the model flags": len(own), "asked": 0, "called malicious": 0} for group, own in groups.items()}
    bridge = subprocess.Popen([args.python, "-I", "-B", os.path.join(args.app, "bridge.py"), "--model-dir", args.model],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, encoding="utf-8")
    bridge.stdout.readline()
    start = time.time()
    shuffled = {group: random.Random(1).sample(own, len(own)) for group, own in groups.items()}
    for i in range(args.each):
        for group, own in shuffled.items():
            if i >= len(own):
                continue
            package, report = own[i]
            bridge.stdin.write('{"id":1,"report":%s}\n' % json.dumps(report))
            bridge.stdin.flush()
            answer = json.loads(bridge.stdout.readline())
            result[group]["asked"] += 1
            result[group]["called malicious"] += answer["flagged"]
            print("%4.0f s %s %s %.3f" % (time.time() - start, group, package, answer["prob"]), flush=True)
    bridge.stdin.close()
    bridge.wait()
    with open(args.out, "w") as f:
        json.dump(result, f, indent=1)
    print(json.dumps(result, indent=1))


if __name__ == "__main__":
    main()
