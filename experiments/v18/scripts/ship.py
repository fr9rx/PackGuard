import argparse
import concurrent.futures
import filecmp
import json
import os
import subprocess


def main():
    """
    Learns the shipped grammar from all of p100 with the setting that
    compare.py chose, counts what its rules read and writes both as C source.
    Everything is done twice, with 1 and with 2 threads, and has to come out the same.
    """
    ap = argparse.ArgumentParser()
    for name in ("data", "compared", "groups", "bin", "out"):
        ap.add_argument("--" + name, required=True)
    args = ap.parse_args()
    packages = json.load(open(os.path.join(args.data, "packages.json")))
    setting = json.load(open(args.compared))["to_ship"]["rules"]
    os.makedirs(args.out, exist_ok=True)
    roles = os.path.join(args.out, "all.roles")
    with open(roles, "w") as f:
        f.write("".join({"malware": "m", "benign": "b"}.get(p["side"], "-") for p in packages) + "\n")

    def build(threads):
        """Builds the model once and returns the program's log."""
        done = subprocess.run([args.bin, os.path.join(args.data, "js"), roles, args.groups,
                               os.path.join(args.out, "model%d" % threads), str(threads), str(setting["rules"]),
                               str(setting["order"]), str(setting["window"]), str(setting["threshold"])],
                              capture_output=True, text=True)
        if done.returncode != 0:
            raise SystemExit(done.stdout + done.stderr)
        return done.stdout

    with concurrent.futures.ThreadPoolExecutor(2) as ex:
        logs = list(ex.map(build, (1, 2)))
    print({k: v for k, v in setting.items() if k != "every"})
    print(logs[0], end="")
    for kind in ("c", "rules", "r%d.csv" % setting["rules"]):
        if not filecmp.cmp(os.path.join(args.out, "model1." + kind), os.path.join(args.out, "model2." + kind), False):
            raise SystemExit("the second run gave another ." + kind)
    print("both runs gave the same grammar, counts and scores")


if __name__ == "__main__":
    main()
