import argparse
import collections
import csv
import glob
import json
import os
import re
import subprocess

MOST = 145
WANTED = {"shell file": "shell", "node on another name": "other_name", "npm run": "script"}
BY_TEXT = {"shell file": re.compile(r"(?:^|[\s;&|])(?:sh|bash|\./)\s*[^\s;&|]*\.sh\b"),
           "node on another name": re.compile(r"\bnode\s+(?!-)(?![^\s;&|]*\.[cm]?js\b)[^\s;&|]+"),
           "npm run": re.compile(r"\b(?:npm|yarn|pnpm)\s+run\b")}


def main():
    """
    Sorts v15's 2,592 saved benign install scripts, as saved, by what they
    start, and lists the packages that start a shell file or run node on a file
    under another name, whose packages may be fetched, at most MOST of them. A
    plain text search beside it shows where the scanner sorts differently.
    """
    ap = argparse.ArgumentParser()
    ap.add_argument("--scripts", required=True, help="pattern of v15's benign_scripts_*.jsonl, only read")
    ap.add_argument("--bin", required=True)
    ap.add_argument("--work", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    rows = []
    for path in sorted(glob.glob(args.scripts)):
        with open(path, encoding="utf-8") as f:
            rows += [json.loads(line) for line in f]
    texts = os.path.join(args.work, "saved_scripts")
    os.makedirs(texts, exist_ok=True)
    with open(os.path.join(args.work, "saved.list"), "w") as f:
        for i, row in enumerate(rows):
            path = os.path.join(texts, "%d.txt" % i)
            with open(path, "w", encoding="utf-8", newline="") as own:
                own.write(row["scripts"])
            f.write("%d\t%s\n" % (i, path))
    done = subprocess.run([os.path.join(args.bin, "script_kinds"), os.path.join(args.work, "saved.list")],
                          capture_output=True, text=True, check=True)
    kinds = {int(r["number"]): r for r in csv.DictReader(done.stdout.splitlines())}
    summary, fetch = {"scripts": len(rows)}, set()
    for name, column in WANTED.items():
        own = [i for i in kinds if int(kinds[i][column]) > 0]
        found = [i for i, row in enumerate(rows) if BY_TEXT[name].search(row["scripts"])]
        summary[name] = {"scripts": len(own), "flagged_by_the_keyword_rule": sum(kinds[i]["rule"] == "1" for i in own),
                         "by_text": len(found), "only_here": len(set(own) - set(found)),
                         "only_by_text": len(set(found) - set(own)),
                         "packages": ["%s@%s" % (rows[i]["name"], rows[i]["version"]) for i in own]}
        if name != "npm run":
            fetch |= set(own)
    summary["to_fetch"] = len(fetch)
    with open(os.path.join(args.work, "to_fetch.txt"), "w", encoding="utf-8") as f:
        for i in sorted(fetch)[:MOST]:
            f.write("%s@%s\n" % (rows[i]["name"].replace("/", "_"), rows[i]["version"]))
    with open(args.out, "w") as f:
        json.dump(summary, f, indent=1)
    for name in WANTED:
        print(name, {k: v for k, v in summary[name].items() if k != "packages"})
    print("packages to fetch", len(fetch), dict(collections.Counter(rows[i]["source"] for i in fetch)))


if __name__ == "__main__":
    main()
