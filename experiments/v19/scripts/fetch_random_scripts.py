import argparse
import concurrent.futures
import hashlib
import json
import os
import random
import sys
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "v15", "scripts"))

import fetch_benign_scripts as v15

registry = v15.registry
NAMES = "https://replicate.npmjs.com/registry/_all_docs?limit=%d&startkey=%s"
PAGE = 10000
STARTS = ["", "@d", "@m", "@t", "b", "d", "g", "m", "p", "s"]


def in_bytes(name):
    """Returns name as the bytes that the registry sorts names by."""
    return name.encode("utf-8", "surrogatepass")


def names_between(bounds):
    """Returns (names from the first bound up to but without the second, how many names the registry holds)."""
    start, end = bounds
    found, total = [], 0
    while True:
        page = json.loads(registry.get(NAMES % (PAGE, urllib.parse.quote(json.dumps(start)))))
        names = [row["id"] for row in page["rows"]]
        total = page["total_rows"]
        if names != sorted(names, key=in_bytes):
            raise SystemExit("the registry does not sort its names by bytes, so the ranges could miss some")
        fresh = [n for n in names if not found or n != found[-1]]
        found += [n for n in fresh if end is None or in_bytes(n) < in_bytes(end)]
        if len(names) < PAGE or (end is not None and in_bytes(names[-1]) >= in_bytes(end)):
            return found, total
        start = names[-1]


def all_names(path):
    """Returns the sorted names of every package in the registry, kept in path after the first call."""
    if not os.path.exists(path):
        with concurrent.futures.ThreadPoolExecutor(4) as ex:
            parts = list(ex.map(names_between, zip(STARTS, STARTS[1:] + [None])))
        names = sorted({n for own, _ in parts for n in own}, key=in_bytes)
        total = max(t for _, t in parts)
        print("names", len(names), "of", total, "that the registry counts", flush=True)
        if len(names) < 0.999 * total:
            raise SystemExit("the list of names is not complete")
        with open(path + ".part", "w") as f:
            json.dump(names, f)
        os.replace(path + ".part", path)
    with open(path) as f:
        return json.load(f)


def main():
    """
    Draws npm names at random and collects the install scripts of their latest
    versions from registry metadata, by the rules of v15 but without its limit
    on downloads. No package is fetched.
    """
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--malware-index", required=True)
    ap.add_argument("--malware", required=True)
    ap.add_argument("--benign", required=True)
    ap.add_argument("--tests", required=True)
    ap.add_argument("--count", type=int, default=100000)
    ap.add_argument("--seed", type=int, default=20261226)
    ap.add_argument("--jobs", type=int, default=20)
    args = ap.parse_args()
    meta_dir = os.path.join(args.out, "metadata")
    os.makedirs(meta_dir, exist_ok=True)

    names = all_names(os.path.join(args.out, "names.json"))
    drawn = random.Random(args.seed).sample(names, args.count)
    digest = hashlib.sha256("\n".join(drawn).encode("utf-8", "surrogatepass")).hexdigest()
    listed = len(names)
    del names
    banned, counts = v15.banned_keys(args)
    todo = [n for n in drawn if registry.norm_key(n).strip("_") not in banned]
    print("drawn", len(drawn), "known malware, references or test sets", len(drawn) - len(todo), flush=True)

    log_path = os.path.join(args.out, "lookups_random.jsonl")
    done = v15.finished_lookups(log_path)
    print("already looked up", len(done), flush=True)
    outcomes, rows = {}, []
    with concurrent.futures.ThreadPoolExecutor(args.jobs) as ex, open(log_path, "a", encoding="utf-8") as log:
        results = ex.map(lambda n: done.get(n) or v15.look_up(("random", n, None), meta_dir), todo)
        for i, (name, (outcome, row)) in enumerate(zip(todo, results), 1):
            if name not in done:
                log.write(json.dumps([name, outcome, row]) + "\n")
            outcomes[outcome] = outcomes.get(outcome, 0) + 1
            if row:
                rows.append(row)
            if i % 1000 == 0:
                log.flush()
                print("looked up", i, "of", len(todo), outcomes, flush=True)
    rows.sort(key=lambda r: r["name"])
    with open(os.path.join(args.out, "benign_scripts_random.jsonl"), "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")
    summary = {"listed": listed, "drawn": len(drawn), "seed": args.seed, "drawn_sha256": digest, "banned": counts,
               "looked_up": len(todo), "outcomes": outcomes, "kept": len(rows),
               "not_trivial": sum(not r["trivial"] for r in rows)}
    with open(os.path.join(args.out, "summary_random.json"), "w") as f:
        json.dump(summary, f, indent=1)
    print("DONE", json.dumps(summary), flush=True)


if __name__ == "__main__":
    main()
