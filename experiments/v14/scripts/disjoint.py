"""Finds the malware packages of the test sets that share no name and no file with the references.

Files are only read and hashed. Names are compared as specs/light-mode-data.md defines it.
"""

import argparse
import hashlib
import json
import os
import re
import sys
from multiprocessing import Pool

MIN_BYTES = 64
VARIANTS = (("malware", "raw"), ("malware", "stripped"), ("malware+benign", "raw"), ("malware+benign", "stripped"))


def group(folder):
    """Returns the package name of a <name>@<version> folder without its version, in calibrate's spelling."""
    cut = folder.rfind("@")
    name = folder[:cut] if cut > 0 else folder
    return re.sub(r"[/@_]+", "/", name.lower().lstrip("@"))


def read_package(folder):
    """
    Returns the hashes, taken with all white space removed, of a package's files
    of 64 bytes or more: counted on the file as it is ("raw") and counted
    without the white space ("stripped").
    """
    hashes = {"raw": set(), "stripped": set()}
    for d, _, files in os.walk(folder):
        for f in files:
            with open(os.path.join(d, f), "rb") as handle:
                data = handle.read()
            if len(data) < MIN_BYTES:
                continue
            bare = b"".join(data.split())
            digest = hashlib.sha256(bare).digest()
            hashes["raw"].add(digest)
            if len(bare) >= MIN_BYTES:
                hashes["stripped"].add(digest)
    return hashes


def read_folder(pool, folder):
    """Returns (name, hashes) for every package folder below folder."""
    names = sorted(n for n in os.listdir(folder) if os.path.isdir(os.path.join(folder, n)))
    hashes = pool.map(read_package, [os.path.join(folder, n) for n in names], chunksize=16)
    return list(zip(names, hashes))


def flagged_count(reports, packages):
    """Returns how many of the packages are flagged in the reports, one folder per set."""
    count = 0
    for p in packages:
        with open(os.path.join(reports, p["set"], p["package"] + ".json"), encoding="utf-8") as f:
            count += bool(json.load(f).get("flagged"))
    return count


def main():
    """
    Writes the packages to --out. All four readings of the rule are counted; the
    first that gives the expected numbers is used, else the first one, and the
    exit status is 1.
    """
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--tests", required=True, help="folder with one folder of packages per set")
    ap.add_argument("--references", required=True, help="folder with malware/ and benign/")
    ap.add_argument("--reports", help="reports with one folder per set, to count the flagged packages")
    ap.add_argument("--benign-set", default="benign")
    ap.add_argument("--expect", type=int, default=662)
    ap.add_argument("--expect-flagged", type=int, default=623)
    ap.add_argument("--jobs", type=int, default=3)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    sets = sorted(d for d in os.listdir(args.tests)
                  if d != args.benign_set and os.path.isdir(os.path.join(args.tests, d)))
    with Pool(args.jobs) as pool:
        refs = {side: read_folder(pool, os.path.join(args.references, side)) for side in ("malware", "benign")}
        tests = {s: read_folder(pool, os.path.join(args.tests, s)) for s in sets}

    total = sum(len(p) for p in tests.values())
    found = {}
    counts = {}
    for sides, size in VARIANTS:
        known = [r for side in sides.split("+") for r in refs[side]]
        names = {group(n) for n, _ in known}
        files = set().union(*(h[size] for _, h in known))
        picked = []
        shares_name = 0
        for s, packages in tests.items():
            for name, hashes in packages:
                if group(name) in names:
                    shares_name += 1
                elif not hashes[size] & files:
                    picked.append({"set": s, "package": name})
        key = "%s references, 64 bytes counted %s" % (sides, size)
        found[key] = picked
        counts[key] = {"disjoint": len(picked), "share_name": shares_name,
                       "flagged": flagged_count(args.reports, picked) if args.reports else None}

    fits = [k for k, c in counts.items()
            if c["disjoint"] == args.expect and c["flagged"] in (None, args.expect_flagged)]
    rule = fits[0] if fits else next(iter(found))
    result = {"test_malware": total, "rule": rule, "reproduces": bool(fits), "count": len(found[rule]),
              "flagged": counts[rule]["flagged"], "readings": counts, "packages": found[rule]}
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=1)
    print("test malware packages: %d" % total)
    for key, c in counts.items():
        print("  %-52s disjoint %d, flagged %s, sharing the name %d" % (
            key, c["disjoint"], c["flagged"], c["share_name"]))
    print("used: %s (%s)" % (rule, "gives the expected numbers" if fits else "NO reading gives the expected numbers"))
    return 0 if fits else 1


if __name__ == "__main__":
    sys.exit(main())
