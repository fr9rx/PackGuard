import argparse
import collections
import csv
import glob
import json
import os
import re
import subprocess
import zipfile
import zlib

RULES = {"R1": (1, False), "R2": (2, False), "R3": (3, False), "R5": (5, False),
         "M2": (2, True), "M3": (3, True), "M5": (5, True)}
MARGIN = 0.10
NORM_MARGIN = 0.07


def norm_name(name):
    """Normalises a package name the way build_refs.py and the scanner's groups do."""
    return re.sub(r"[/@_]+", "/", name.lower().lstrip("@"))


def folder_name(folder):
    """Returns the normalised package name of a <name>@<version> folder."""
    return norm_name(folder[:folder.rindex("@")])


def content_key(path):
    """Returns the (CRC-32, size) pair that a zip directory also stores for the file."""
    with open(path, "rb") as f:
        data = f.read()
    return zlib.crc32(data), len(data)


def zip_owners(data):
    """Lists, per file content, the (folder, file name) pairs that shipped it in v1 and v2, without extracting."""
    owners = collections.defaultdict(set)
    for path in sorted(glob.glob(os.path.join(data, "v[12]", "malware_js_*.zip"))):
        with zipfile.ZipFile(path) as z:
            for info in z.infolist():
                if not info.is_dir():
                    parts = info.filename.split("/")
                    owners[(info.CRC, info.file_size)].add((parts[-2], parts[-1]))
    return owners


def link(src, dst):
    """Hard-links src at dst unless dst exists. Returns 1 when a link was made, otherwise 0."""
    if os.path.exists(dst):
        return 0
    os.makedirs(os.path.dirname(dst), exist_ok=True)
    os.link(src, dst)
    return 1


def build(args, wanted):
    """
    Builds <work>/malware, p100 with every file linked once under each further
    package name that shipped it, and <work>/targets, the wanted packages with
    all their files. Names of test packages that p100 left out stay out.
    """
    owners = zip_owners(os.path.expanduser(args.data))
    refs = os.path.join(args.work, "malware")
    targets = os.path.join(args.work, "targets")
    folders = sorted(os.listdir(args.malware))
    known = {folder_name(f) for f in folders}
    tests = {folder_name(os.path.basename(p)) for p in glob.glob(os.path.join(args.tests, "*", "*"))
             if "@" in os.path.basename(p)[1:]}
    stats = collections.Counter()
    for folder in folders:
        for cur, _dirs, names in os.walk(os.path.join(args.malware, folder)):
            for name in names:
                src = os.path.join(cur, name)
                rel = os.path.relpath(src, args.malware)
                stats["p100 files"] += 1
                link(src, os.path.join(refs, rel))
                if folder in wanted:
                    link(src, os.path.join(targets, rel))
                key = content_key(src)
                held = {folder_name(folder)}
                if key not in owners:
                    stats["not in the zips"] += 1
                for other, base in sorted(owners.get(key, ())):
                    if other in wanted and other != folder:
                        stats["target files restored"] += link(src, os.path.join(targets, other, base))
                    group = folder_name(other)
                    if group in held:
                        continue
                    if group in tests and group not in known:
                        stats["links skipped, test package name"] += 1
                        continue
                    held.add(group)
                    stats["reference links added"] += link(src, os.path.join(refs, other, base))
    stats["reference folders"] = len(os.listdir(refs))
    print(json.dumps(stats))
    return refs, targets


def scan(args, refs, folders, out):
    """Scans the package folders against refs with the six nearest groups listed, one report per package."""
    os.makedirs(out, exist_ok=True)
    cmd = [args.packguard, "--mode", "known", "-j", str(args.threads), "-k", "6", "-B", args.benign, "-d", out, refs]
    with open(out + ".log", "wb") as log:
        subprocess.run(cmd + folders, check=True, stdout=subprocess.DEVNULL, stderr=log)


def flagged(chunk, own, rule, margin, judged_benign):
    """Applies a rule to a report chunk after taking the package's own group out of its nearest groups."""
    k, mean = RULES[rule]
    near = [n["ncd"] for n in chunk.get("near", []) if norm_name(n["group"]) != own][:k]
    if chunk.get("ignored") or len(near) < k:
        return False
    d = sum(near) / k if mean else near[-1]
    benign = chunk.get("benign_ncd")
    return d <= chunk["threshold"] and (not judged_benign or benign is None or d + margin < benign)


def verdicts(path, folder):
    """Returns the verdict of every rule for one report, with the package's own name held out."""
    with open(path, encoding="utf-8") as f:
        report = json.load(f)
    own = folder_name(folder)
    return {rule: any(flagged(c, own, rule, MARGIN, c["kind"] != "install_script") for c in report["chunks"])
            or any(flagged(c, own, rule, NORM_MARGIN, True) for c in report.get("normalized_chunks", []))
            for rule in RULES}


def main():
    """
    Asks whether p100 keeping each shared file under one package only could
    have changed calibrate's choice: rescores the packages R1 caught and
    another rule lost, on p100 (must repeat calibrate) and with shared files restored.
    """
    ap = argparse.ArgumentParser()
    ap.add_argument("--packguard", required=True)
    ap.add_argument("--packages", required=True)
    ap.add_argument("--malware", required=True)
    ap.add_argument("--benign", required=True)
    ap.add_argument("--tests", required=True)
    ap.add_argument("--data", default="~/PackGuard/data")
    ap.add_argument("--work", required=True)
    ap.add_argument("--rules", default="M2,M3")
    ap.add_argument("--threads", type=int, default=3)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()

    with open(args.packages, newline="") as f:
        rows = [r for r in csv.DictReader(f) if r["sample"] == "malware" and r["held_out"] == "name"]
    asked = args.rules.split(",")
    lost = {r["package"]: r for r in rows if r["R1"] == "1" and any(r[x] == "0" for x in asked)}
    names = sorted(lost)
    print("packages", len(names))

    refs, targets = build(args, set(names))
    before = os.path.join(args.work, "reports_p100")
    after = os.path.join(args.work, "reports_shared")
    scan(args, args.malware, [os.path.join(args.malware, n) for n in names], before)
    old = {n: verdicts(os.path.join(before, n + ".json"), n) for n in names}
    same = sum(old[n][x] == (lost[n][x] == "1") for n in names for x in RULES)
    print("verdicts that repeat calibrate: %d of %d" % (same, len(names) * len(RULES)))
    scan(args, refs, [os.path.join(targets, n) for n in names], after)
    new = {n: verdicts(os.path.join(after, n + ".json"), n) for n in names}

    result = {"packages": len(names), "repeat_calibrate": same, "verdicts": len(names) * len(RULES), "rules": {}}
    for x in asked:
        was = [n for n in names if lost[n][x] == "0"]
        still = [n for n in was if new[n]["R1"] and not new[n][x]]
        result["rules"][x] = {"lost": len(was), "still_lost": len(still), "recovered": sum(new[n][x] for n in was),
                              "most_allowed": len(rows) // 100}
        print(x, json.dumps(result["rules"][x]))
    with open(args.out, "w") as f:
        json.dump(result, f, indent=1)
        f.write("\n")


if __name__ == "__main__":
    main()
