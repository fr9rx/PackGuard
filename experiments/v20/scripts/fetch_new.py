import argparse
import collections
import concurrent.futures
import io
import json
import os
import random
import re
import sys
import tarfile
import urllib.parse
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
for folder in ("v9", "v15", "v19"):
    sys.path.insert(0, os.path.join(HERE, "..", "..", folder, "scripts"))

import fetch_benign_packages as intact
import fetch_benign_scripts as v15
import fetch_datadog_all as datadog

registry = v15.registry
MOST_MALWARE, MOST_BENIGN = 500, 1000
LIMIT = 20 * 1000 * 1000
SEED = 20
PASSWORD = b"infected"
PLACEHOLDER = re.compile(r"-security(\.\d+)?$")


def key_of(name):
    """Returns the form in which package names are compared."""
    return registry.norm_key(name).strip("_")


def folder_names(root):
    """Returns the compared names of the <name>@<version> folders in root."""
    return {key_of(v15.package_name(d)) for d in os.listdir(root)}


def test_names(root):
    """Returns the compared names of the packages in all test sets below root."""
    sets = [os.path.join(root, s) for s in os.listdir(root) if os.path.isdir(os.path.join(root, s))]
    return set().union(*(folder_names(s) for s in sets))


def zip_paths(tree):
    """Returns {path: size} of the zips in a saved tree listing of GitHub."""
    return {e["path"]: e["size"] for e in tree if e["type"] == "blob" and e["path"].endswith(".zip")}


def november(index):
    """Returns (paths of DataDog's malicious_intent in the index of November, the newest date among them)."""
    with open(index) as f:
        keys = json.load(f)["samples"]
    start = "datadog|malicious_intent/"
    paths = {key[len(start):].rsplit("|", 2)[0] for key in keys if key.startswith(start)}
    return paths, max(filter(None, (datadog.parse_path(p)[2] for p in paths)))


def as_tgz(blob):
    """
    Returns the files of a DataDog zip as the bytes of an npm package file,
    below package/. Nothing is unpacked to disk; links and odd paths are left out.
    """
    out = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(blob)) as z, tarfile.open(fileobj=out, mode="w:gz") as t:
        for info in z.infolist():
            parts = info.filename.split("/")
            if info.is_dir() or ".." in parts or "\0" in info.filename or info.file_size > LIMIT:
                continue
            rest = parts[parts.index("package") + 1:] if "package" in parts[:-1] else parts[-1:]
            data = z.read(info, pwd=PASSWORD)
            member = tarfile.TarInfo("package/" + "/".join(rest))
            member.size = len(data)
            t.addfile(member, io.BytesIO(data))
    return out.getvalue()


def save(path, data):
    """Writes data to path in one step."""
    with open(path + ".part", "wb") as f:
        f.write(data)
    os.replace(path + ".part", path)


def fetch_malware(args):
    """
    Downloads up to MOST_MALWARE packages that DataDog added to malicious_intent
    since the index of November, one version per name, whose names are in
    neither the references nor the test sets. New is what is not in that index
    and has a later date than everything in it.
    """
    out = os.path.join(args.out, "malware_tgz")
    os.makedirs(out, exist_ok=True)
    before, newest = november(args.malware_index)
    now = zip_paths(datadog.list_kind(os.path.join(args.out, "tree"), "malicious_intent", False))
    known = folder_names(args.malware) | test_names(args.tests)
    by_name, left_out = collections.defaultdict(list), collections.Counter()
    for path, size in sorted(now.items()):
        name, version, date = datadog.parse_path(path)
        if path in before:
            left_out["already there in November"] += 1
        elif date is None or date <= newest:
            left_out["not in the index but not newer either"] += 1
        elif key_of(name) in known:
            left_out["name in the references or test sets"] += 1
        elif size > LIMIT:
            left_out["too large"] += 1
        else:
            by_name[key_of(name)].append((path, name, version))
    draw = random.Random(SEED)
    picked = [draw.choice(by_name[name]) for name in sorted(by_name)]
    draw.shuffle(picked)

    def fetch(job):
        """Saves one package as .tgz. Returns (folder name, what became of it)."""
        path, name, version = job
        folder = "%s@%s" % (name.replace("/", "__"), version)
        target = os.path.join(out, folder + ".tgz")
        if os.path.exists(target):
            return folder, "kept"
        try:
            url = datadog.RAW + "malicious_intent/" + urllib.parse.quote(path)
            save(target, as_tgz(registry.get(url, limit=LIMIT)))
        except Exception as e:
            return folder, "failed: %s" % type(e).__name__
        return folder, "kept"

    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        results = list(pool.map(fetch, picked[:MOST_MALWARE]))
    dates = {"%s@%s" % (n.replace("/", "__"), v): datadog.parse_path(p)[2] for p, n, v in picked}
    kept = sorted(f for f, outcome in results if outcome == "kept")
    summary = {"listed_now": len(now), "listed_in_november": len(before), "newest_in_november": newest,
               "left_out": left_out, "new_names": len(by_name),
               "wanted": min(len(picked), MOST_MALWARE), "outcomes": collections.Counter(o for _, o in results),
               "packages": [[f, dates[f]] for f in kept]}
    with open(os.path.join(args.out, "malware.json"), "w") as f:
        json.dump(summary, f, indent=1)
    print("MALWARE DONE", json.dumps({k: v for k, v in summary.items() if k != "packages"}), flush=True)


def fetch_benign(args):
    """
    Downloads the latest versions of up to MOST_BENIGN packages drawn at random
    from all npm names. Names of known malware, references and test sets are
    left out, and so are the empty packages that npm leaves in place of malware.
    """
    out = os.path.join(args.out, "benign_tgz")
    meta = os.path.join(args.out, "metadata")
    for folder in (out, meta):
        os.makedirs(folder, exist_ok=True)
    banned, counts = v15.banned_keys(args)
    for kind in ("malicious_intent", "compromised_lib"):
        listed = zip_paths(datadog.list_kind(os.path.join(args.out, "tree"), kind, False))
        banned |= {key_of(datadog.parse_path(path)[0]) for path in listed}
    with open(args.names) as f:
        names = json.load(f)
    drawn = random.Random(SEED).sample(names, 3 * MOST_BENIGN)
    todo = [n for n in drawn if key_of(n) not in banned]

    def fetch(name):
        """Saves the latest version of one package. Returns (folder name, what became of it)."""
        doc = registry.packument(name, meta)
        latest = ((doc or {}).get("dist-tags") or {}).get("latest")
        manifest = ((doc or {}).get("versions") or {}).get(latest)
        if not manifest:
            return name, "no metadata"
        if PLACEHOLDER.search(latest):
            return name, "placeholder of removed malware"
        folder = "%s@%s" % (name.replace("/", "__"), latest)
        return folder, intact.fetch(folder, manifest.get("dist") or {}, out)

    results, kept = [], 0
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        for at in range(0, len(todo), 100):
            if kept >= MOST_BENIGN:
                break
            results += pool.map(fetch, todo[at:at + min(100, MOST_BENIGN - kept)])
            kept = sum(o == "kept" for _, o in results)
            print("looked at", len(results), "kept", kept, flush=True)
    summary = {"names": len(names), "drawn": len(drawn), "banned": counts, "banned_names": len(banned),
               "looked_at": len(results), "outcomes": collections.Counter(o for _, o in results),
               "packages": sorted(f for f, o in results if o == "kept")}
    with open(os.path.join(args.out, "benign.json"), "w") as f:
        json.dump(summary, f, indent=1)
    print("BENIGN DONE", json.dumps({k: v for k, v in summary.items() if k != "packages"}), flush=True)


def main():
    """Downloads the new packages that only measure, malware or harmless ones, still packed. No package code is run."""
    home = os.path.expanduser
    ap = argparse.ArgumentParser()
    ap.add_argument("what", choices=["malware", "benign"])
    ap.add_argument("--out", default=home("~/pg-fixed-names/new"))
    ap.add_argument("--malware", default=home("~/pg-curve/seed20261114/p100/malware"))
    ap.add_argument("--benign", default=home("~/pg-curve/seed20261114/p100/benign"))
    ap.add_argument("--tests", default=home("~/pg-curve/test"))
    ap.add_argument("--malware-index", default=home("~/packguard-data/v9/index_cache.json"))
    ap.add_argument("--names", default=home("~/pg-install-trace/random/names.json"))
    args = ap.parse_args()
    (fetch_malware if args.what == "malware" else fetch_benign)(args)


if __name__ == "__main__":
    main()
