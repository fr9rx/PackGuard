import argparse
import base64
import collections
import concurrent.futures
import hashlib
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "v9", "scripts"))

import fetch_benign_registry as registry

LIMIT = 20 * 1000 * 1000


def starters(data):
    """Returns the folder names of v15's benign packages whose install script only starts a .js file, 620 of them."""
    with open(os.path.join(data, "packages.json")) as f:
        packages = json.load(f)
    return [p["folder"] for p in packages if p["side"] == "benign_scripts" and not p["script"]]


def saved_versions(metadata):
    """Returns {folder name: dist entry of the package's saved version} from v15's registry metadata."""
    found = {}
    for name in os.listdir(metadata):
        with open(os.path.join(metadata, name)) as f:
            doc = json.load(f)
        for version, manifest in (doc.get("versions") or {}).items():
            found["%s@%s" % (doc["name"].replace("/", "_"), version)] = manifest.get("dist") or {}
    return found


def is_intact(blob, dist):
    """Returns True when blob has the checksum that the registry gives for it."""
    integrity = dist.get("integrity") or ""
    if integrity.startswith("sha512-"):
        return base64.b64encode(hashlib.sha512(blob).digest()).decode() == integrity.split()[0][7:]
    return hashlib.sha1(blob).hexdigest() == dist.get("shasum")


def fetch(folder, dist, out):
    """Saves the package file of folder in out, still packed. Returns what became of it."""
    path = os.path.join(out, folder + ".tgz")
    if os.path.exists(path):
        return "kept"
    if not dist.get("tarball"):
        return "no_metadata"
    try:
        blob = registry.get(dist["tarball"], gap=0.05, limit=LIMIT)
    except ValueError:
        return "too_large"
    except Exception:
        return "not_there"
    if not is_intact(blob, dist):
        return "wrong_checksum"
    with open(path + ".part", "wb") as f:
        f.write(blob)
    os.replace(path + ".part", path)
    return "kept"


def main():
    """Downloads the package files of benign packages by name, without unpacking or running anything."""
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", required=True, help="v15's data folder, only read")
    ap.add_argument("--metadata", required=True, help="v15's registry metadata, only read")
    ap.add_argument("--folders", help="file with one folder name per line, in place of the packages that start a .js file")
    ap.add_argument("--out", required=True)
    ap.add_argument("--summary", required=True)
    ap.add_argument("--jobs", type=int, default=8)
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)
    if args.folders:
        with open(args.folders, encoding="utf-8") as f:
            folders = [line.rstrip("\n") for line in f]
    else:
        folders = starters(args.data)
    dists = saved_versions(args.metadata)
    outcomes = {}
    with concurrent.futures.ThreadPoolExecutor(args.jobs) as ex:
        results = ex.map(lambda name: fetch(name, dists.get(name, {}), args.out), folders)
        for i, (name, outcome) in enumerate(zip(folders, results), 1):
            outcomes[name] = outcome
            if i % 100 == 0:
                print("fetched", i, "of", len(folders), flush=True)
    counts = collections.Counter(outcomes.values())
    with open(args.summary, "w") as f:
        json.dump({"wanted": len(folders), "outcomes": counts,
                   "missing": {n: o for n, o in sorted(outcomes.items()) if o != "kept"}}, f, indent=1)
    print("DONE wanted", len(folders), dict(counts), flush=True)


if __name__ == "__main__":
    main()
