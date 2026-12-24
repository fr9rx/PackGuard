import argparse
import collections
import concurrent.futures
import glob
import hashlib
import json
import os
import random
import re
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "v2", "scripts"))

from build_dataset import install_scripts, trivial_scripts

PARTS = 5
SEED = 1
MIN_SHARED = 64
JS_EXT = (".js", ".cjs", ".mjs")
SCRIPTS_FILE = "install_scripts.txt"
SPACE = b" \t\n\r\v\f"


def norm_name(name):
    """Returns a package name in the form names are compared in: lower case, every run of '/', '@', '_' as one '/'."""
    return re.sub(r"[/@_#]+", "/", name.lower()).strip("/")


def split_folder(folder):
    """Returns (normalised name, version) of a '<name>@<version>' folder."""
    name, version = folder.rsplit("@", 1)
    return norm_name(name), version


def package_files(root):
    """Returns the sorted paths of the JavaScript files and install scripts below root, outside node_modules."""
    out = []
    for folder, dirs, files in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d != "node_modules")
        out += [os.path.join(folder, f) for f in sorted(files) if f.endswith(JS_EXT) or f == SCRIPTS_FILE]
    return out


def publish_dates(args):
    """Returns {(side, normalised name, version): date} from v9's index and benign manifest."""
    dates = {}
    for key in json.load(open(args.malware_index))["samples"]:
        source, path = key.split("|")[:2]
        parts = path.split("/")
        day = re.match(r"\d{4}-\d{2}-\d{2}", parts[-1])
        if day:
            name = norm_name("/".join(parts[1 if source == "datadog" else 0:-2]))
            at = ("malware", name, parts[-2])
            dates[at] = min(day.group(), dates.get(at, "9999"))
    for row in json.load(open(args.benign_manifest)):
        dates[("benign", norm_name(row["name"]), row["version"])] = row["published"]
    return dates


def authored_scripts(row, meta_dir):
    """
    Returns the install scripts of a fetched package without the
    "node-gyp rebuild" that npm itself adds to the registry's copy of a
    package with a .gyp file: the package.json that a scan reads lacks it.
    """
    doc = json.load(open(os.path.join(meta_dir, row["name"].replace("/", "__") + ".json")))
    manifest = doc["versions"].get(row["version"])
    if manifest is None:
        return row["scripts"]
    scripts = manifest.get("scripts") or {}
    if manifest.get("gypfile") and scripts.get("install") == "node-gyp rebuild" and "preinstall" not in scripts:
        scripts = {k: v for k, v in scripts.items() if k != "install"}
        return install_scripts(json.dumps({"scripts": scripts}).encode("utf-8", "surrogatepass")).decode("utf-8", "replace")
    return row["scripts"]


def write_lists(args):
    """Numbers every package, looks up its date and writes the file lists for tokenise."""
    dates = publish_dates(args)
    packages = []
    for side, root in (("malware", args.malware), ("benign", args.benign)):
        for folder in sorted(os.listdir(root)):
            name, version = split_folder(folder)
            packages.append({"side": side, "folder": folder, "name": name, "path": os.path.join(root, folder),
                             "date": dates.get((side, name, version))})
    root = os.path.join(args.out, "benign_scripts")
    changed = emptied = 0
    for source in sorted(glob.glob(args.scripts)):
        for line in open(source, encoding="utf-8"):
            row = json.loads(line)
            text = authored_scripts(row, os.path.join(os.path.dirname(source), "metadata"))
            changed += text != row["scripts"]
            emptied += not text
            if not text:
                continue
            row["scripts"] = text
            folder = "%s@%s" % (row["name"].replace("/", "_"), row["version"])
            path = os.path.join(root, folder)
            os.makedirs(path, exist_ok=True)
            with open(os.path.join(path, SCRIPTS_FILE), "w", encoding="utf-8", newline="") as f:
                f.write(row["scripts"])
            packages.append({"side": "benign_scripts", "folder": folder, "name": norm_name(row["name"]),
                             "path": path, "date": row["published"]})
    with open(os.path.join(args.out, "js.list"), "w") as js, open(os.path.join(args.out, "scripts.list"), "w") as sh:
        for i, p in enumerate(packages):
            p["js"] = p["script"] = p["trivial_script"] = 0
            for path in package_files(p["path"]):
                if os.path.basename(path) != SCRIPTS_FILE:
                    p["js"] += 1
                    js.write("%d\t%s\n" % (i, path))
                elif trivial_scripts(open(path, "rb").read()):
                    p["trivial_script"] = 1
                else:
                    p["script"] = 1
                    sh.write("%d\t%s\n" % (i, path))
    json.dump(packages, open(os.path.join(args.out, "packages.json"), "w"), indent=0)
    print("node-gyp line added by npm removed from", changed, "packages,", emptied, "of them have no other script")
    for side in ("malware", "benign", "benign_scripts"):
        own = [p for p in packages if p["side"] == side]
        print(side, len(own), "dated", sum(p["date"] is not None for p in own), "with js", sum(p["js"] > 0 for p in own),
              "scripts", sum(p["script"] for p in own), "trivial scripts", sum(p["trivial_script"] for p in own),
              "script only", sum(p["script"] and not p["js"] for p in own))


def file_keys(path):
    """Returns the content hashes, whitespace ignored, of a package's files of at least MIN_SHARED bytes."""
    keys = []
    for f in package_files(path):
        data = open(f, "rb").read().translate(None, SPACE)
        if len(data) >= MIN_SHARED:
            keys.append(hashlib.sha256(data).hexdigest())
    return keys


def write_parts(args):
    """Joins packages that share a name or a file and deals the groups into PARTS parts of even size per side."""
    path = os.path.join(args.out, "packages.json")
    packages = json.load(open(path))
    parent = list(range(len(packages)))

    def find(i):
        """Returns the root of i's group, shortening the path to it."""
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    first = {}
    with concurrent.futures.ProcessPoolExecutor(args.jobs) as ex:
        for i, keys in enumerate(ex.map(file_keys, [p["path"] for p in packages], chunksize=64)):
            for key in keys + ["name:" + packages[i]["name"]]:
                parent[find(i)] = find(first.setdefault(key, i))
    groups = collections.defaultdict(list)
    for i in range(len(packages)):
        groups[find(i)].append(i)
    order = sorted(groups.values())
    random.Random(SEED).shuffle(order)
    order.sort(key=len, reverse=True)
    sizes = {s: [0] * PARTS for s in ("malware", "benign", "benign_scripts")}
    total = collections.Counter(p["side"] for p in packages)
    for group in order:
        count = collections.Counter(packages[i]["side"] for i in group)
        part = min(range(PARTS), key=lambda k: (sum((sizes[s][k] + n) / total[s] for s, n in count.items()), k))
        for s, n in count.items():
            sizes[s][part] += n
        for i in group:
            packages[i]["part"] = part
            packages[i]["group"] = find(i)
    json.dump(packages, open(path, "w"), indent=0)
    print("groups", len(order), "largest", [len(g) for g in order[:8]], "parts", sizes)
    print("groups holding both sides", sum(len({packages[i]["side"] == "malware" for i in g}) == 2 for g in order))


def main():
    """Runs one step: 'lists' numbers the packages and lists their files, 'parts' splits them for the five-part test."""
    ap = argparse.ArgumentParser()
    ap.add_argument("step", choices=["lists", "parts"])
    ap.add_argument("--out", required=True)
    ap.add_argument("--malware", default="/root/pg-curve/seed20261114/p100/malware")
    ap.add_argument("--benign", default="/root/pg-curve/seed20261114/p100/benign")
    ap.add_argument("--scripts", default="/root/pg-count/scripts-data/benign_scripts_*.jsonl")
    ap.add_argument("--malware-index", default="/root/packguard-data/v9/index_cache.json")
    ap.add_argument("--benign-manifest", default="/root/packguard-data/v9/benign_new_manifest.json")
    ap.add_argument("--jobs", type=int, default=3)
    args = ap.parse_args()
    os.makedirs(args.out, exist_ok=True)
    (write_lists if args.step == "lists" else write_parts)(args)


if __name__ == "__main__":
    main()
