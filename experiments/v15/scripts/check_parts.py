import hashlib
import json
import pathlib
import sys
from collections import defaultdict
from multiprocessing import Pool


def fingerprints(path):
    """Returns the hashes of a package's files that have at least 64 bytes other than whitespace."""
    found = set()
    for f in pathlib.Path(path).rglob("*"):
        if f.is_file() and "node_modules" not in f.relative_to(path).parts:
            squeezed = b"".join(f.read_bytes().split())
            if len(squeezed) >= 64:
                found.add(hashlib.blake2b(squeezed).digest())
    return found


def plain(folder):
    """Returns the package name of a folder with case and scope spelling removed."""
    name = folder[:folder.rindex("@")].lower()
    return "/".join(p for p in name.replace("@", "/").replace("_", "/").replace("#", "/").split("/") if p)


def main():
    """Checks that no name and no file appears in two parts, sharing no code with prepare.py; exits 1 when one does."""
    packages = json.load(open(sys.argv[1]))
    names, files = defaultdict(set), defaultdict(set)
    with Pool(3) as pool:
        for p, found in zip(packages, pool.imap(fingerprints, [p["path"] for p in packages], chunksize=64)):
            names[plain(p["folder"])].add(p["part"])
            for key in found:
                files[key].add(p["part"])
    bad_names = [n for n, parts in names.items() if len(parts) > 1]
    bad_files = sum(len(parts) > 1 for parts in files.values())
    print("packages", len(packages), "names", len(names), "files", len(files))
    print("names in two parts", len(bad_names), bad_names[:5], "files in two parts", bad_files)
    sys.exit(1 if bad_names or bad_files else 0)


if __name__ == "__main__":
    main()
