import argparse
import collections
import concurrent.futures
import glob
import hashlib
import json
import multiprocessing
import os
import re
import sys
import tarfile

HOOKS = ("preinstall", "install", "postinstall")


def compared(name):
    """Returns a package name in lower case, without a leading @, with every run of / @ and _ as one /."""
    return re.sub("[/@_]+", "/", name.lower().lstrip("@"))


def command_text(data):
    """Returns the install commands of a package.json, joined."""
    try:
        scripts = json.loads(data.decode("utf-8-sig", "surrogateescape"))["scripts"]
        found = [scripts.get(hook) for hook in HOOKS]
        return "".join(c + "\n" for c in found if isinstance(c, str) and c).encode("utf-8", "surrogateescape")
    except Exception:
        return b""


def look(path):
    """Returns (path, SHA-256 of the file, short hashes of its code files and install commands)."""
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            digest.update(chunk)
    found = set()
    with tarfile.open(path, "r|gz") as archive:
        for member in archive:
            archive.members.clear()
            pieces = member.name.split("/")
            if not member.isfile() or "node_modules" in pieces or ".." in pieces:
                continue
            is_manifest = pieces[1:] == ["package.json"]
            if is_manifest or pieces[-1].endswith((".js", ".cjs", ".mjs", "install_scripts.txt")):
                data = archive.extractfile(member).read()
                if is_manifest:
                    data = command_text(data)
                bare = b"".join(data.split())
                if len(bare) >= 64:
                    found.add(hashlib.sha1(bare).digest()[:12])
    return path, digest.hexdigest(), found


def manifest_rows(base):
    """Yields every whole line of every manifest."""
    for path in glob.glob(os.path.join(base, "manifest", "*.jsonl")):
        with open(path) as f:
            for line in f:
                if line.endswith("\n"):
                    yield json.loads(line)


def test_set_names():
    """Returns the compared names of the packages in the six test sets."""
    names = set()
    tests = os.path.expanduser("~/pg-curve/test")
    for part in os.listdir(tests):
        if os.path.isdir(os.path.join(tests, part)):
            names |= {compared(d.rsplit("@", 1)[0]) for d in os.listdir(os.path.join(tests, part))}
    return names


def main():
    """
    Checks that the parts share no name and no file, hold no test-set name, and
    agree with the manifests. With --batch, only that batch of the counted
    harmless packages, against what the last whole check saw in test and check.
    Only the names and files of test and check are kept in memory.
    """
    ap = argparse.ArgumentParser()
    ap.add_argument("base")
    ap.add_argument("--batch", type=int)
    args = ap.parse_args()
    base = os.path.expanduser(args.base)
    state = os.path.join(base, "work", "verified_test_check.json")
    listed = {}
    for row in manifest_rows(base):
        if not row.get("part") or row.get("reason"):
            continue
        if args.batch is not None and (row["part"] != "count" or row.get("shard") != args.batch):
            continue
        file = "%s@%s.tgz" % (row["name"].replace("/", "__"), row["version"])
        folder = [base, "parts", row["part"], row["side"]]
        if row["part"] == "count" and row["side"] == "benign":
            folder.append(str(row["shard"]))
        listed[os.path.join(*folder, file)] = (row["part"], row["sha256"], compared(row["name"]))
    if args.batch is None:
        files = []
        for root, _, names in os.walk(os.path.join(base, "parts")):
            files += [os.path.join(root, n) for n in names if n.endswith(".tgz")]
        names, contents = collections.defaultdict(set), collections.defaultdict(set)
    else:
        folder = os.path.join(base, "parts", "count", "benign", str(args.batch))
        files = [os.path.join(folder, n) for n in os.listdir(folder) if n.endswith(".tgz")]
        with open(state) as f:
            saved = json.load(f)
        names = {p: set(saved["names"][p]) for p in ("test", "check")}
        contents = {p: {bytes.fromhex(h) for h in saved["files"][p]} for p in ("test", "check")}

    tests = test_set_names()
    problems, totals = collections.Counter(), collections.Counter()
    order = {"test": 0, "check": 1, "count": 2}
    files.sort(key=lambda p: (order.get(p[len(base):].split(os.sep)[2], 3), p))
    context = multiprocessing.get_context("forkserver")
    with concurrent.futures.ProcessPoolExecutor(2, mp_context=context) as pool:
        for at in range(0, len(files), 200):
            for path, whole, found in pool.map(look, files[at:at + 200], chunksize=4):
                pieces = path[len(base):].strip(os.sep).split(os.sep)
                part, side = pieces[1], pieces[2]
                totals[(part, side)] += 1
                if path not in listed:
                    problems["tarball not in a manifest"] += 1
                    continue
                _, digest, name = listed.pop(path)
                if whole != digest:
                    problems["tarball with a wrong hash"] += 1
                if name in tests:
                    problems["test-set names in " + part] += 1
                for earlier in ("test", "check"):
                    if order[earlier] >= order[part]:
                        continue
                    problems["names shared by %s and %s" % (earlier, part)] += name in names[earlier]
                    problems["files shared by %s and %s" % (earlier, part)] += not contents[earlier].isdisjoint(found)
                if part != "count":
                    names[part].add(name)
                    contents[part].update(found)
    problems["manifest rows without a tarball"] += sum(
        1 for path in listed if args.batch is not None or os.path.isdir(os.path.dirname(path)))

    if args.batch is None:
        lists = os.path.join(base, "manifest", "lists.sha256")
        if os.path.exists(lists):
            with open(lists) as f:
                for line in f:
                    digest, name = line.split()[:2]
                    with open(os.path.join(base, "manifest", name), "rb") as g:
                        text = g.read()
                    if hashlib.sha256(text).hexdigest() != digest:
                        problems["package list with a wrong hash"] += 1
                    part, side = name[:-5].split("_")
                    folder = os.path.join(base, "parts", part, side)
                    if sorted(line.split(" ", 1)[1] for line in text.decode().splitlines()) != sorted(os.listdir(folder)):
                        problems["package list that differs from the folder"] += 1
        else:
            problems["no lists.sha256"] += 1

    for key in sorted(totals):
        print("%-6s %-8s %6d tarballs" % (key[0], key[1], totals[key]))
    print("test-set names compared:", len(tests))
    for what, number in problems.items():
        print("%6d  %s" % (number, what))
    failed = sum(problems.values())
    if not failed and args.batch is None:
        with open(state, "w") as f:
            json.dump({"names": {p: sorted(names[p]) for p in ("test", "check")},
                       "files": {p: sorted(h.hex() for h in contents[p]) for p in ("test", "check")}}, f)
    if not failed and args.batch is not None:
        with open(os.path.join(base, "manifest", "batch_%d.verified" % args.batch), "w") as f:
            f.write("%d tarballs\n" % len(files))
    print("FAIL" if failed else "PASS")
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
