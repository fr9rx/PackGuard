import argparse
import collections
import concurrent.futures
import gzip
import hashlib
import io
import json
import multiprocessing
import os
import shutil
import subprocess
import sys
import tarfile
import time
import types
import zipfile
import zlib

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import light
import build_refs

SOURCES = ["datadog", "npmanalysis", "malpkg"]
WANTED = 3000
LEAST_MALWARE = 5000
MEMBER_LIMIT = 64 << 20
EARLIER = {"test": (), "check": ("test",), "count": ("test", "check")}
PARTS = os.path.join(light.BASE, "parts")
MANIFEST = os.path.join(light.BASE, "manifest")
WORK = os.path.join(light.BASE, "work")
V9_INDEX = os.path.expanduser("~/packguard-data/v9/index_cache.json")


def select_with_reasons(rows, cache, args):
    """Runs build_refs.select() with the test-set names left out. Returns (kept, stats, {row key: what became of it})."""
    reasons, current = {}, [None]
    original_rec, original_collections = build_refs.sample_rec, build_refs.collections

    class Traced(collections.Counter):
        """A counter that notes which reason the row in hand was counted under."""

        def __setitem__(self, key, value):
            """Counts as a Counter does and notes the reason."""
            if current[0] and not key.startswith("files_") and key not in ("indexed", "quality_pass", "leak_pass"):
                reasons[current[0]] = "name in a test set" if key == "leak_real_name" else key
            super().__setitem__(key, value)

    def noted(cache, key):
        """Remembers which row is in hand."""
        current[0] = key
        return original_rec(cache, key)

    build_refs.sample_rec = noted
    build_refs.collections = types.SimpleNamespace(Counter=collections.Counter,
                                                   defaultdict=lambda _: collections.defaultdict(Traced))
    try:
        kept, stats = build_refs.select(rows, cache, {}, (light.test_set_names(), set(), set()), args)
    finally:
        build_refs.sample_rec, build_refs.collections = original_rec, original_collections
    return kept, stats, reasons


def measure(job):
    """Returns (SHA-256, unpacked bytes) of one raw archive."""
    path, fmt = job
    total = 0
    try:
        if fmt == "tgz":
            with tarfile.open(path, mode="r|*") as t:
                while True:
                    member = t.next()
                    if member is None or total > 1 << 32:
                        break
                    t.members.clear()
                    total += max(member.size, 0)
        else:
            with zipfile.ZipFile(path) as z:
                total = sum(i.file_size for i in z.infolist())
    except Exception:
        total = None
    return light.sha256_file(path), total


class Misread(Exception):
    """unzip did not give the bytes that the zip lists."""


def unzipped_members(path, pwd):
    """
    Yields (name, size, read) as build_refs.iter_members() does for a zip, but
    lets unzip decrypt: it writes every member to a pipe, one after another, and
    nothing to disk. Far faster than Python's own decryption.
    """
    with zipfile.ZipFile(path) as z:
        infos = z.infolist()
    if len(infos) > build_refs.MAX_MEMBERS:
        raise light.TooLarge()
    with subprocess.Popen(["unzip", "-P", pwd.decode(), "-p", path], stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL) as process:
        try:
            for info in infos:
                left = [info.file_size]

                def read(info=info, left=left):
                    """Returns the bytes of the member in hand."""
                    data = process.stdout.read(left[0])
                    left[0] = 0
                    if len(data) != info.file_size or zlib.crc32(data) != info.CRC:
                        raise Misread()
                    return data

                if not info.is_dir():
                    yield info.filename, info.file_size, read
                while left[0]:
                    chunk = process.stdout.read(min(left[0], 1 << 20))
                    if not chunk:
                        raise Misread()
                    left[0] -= len(chunk)
        finally:
            process.kill()


def repack(job):
    """
    Writes the regular files of one raw archive as an npm package file below
    package/, without unpacking to disk, and returns what inspect() says of it
    with its hash, or why it could not be done.
    """
    path, fmt, target = job
    pwd = b"infected" if fmt == "zip-infected" else None
    if pwd:
        try:
            return write_package(unzipped_members(path, pwd), target)
        except Misread:
            pass
    return write_package(build_refs.iter_members(path, fmt, pwd), target)


def write_package(members, target):
    """Writes the (name, size, read) of members to target for repack()."""
    written, total = set(), 0
    try:
        with open(target + ".part", "wb") as raw:
            with gzip.GzipFile(filename="", mode="wb", fileobj=raw, compresslevel=4, mtime=0) as z:
                with tarfile.open(fileobj=z, mode="w|") as t:
                    for name, size, read in members:
                        if not build_refs.safe_name(name) or size > MEMBER_LIMIT or name.endswith("/"):
                            continue
                        parts = name.split("/")
                        rest = parts[parts.index("package") + 1:] if "package" in parts[:-1] else parts[-1:]
                        flat = "package/" + "/".join(rest)
                        if flat in written:
                            continue
                        total += size
                        if total > light.UNPACKED_LIMIT:
                            raise light.TooLarge()
                        data = read()
                        member = tarfile.TarInfo(flat)
                        member.size = len(data)
                        t.addfile(member, io.BytesIO(data))
                        t.members.clear()
                        written.add(flat)
        found = light.inspect(target + ".part")
        found["sha256"] = light.sha256_file(target + ".part")
        os.replace(target + ".part", target)
        return found
    except light.TooLarge:
        reason = "over the size limit"
    except Misread:
        os.remove(target + ".part")
        raise
    except Exception as e:
        reason = "unreadable: %s" % type(e).__name__
    if os.path.exists(target + ".part"):
        os.remove(target + ".part")
    return {"reason": reason}


def take_earlier(rows, cache):
    """
    Takes from v9's index, only read, what build_refs already said about an
    archive with the same source, path and size. Returns how many it took.
    """
    if all(r["key"] in cache["samples"] for r in rows):
        return 0
    old = build_refs.load_cache(V9_INDEX)["samples"]
    old = {key.rsplit("|", 1)[0]: rec for key, rec in old.items()}
    taken = 0
    for r in rows:
        rec = old.get(r["key"].rsplit("|", 1)[0])
        if r["key"] not in cache["samples"] and rec is not None and "error" not in rec:
            cache["samples"][r["key"]] = rec
            taken += 1
    return taken


def workers():
    """Returns two worker processes that start clean, without a copy of what this process holds."""
    return concurrent.futures.ProcessPoolExecutor(2, mp_context=multiprocessing.get_context("forkserver"))


def write_rows(path, rows):
    """Writes {row key: manifest row} in one step."""
    with open(path + ".part", "w") as f:
        for key, row in rows.items():
            f.write(json.dumps({"key": key, "row": row}) + "\n")
    os.replace(path + ".part", path)


def read_rows(path):
    """Returns the {row key: manifest row} that write_rows() wrote."""
    return {line["key"]: line["row"] for line in light.journal(path)}


def select_malware():
    """
    Indexes the raw archives, applies the rules and splits the kept packages by
    date. Writes a manifest row for every archive and the packages of each part.
    """
    raw = os.path.join(light.BASE, "raw")
    rows = build_refs.load_samples(raw, SOURCES)
    cache_path = os.path.join(WORK, "index_cache.json")
    cache = build_refs.load_cache(cache_path)
    print("indexing", len(rows), "archives,", take_earlier(rows, cache), "of them as v9 indexed them", flush=True)
    build_refs.index_all(rows, cache, 2, cache_path)
    build_refs.save_cache(cache_path, cache)
    if cache["volatile"]:
        raise SystemExit("%d archives could not be indexed this time, start again: %s"
                         % (len(cache["volatile"]), next(iter(cache["volatile"].values()))))

    dates = {}
    for r in rows:
        if r["published"]:
            key = (light.norm(r["name"]), r["version"])
            dates[key] = min(r["published"], dates.get(key, r["published"]))
    filled = 0
    for r in rows:
        if not r["published"] and (light.norm(r["name"]), r["version"]) in dates:
            r["published"] = dates[(light.norm(r["name"]), r["version"])]
            filled += 1
    print("dates taken from the same name and version in another source:", filled, flush=True)

    args = argparse.Namespace(shape_cap=1, name_cap=3, max_js_bytes=1 << 20, min_bytes=256, target=0)
    kept, stats, reasons = select_with_reasons(rows, cache, args)
    build_refs.print_funnel(stats, SOURCES)
    print("kept by the rules:", len(kept), flush=True)
    if len(kept) < LEAST_MALWARE:
        raise SystemExit("STOP: under %d malware packages are kept by the rules" % LEAST_MALWARE)

    print("hashing the raw archives", flush=True)
    with workers() as pool:
        measured = list(pool.map(measure, [(r["path"], r["format"]) for r in rows], chunksize=16))
    manifest = {}
    for r, (digest, unpacked) in zip(rows, measured):
        rec = build_refs.sample_rec(cache, r["key"])
        manifest[r["key"]] = {
            "name": r["name"], "version": r["version"], "source": r["provider"], "published": r["published"],
            "side": "malware", "part": None, "source_sha256": digest, "sha256": None, "unpacked": unpacked,
            "js_bytes": sum(f[1] for f in rec.get("files", [])), "shape": None,
            "reason": None if reasons.get(r["key"]) == "kept" else reasons.get(r["key"])}

    kept.sort(key=lambda k: (light.norm(k["name"]), str(k["version"])))
    kept.sort(key=lambda k: k["published"] or "", reverse=True)
    tenth = round(len(kept) / 10)
    split = {"test": kept[:tenth], "check": kept[tenth:2 * tenth], "count": kept[2 * tenth:]}
    for part, members in split.items():
        dated = [k["published"] for k in members if k["published"]]
        print(part, len(members), "dates", min(dated, default=None), "to", max(dated, default=None),
              "undated", len(members) - len(dated), flush=True)
        for k in members:
            manifest[k["_row"]["key"]]["shape"] = k["shape"]
    write_rows(os.path.join(WORK, "malware_rows.jsonl"), manifest)
    with open(os.path.join(WORK, "split.json.part"), "w") as f:
        json.dump({part: [{"key": k["_row"]["key"], "name": k["name"], "folder": k["folder"],
                           "path": k["_row"]["path"], "format": k["_row"]["format"]} for k in members]
                   for part, members in split.items()}, f)
    os.replace(os.path.join(WORK, "split.json.part"), os.path.join(WORK, "split.json"))


def write_malware(part):
    """Writes the malware tarballs of one part that share nothing with earlier parts, and holds them."""
    with open(os.path.join(WORK, "split.json")) as f:
        members = json.load(f)[part]
    rows = read_rows(os.path.join(WORK, "malware_rows.jsonl"))
    rows = {k["key"]: rows[k["key"]] for k in members}
    held = light.Held()
    out = os.path.join(PARTS, part, "malware")
    shutil.rmtree(out, ignore_errors=True)
    os.makedirs(out)
    jobs = [(k["path"], k["format"], os.path.join(out, k["folder"] + ".tgz")) for k in members]
    counts = collections.Counter()
    with workers() as pool:
        for k, job, found in zip(members, jobs, pool.map(repack, jobs, chunksize=4)):
            row = rows[k["key"]]
            shared = None if found.get("reason") else held.clash(k["name"], found["hashes"], EARLIER[part])
            reason = found.get("reason") or (shared and "%s in an earlier part" % shared)
            if reason:
                row["reason"] = reason
                if os.path.exists(job[2]):
                    os.remove(job[2])
            else:
                row.update(part=part, sha256=found["sha256"], unpacked=found["unpacked"], js_bytes=found["js_bytes"])
                held.add(part, k["name"], found["hashes"])
            counts[reason or "kept"] += 1
    held.db.commit()
    write_rows(os.path.join(WORK, "malware_%s.jsonl" % part), rows)
    print("MALWARE", part, dict(counts), light.memory(), flush=True)


def draw_benign(part):
    """
    Downloads the latest versions of WANTED packages drawn at random, as they
    come, for one part. Resumes from the part's manifest.
    """
    out = os.path.join(PARTS, part, "benign")
    staging = os.path.join(light.BASE, "staging", part)
    path = os.path.join(MANIFEST, part + "_benign.jsonl")
    os.makedirs(out, exist_ok=True)
    held = light.Held()
    for kept in light.journal(os.path.join(WORK, part + "_hashes.jsonl")):
        held.add(part, kept["name"], kept["hashes"])
    held.db.commit()
    with open(os.path.join(light.BASE, "lists", part + "_order.txt"), encoding="utf-8", errors="surrogatepass") as f:
        drawn = f.read().split("\n")[:-1]
    counts, start = collections.Counter(), 0
    for row in light.journal(path):
        start = row["i"] + 1
        counts[row["reason"] or "kept"] += 1
    print(part, "resume at name", start, "kept", counts["kept"], light.memory(), flush=True)
    npm, started = light.Npm(), time.time()
    with open(path, "a") as manifest:
        rows = light.drawn_rows(npm, iter(drawn[start:]), part, staging, start=start)
        for row in rows:
            if counts["kept"] >= WANTED:
                break
            hashes = row.pop("hashes", None)
            staged = os.path.join(staging, "%d.tgz" % row["i"])
            if not row["reason"]:
                shared = held.clash(row["name"], hashes, EARLIER[part])
                row["reason"] = shared and "%s in an earlier part" % shared
            if not row["reason"]:
                os.replace(staged, os.path.join(out, build_refs.flat_folder(row["name"], row["version"]) + ".tgz"))
                held.add(part, row["name"], hashes)
                held.db.commit()
            elif os.path.exists(staged):
                os.remove(staged)
            manifest.write(json.dumps(row) + "\n")
            manifest.flush()
            counts[row["reason"] or "kept"] += 1
            if (row["i"] + 1) % 500 == 0:
                print(part, "looked at", row["i"] + 1, "kept", counts["kept"], round(time.time() - started), "s",
                      light.memory(), dict(npm.seen), flush=True)
        rows.close()
    if counts["kept"] < WANTED:
        raise SystemExit("STOP: the draw of %s ran out" % part)
    print("BENIGN", part, dict(counts), light.memory(), flush=True)


def write_lists():
    """Writes the SHA-256 of the sorted package list of each part and side of the locked test and check set."""
    lines = []
    for part in ("test", "check"):
        for side in ("malware", "benign"):
            folder = os.path.join(PARTS, part, side)
            listing = "".join("%s %s\n" % (light.sha256_file(os.path.join(folder, n)), n)
                              for n in sorted(os.listdir(folder)) if n.endswith(".tgz"))
            with open(os.path.join(MANIFEST, "%s_%s.list" % (part, side)), "w") as f:
                f.write(listing)
            lines.append("%s %s_%s.list %d packages" % (hashlib.sha256(listing.encode()).hexdigest(), part, side,
                                                        listing.count("\n")))
    path = os.path.join(MANIFEST, "lists.sha256")
    with open(path + ".part", "w") as f:
        f.write("\n".join(lines) + "\n")
    os.replace(path + ".part", path)
    print("\n".join(lines), flush=True)


def write_manifest():
    """Writes the manifest of every malware archive, with what became of those in a part."""
    rows = read_rows(os.path.join(WORK, "malware_rows.jsonl"))
    for part in EARLIER:
        rows.update(read_rows(os.path.join(WORK, "malware_%s.jsonl" % part)))
    path = os.path.join(MANIFEST, "malware.jsonl")
    with open(path + ".part", "w") as f:
        for row in rows.values():
            f.write(json.dumps(row) + "\n")
    os.replace(path + ".part", path)
    print("PARTS DONE", flush=True)


def main():
    """
    Runs one stage of building the locked test, the check set and the counted
    malware, unless it is done already. Each stage is a process of its own, so
    that none holds what another needed.
    """
    stages = {"select": select_malware, "malware": write_malware, "benign": draw_benign, "lists": write_lists,
              "manifest": write_manifest}
    ap = argparse.ArgumentParser()
    ap.add_argument("stage", choices=stages)
    ap.add_argument("part", nargs="?", choices=EARLIER)
    args = ap.parse_args()
    os.makedirs(MANIFEST, exist_ok=True)
    os.makedirs(WORK, exist_ok=True)
    name = "_".join(filter(None, (args.stage, args.part)))
    done = os.path.join(WORK, "done." + name)
    if os.path.exists(done):
        print(name, "is done already", flush=True)
        return
    if shutil.disk_usage(light.BASE).free < 110e9:
        raise SystemExit("STOP: under 110 GB free before " + name)
    stages[args.stage](*filter(None, (args.part,)))
    open(done, "w").close()


if __name__ == "__main__":
    main()
