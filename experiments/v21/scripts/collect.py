import argparse
import collections
import itertools
import json
import os
import shutil
import signal
import subprocess
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import light
import build_refs

SHARD = 2 * 1000 * 1000 * 1000


def shard_bytes(folder, cache):
    """Returns the bytes on disk of the finished shards in folder; shards that were deleted no longer count."""
    total = 0
    for name in os.listdir(folder):
        if not name.isdigit():
            continue
        if name not in cache:
            cache[name] = sum(e.stat().st_size for e in os.scandir(os.path.join(folder, name)))
        total += cache[name]
    return total


def wait_for_room(folder, cache, args):
    """Sleeps while finished shards are over the disk budget or the disk has too little free space."""
    said = False
    while True:
        used = shard_bytes(folder, cache)
        free = shutil.disk_usage(folder).free
        if used <= args.disk_gb * 1e9 and free >= args.free_gb * 1e9:
            return
        if not said:
            print("PAUSED: shards %.1f GB, free %.1f GB" % (used / 1e9, free / 1e9), flush=True)
            said = True
        time.sleep(60)


def close_shard(folder, number):
    """Renames a shard that is full, or the last one of a step, so that it may be counted."""
    part = os.path.join(folder, "%d.part" % number)
    if os.path.isdir(part):
        os.rename(part, os.path.join(folder, str(number)))
        print("shard", number, "finished", flush=True)


def check_batches(folder):
    """
    Runs the separate check on every finished batch that has not passed it yet,
    and stops when one fails. Only the batches of the real counted part are checked.
    """
    if folder != os.path.join(light.BASE, "parts", "count", "benign"):
        return
    for name in sorted(filter(str.isdigit, os.listdir(folder)), key=int):
        if os.path.exists(os.path.join(light.BASE, "manifest", "batch_%s.verified" % name)):
            continue
        code = subprocess.call([sys.executable, "-I", os.path.join(HERE, "verify_light.py"), light.BASE,
                                "--batch", name])
        if code:
            raise SystemExit("STOP: batch %s did not pass the check" % name)
        print("BATCH", name, "VERIFIED", light.memory(), flush=True)


def main():
    """
    Draws npm names in a fixed random order, keeps the packages that are
    harmless by the rules and share nothing with the locked test or the check
    set, and fills batches of about 2 GB unpacked until the total is reached,
    each checked before the next one starts. Stopping and starting again goes
    on where it was.
    """
    ap = argparse.ArgumentParser()
    ap.add_argument("--total-gb", type=float, required=True, help="unpacked GB of kept packages to stop at")
    ap.add_argument("--out", default=os.path.join(light.BASE, "parts", "count", "benign"))
    ap.add_argument("--manifest", default=os.path.join(light.BASE, "manifest", "count_benign.jsonl"))
    ap.add_argument("--staging", default=os.path.join(light.BASE, "staging", "count"))
    ap.add_argument("--disk-gb", type=float, default=150)
    ap.add_argument("--free-gb", type=float, default=100)
    ap.add_argument("--workers", type=int, default=24, help="names looked at side by side; the connections to npm stay at %d" % light.CONNECTIONS)
    ap.add_argument("--scoped-every", type=int, default=3, help="looks at one in so many names with a scope")
    args = ap.parse_args()
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    os.makedirs(args.out, exist_ok=True)
    lists = os.path.join(light.BASE, "lists")
    held = light.Held()
    if not os.path.exists(os.path.join(light.BASE, "manifest", "lists.sha256")):
        raise SystemExit("STOP: the locked test and the check set are not written yet")
    popular = set(light.registry.high_impact_names(lists))

    start, number, filled, total, counts = 0, 0, 0, 0, collections.Counter()
    for row in light.journal(args.manifest):
        start = row["i"] + 1
        counts[row["reason"] or "kept"] += 1
        if not row["reason"]:
            if row["shard"] != number:
                number, filled = row["shard"], 0
            filled += row["unpacked"]
            total += row["unpacked"]
    if filled >= SHARD or (filled and not os.path.isdir(os.path.join(args.out, "%d.part" % number))):
        close_shard(args.out, number)
        number, filled = number + 1, 0
    print("resume at name", start, "shard", number, "kept %.3f GB" % (total / 1e9), flush=True)
    check_batches(args.out)

    goal = args.total_gb * 1e9
    npm, sizes = light.Npm(), {}
    began, before = time.time(), total
    said = began
    shared_path = os.path.splitext(args.manifest)[0] + "_shared_with_malware.txt"
    if total < goal:
        wait_for_room(args.out, sizes, args)
        with open(os.path.join(light.BASE, "lists", "count_order.txt"),encoding="utf-8", errors="surrogatepass") as order, \
                open(args.manifest, "a") as manifest, open(shared_path, "a") as shared:
            names = (line.rstrip("\n") for line in itertools.islice(order, start, None))
            rows = light.drawn_rows(npm, names, "count", args.staging, popular=popular, start=start, workers=args.workers,
                                    scoped_every=args.scoped_every)
            for row in rows:
                hashes = row.pop("hashes", None)
                staged = os.path.join(args.staging, "%d.tgz" % row["i"])
                if not row["reason"]:
                    for h in hashes:
                        if held.has("files", "hash", bytes.fromhex(h), ("count",)):
                            shared.write(h + "\n")
                    shared.flush()
                    clash = held.clash(row["name"], hashes, ("test", "check"))
                    row["reason"] = clash and "%s in the locked test or check set" % clash
                if not row["reason"]:
                    folder = os.path.join(args.out, "%d.part" % number)
                    os.makedirs(folder, exist_ok=True)
                    os.replace(staged, os.path.join(folder, build_refs.flat_folder(row["name"], row["version"]) + ".tgz"))
                    row["shard"] = number
                    filled += row["unpacked"]
                    total += row["unpacked"]
                elif os.path.exists(staged):
                    os.remove(staged)
                manifest.write(json.dumps(row) + "\n")
                counts[row["reason"] or "kept"] += 1
                if not row["reason"]:
                    manifest.flush()
                    if filled >= SHARD:
                        close_shard(args.out, number)
                        number, filled = number + 1, 0
                        check_batches(args.out)
                        wait_for_room(args.out, sizes, args)
                    if total >= goal:
                        break
                if time.time() - said >= 60:
                    said = time.time()
                    print("names %d kept %d, %.3f GB, %.2f MB/s, %s, %s" % (row["i"] + 1, counts["kept"], total / 1e9,
                          (total - before) / 1e6 / (said - began), light.memory(), dict(npm.seen)), flush=True)
            rows.close()
    close_shard(args.out, number)
    check_batches(args.out)
    seconds = time.time() - began
    print("COUNT DONE kept %.3f GB in %d packages, this run %.3f GB in %.0f s (%.2f MB/s)"
          % (total / 1e9, counts["kept"], (total - before) / 1e9, seconds, (total - before) / 1e6 / max(seconds, 1)),
          flush=True)
    print(json.dumps({"outcomes": counts, "requests": npm.seen}), flush=True)


if __name__ == "__main__":
    main()
