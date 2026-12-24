import argparse
import collections
import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

EXTENSIONS = (".js", ".cjs", ".mjs")
CHUNK_BYTES = 4 * 1024 * 1024
CHUNK_FILES = 200
TIMEOUT = 600
CONTEXT = 5


# Returns the paths of all JavaScript files below folder, sorted, leaving out names a line cannot hold.
def find_files(folder):
    found = []
    for root, _, names in os.walk(folder):
        for name in names:
            path = os.path.join(root, name)
            if not name.endswith(EXTENSIONS) or not os.path.isfile(path):
                continue
            if "\n" in path or "\r" in path or "\t" in path:
                print(f"skipped, unusable name: {path!r}", file=sys.stderr)
                continue
            found.append(path)
    return sorted(found)


# Returns whether the file is valid UTF-8; in any other one acorn's positions cannot be turned into bytes.
def is_utf8(path):
    with open(path, "rb") as handle:
        try:
            handle.read().decode("utf-8")
        except UnicodeDecodeError:
            return False
    return True


# Splits the paths into chunks bounded in total size and in count.
def chunks(paths):
    chunk, size = [], 0
    for path in paths:
        length = os.path.getsize(path)
        if chunk and (size + length > CHUNK_BYTES or len(chunk) >= CHUNK_FILES):
            yield chunk
            chunk, size = [], 0
        chunk.append(path)
        size += length
    if chunk:
        yield chunk


# Runs command on the paths given on its stdin and returns a map from path to the fields after it.
def run_lines(command, paths):
    feed = "".join(path + "\n" for path in paths).encode("utf-8", "surrogateescape")
    try:
        done = subprocess.run(command, input=feed, stdout=subprocess.PIPE, timeout=TIMEOUT)
        output = done.stdout
    except subprocess.TimeoutExpired as error:
        output = error.stdout or b""
    result = {}
    for line in output.split(b"\n")[:-1]:
        fields = line.decode("utf-8", "surrogateescape").split("\t")
        result[fields[0]] = fields[1:]
    return result


# Runs command on a chunk and then again, one file at a time, on the files it gave no line for.
def run_side(command, paths):
    result = run_lines(command, paths)
    for path in paths:
        if path not in result:
            result[path] = run_lines(command, [path]).get(path, ["FAILED"])
    return result


# Returns where two type lines first differ, with a few types of context from each.
def first_difference(ours, theirs):
    a, b = ours.split(" "), theirs.split(" ")
    at = next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
    start = max(0, at - CONTEXT // 2)
    return {
        "position": at,
        "ours": " ".join(a[start:start + CONTEXT]),
        "acorn": " ".join(b[start:start + CONTEXT]),
        "our_type": a[at] if at < len(a) else "END",
        "acorn_type": b[at] if at < len(b) else "END",
    }


# Compares both sides on one chunk and returns a small record per file.
def compare_chunk(paths, tree_command, acorn_command):
    ours = run_side(tree_command, paths)
    theirs = run_side(acorn_command, paths)
    records = []
    for path in paths:
        line = ours[path][0] if ours[path] else ""
        answers = theirs[path]
        record = {"path": path, "has_error": any(t.split(":")[0] == "Error" for t in line.split(" "))}
        if answers[0] in ("REJECTED", "FAILED", "UNREADABLE"):
            record["kind"] = "rejected" if answers[0] == "REJECTED" else "acorn_failed"
        elif line in answers:
            record["kind"] = "identical"
        else:
            record["kind"] = "differing"
            record["difference"] = first_difference(line, answers[0])
        if line in ("FAILED", "UNREADABLE", "PARSE_FAILED", "BROKEN_TREE"):
            record["our_failure"] = line
        records.append(record)
    return records


# Returns the whole report from the records of every file.
def summarise(records):
    by_kind = collections.Counter(record["kind"] for record in records)
    accepted = by_kind["identical"] + by_kind["differing"]
    groups = collections.defaultdict(list)
    for record in records:
        if record["kind"] == "differing":
            difference = record["difference"]
            groups[f"{difference['our_type']} instead of {difference['acorn_type']}"].append(record["path"])
    return {
        "files": len(records),
        "accepted": accepted,
        "identical": by_kind["identical"],
        "differing": by_kind["differing"],
        "identical_share": by_kind["identical"] / accepted if accepted else 0.0,
        "rejected": by_kind["rejected"],
        "rejected_with_our_error": sum(r["kind"] == "rejected" and r["has_error"] for r in records),
        "accepted_with_our_error": sum(r["kind"] in ("identical", "differing") and r["has_error"] for r in records),
        "acorn_failed": by_kind["acorn_failed"],
        "our_failures": [r["path"] for r in records if "our_failure" in r],
        "groups": {key: {"count": len(paths), "examples": paths[:5]}
                   for key, paths in sorted(groups.items(), key=lambda item: -len(item[1]))},
        "differences": [{"path": r["path"], **r["difference"]} for r in records if r["kind"] == "differing"],
    }


# Parses the command line, compares every file and writes the report.
def main():
    parser = argparse.ArgumentParser(description="Compare print_tree with acorn on a folder.")
    parser.add_argument("folder")
    parser.add_argument("print_tree")
    parser.add_argument("acorn_types")
    parser.add_argument("acorn")
    parser.add_argument("processes", type=int)
    parser.add_argument("output")
    parser.add_argument("--ranges", action="store_true", help="also compare where every node starts and ends")
    args = parser.parse_args()
    ranges = ["--ranges"] if args.ranges else []
    tree_command = [os.path.abspath(args.print_tree), *ranges, "-"]
    acorn_command = ["node", "--max-old-space-size=900", args.acorn_types, args.acorn, "--both", *ranges]
    paths = find_files(args.folder)
    if args.ranges:
        paths = [path for path in paths if is_utf8(path)]
    with ThreadPoolExecutor(max_workers=max(1, args.processes)) as pool:
        parts = pool.map(lambda chunk: compare_chunk(chunk, tree_command, acorn_command), chunks(paths))
        records = [record for part in parts for record in part]
    report = summarise(records)
    with open(args.output, "w", encoding="utf-8") as out:
        json.dump(report, out, indent=1)
    for key in ("files", "accepted", "identical", "differing", "rejected",
                "rejected_with_our_error", "accepted_with_our_error", "acorn_failed"):
        print(f"{key}: {report[key]}")
    print(f"identical share of accepted: {report['identical_share']:.4%}")
    print(f"files print_tree failed on: {len(report['our_failures'])}")
    for key, group in list(report["groups"].items())[:15]:
        print(f"  {group['count']:6d}  {key}  e.g. {group['examples'][0]}")
    passed = report["accepted"] > 0 and report["identical_share"] >= 0.99 and not report["our_failures"]
    print("PASS" if passed else "FAIL")
    return 0 if passed else 1


if __name__ == "__main__":
    sys.exit(main())
