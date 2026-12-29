import argparse
import collections
import csv
import hashlib
import json
import os
import subprocess
import sys
import tarfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "v15", "scripts"))

from judge import wilson

CHECKS = ("distance", "count_model", "script_model", "word_points")
SIZES = ((10000, "up to 10 KB"), (128 << 10, "up to 128 KiB, as the references"), (1000000, "up to 1 MB"), (None, "over 1 MB"))


def packages_of(folder):
    """Returns the sorted paths of the packages in folder: subfolders and .tgz files."""
    return [os.path.join(folder, name) for name in sorted(os.listdir(folder))
            if name.endswith(".tgz") or os.path.isdir(os.path.join(folder, name))]


def unpacked_size(path):
    """Returns the bytes of all files of a package, a folder or a .tgz, or None when it cannot be read."""
    try:
        if os.path.isdir(path):
            return sum(os.path.getsize(os.path.join(top, name)) for top, _, names in os.walk(path) for name in names)
        with tarfile.open(path) as t:
            return sum(member.size for member in t if member.isfile())
    except (OSError, tarfile.TarError, EOFError):
        return None


def close_chunk(report):
    """Returns 1 when a chunk of the raw or the normalised view that counts is flagged, otherwise 0."""
    chunks = report["chunks"] + report.get("normalized_chunks", [])
    return int(any(c.get("flagged") and not c.get("ignored") for c in chunks))


def verdict(report):
    """Returns what each check of the scanner says in a report, whether they explain its verdict, and what they are based on."""
    words = report.get("word_points") or {}
    out = {"flagged": int(report["flagged"]), "distance": close_chunk(report), "count_model": int(report.get("count_flagged", False)),
           "script_model": int(report.get("script_model", {}).get("flagged", False)), "word_points": int(words.get("flagged", False)),
           "word_score": words.get("score"), "count_score": report.get("count_score"), "seconds": report["seconds"]}
    out["explained"] = int(out["flagged"] == max(out[c] for c in CHECKS))
    return out


def same_setup(args):
    """
    Stops when --out holds results of another program, other options or other
    references, and notes those of this run next to it, so that a run that was
    stopped only goes on with the same scanner.
    """
    with open(args.program, "rb") as f:
        setup = {"program": hashlib.sha256(f.read()).hexdigest(), "options": args.options, "malware": args.malware, "benign": args.benign}
    note = args.out + ".setup"
    if os.path.exists(args.out):
        with open(note) as f:
            if json.load(f) != setup:
                raise SystemExit("%s was made by another scanner or with other options: move it away first" % args.out)
    with open(note, "w") as f:
        json.dump(setup, f)


def scan(args):
    """
    Scans all packages of the sets in one run of the scanner and writes one
    line per package: set, name, size and verdict(). A package that is there
    from an earlier run of the same scanner that was stopped is not scanned
    again. The smallest packages come first. With --up-to, larger ones are left
    for a later run.
    """
    same_setup(args)
    done = set()
    if os.path.exists(args.out):
        with open(args.out) as f:
            done = {(r["set"], r["package"]) for r in map(json.loads, f)}
    owner = {}
    for item in args.sets:
        name, folder = item.split("=", 1)
        for path in packages_of(folder):
            if (name, os.path.basename(path)) not in done:
                owner[path] = name
    size = {path: unpacked_size(path) or 0 for path in owner}
    owner = {path: owner[path] for path in sorted(owner, key=size.get) if not args.up_to or size[path] <= args.up_to}
    if args.first:
        owner = dict(list(owner.items())[:args.first])
    if not owner:
        print("nothing left to scan", flush=True)
        return
    with open(args.out + ".paths", "w") as f:
        f.writelines(path + "\n" for path in owner)
    options = args.options.split()
    if args.benign:
        options += ["-B", args.benign]
    count = 0
    with open(args.out + ".paths") as paths, open(args.out, "a") as out, open(args.out + ".log", "a") as log:
        scanner = subprocess.Popen([args.program, "--mode", "known", *options, "-j", str(args.threads), "--jobs", args.malware],
                                   stdin=paths, stdout=subprocess.PIPE, stderr=log, text=True, encoding="utf-8", errors="replace")
        for line in scanner.stdout:
            event = json.loads(line)
            if event["event"] in ("failed", "fatal", "warning"):
                print(event["event"], event.get("path", ""), event["message"], flush=True)
            if event["event"] != "report":
                continue
            path = event["path"]
            row = {"set": owner[path], "package": os.path.basename(path), "size": unpacked_size(path), **verdict(event["report"])}
            out.write(json.dumps(row) + "\n")
            count += 1
            if count % 100 == 0:
                out.flush()
                print("%d of %d packages" % (count, len(owner)), flush=True)
    print("SCANNED %d of %d, exit %d" % (count, len(owner), scanner.wait()), flush=True)


def rate(count, total):
    """Returns count of total with its share and 95% interval, or None when there is nothing."""
    return {"count": count, "of": total, "share": wilson(count, total)} if total else None


def without_points(row):
    """
    Returns a row as it would be with --word-points 0: the points only add
    their own vote, so the package is then flagged when another check says so.
    """
    return dict(row, word_points=0, flagged=max(row[c] for c in CHECKS if c != "word_points"))


def summary(args):
    """
    Writes for every set and run how many packages each check flags, alone and
    together, what changed against the first run, and by package size how many
    are flagged. Runs whose file is not there yet are left out, and one more,
    "shipped", is the run --without-points without the votes of the points.
    With --disjoint, a list of test packages that share no name and no file
    with the references, all malware and those packages count as sets too.
    """
    runs = {}
    for item in args.runs:
        label, path = item.split("=", 1)
        if not os.path.exists(path):
            continue
        with open(path) as f:
            runs[label] = {(r["set"], r["package"]): r for r in map(json.loads, f)}
    if args.without_points in runs:
        runs["shipped"] = {key: without_points(r) for key, r in runs[args.without_points].items()}
    if args.disjoint:
        with open(args.disjoint) as f:
            apart = {(p["set"], p["package"]) for p in json.load(f)["packages"]}
        for rows in runs.values():
            malware = {key: r for key, r in rows.items() if key[0] != "benign"}
            rows.update({("all malware", "/".join(key)): r for key, r in malware.items()})
            rows.update({("malware sharing nothing", "/".join(key)): r for key, r in malware.items() if key in apart})
    first = next(iter(runs))
    result = {}
    for name in sorted({key[0] for rows in runs.values() for key in rows}):
        result[name] = {}
        for label, rows in runs.items():
            own = {key: r for key, r in rows.items() if key[0] == name}
            if not own:
                continue
            before = {key: r for key, r in runs[first].items() if key[0] == name}
            entry = {"flagged": rate(sum(r["flagged"] for r in own.values()), len(own)),
                     "by_check": {c: sum(r[c] for r in own.values()) for c in CHECKS},
                     "only_by": {c: sum(r[c] and sum(r[o] for o in CHECKS) == 1 for r in own.values()) for c in CHECKS},
                     "not_explained": sum(not r["explained"] for r in own.values())}
            if label != first:
                entry["gained"] = sorted(k[1] for k in own if own[k]["flagged"] and k in before and not before[k]["flagged"])
                entry["lost"] = sorted(k[1] for k in own if not own[k]["flagged"] and k in before and before[k]["flagged"])
            low = -1
            entry["by_size"] = {}
            for limit, text in SIZES:
                held = [r for r in own.values() if r["size"] is not None and r["size"] > low and (limit is None or r["size"] <= limit)]
                entry["by_size"][text] = {"flagged": rate(sum(r["flagged"] for r in held), len(held)),
                                          "word_points": sum(r["word_points"] for r in held)}
                low = limit
            result[name][label] = entry
    text = json.dumps(result, indent=1)
    with open(args.out, "w") as f:
        f.write(text + "\n")
    short = {name: {label: "%d of %d, %s, +%d -%d" % (e["flagged"]["count"], e["flagged"]["of"], e["by_check"], len(e.get("gained", [])),
                                                      len(e.get("lost", []))) for label, e in runs_of.items()} for name, runs_of in result.items()}
    print(json.dumps(short, indent=1))


def compare_scores(args):
    """
    Checks that the scanner's own scores are those the models were counted
    with: scans counted packages against one tiny reference and compares the
    bits of the count model with write_model's and the points with those of
    the table. Prints the packages that differ and then fails.
    """
    with open(args.packages) as f:
        packages = json.load(f)
    number = {p["folder"]: i for i, p in enumerate(packages) if p["side"] in ("malware", "benign")}
    with open(args.model_scores, newline="") as f:
        scores = {int(r["package"]): float(r[args.column]) for r in csv.DictReader(f)}
    with open(args.points, newline="") as f:
        points = {r["word"]: float(r["points"]) for r in csv.DictReader(f)}
    words = {}
    with open(args.words) as f:
        for line in f:
            fields = line.rstrip("\n").split("\t")
            words[int(fields[0])] = fields[1:]
    counted, wrong = collections.Counter(), []
    with open(args.scan) as f:
        for r in map(json.loads, f):
            i = number.get(r["package"])
            if i is None or i not in scores or i not in words:
                counted["not counted"] += 1
                continue
            counted["compared"] += 1
            total = sum(points.get(w, 0.0) for w in words[i])
            if abs(total - (r["word_score"] or 0)) > 0.0006 or abs(scores[i] - r["count_score"]) > 0.0002:
                wrong.append([r["package"], total, r["word_score"], scores[i], r["count_score"]])
    print(json.dumps({"counted": counted, "different": len(wrong), "first": wrong[:10]}, indent=1))
    if wrong or not counted["compared"]:
        raise SystemExit(1)


def main():
    """Scores sets of packages with the scanner itself and sums up what each run flags. No package code is run."""
    steps = {"scan": scan, "summary": summary, "compare": compare_scores}
    home = os.path.expanduser
    ap = argparse.ArgumentParser()
    ap.add_argument("step", choices=steps)
    ap.add_argument("sets", nargs="*", help="for scan: name=folder")
    ap.add_argument("--runs", nargs="*", help="for summary: label=file written by scan, the first is the one to compare with")
    ap.add_argument("--without-points", help="for summary: the label of the run that is also summed up without the points")
    ap.add_argument("--disjoint", help="for summary of the test sets: v14's list of packages that share nothing with the references")
    ap.add_argument("--program", default=home("~/pg-fixed-names/bin/packguard"))
    ap.add_argument("--options", default="")
    ap.add_argument("--malware", default=home("~/pg-curve/seed20261114/p100/malware"))
    ap.add_argument("--benign", default="")
    ap.add_argument("--threads", type=int, default=3)
    ap.add_argument("--first", type=int, default=0, help="scan only this many packages")
    ap.add_argument("--up-to", type=int, default=0, help="scan only packages of at most this many bytes unpacked")
    ap.add_argument("--packages", default=home("~/pg-count/data/packages.json"))
    ap.add_argument("--model-scores")
    ap.add_argument("--column")
    ap.add_argument("--points")
    ap.add_argument("--words", default=home("~/pg-fixed-names/count/words.tsv"))
    ap.add_argument("--scan")
    ap.add_argument("--out")
    args = ap.parse_args()
    steps[args.step](args)


if __name__ == "__main__":
    main()
