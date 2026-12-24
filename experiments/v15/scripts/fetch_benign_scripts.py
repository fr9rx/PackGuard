import argparse
import concurrent.futures
import json
import os
import sys
import urllib.parse

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "v9", "scripts"))
sys.path.insert(0, os.path.join(HERE, "..", "..", "v2", "scripts"))

import fetch_benign_registry as registry
from build_dataset import install_scripts, trivial_scripts

CUTOFF = "2026-06-24"
MIN_DOWNLOADS = 50
GAP = 0.02
EXTRA_KEYWORDS = """postinstall preinstall install-script node-gyp gyp native addon bindings napi prebuild
prebuild-install node-pre-gyp binary download-binary husky git-hooks patch-package electron puppeteer
driver ffmpeg sqlite wasm rust cmake usb serialport bluetooth cli-binary""".split()


def package_name(folder):
    """Returns the package name of a '<name>@<version>' folder name."""
    return folder.rsplit("@", 1)[0]


def indexed_names(index):
    """Yields the package name of every malware sample in v9's index, whose keys read '<source>|<path>|<size>|<time>'."""
    for key in index["samples"]:
        source, path = key.split("|")[:2]
        parts = path.split("/")[1 if source == "datadog" else 0:-2]
        yield "/".join(parts).replace("##", "/")


def banned_keys(args):
    """Returns the normalised names that may not be used: known malware, the test sets and the benign references."""
    keys, counts = set(), {}
    sources = {"malware_index": indexed_names(json.load(open(args.malware_index)))}
    for label, folder in (("malware_references", args.malware), ("benign_references", args.benign)):
        sources[label] = (package_name(d) for d in os.listdir(folder))
    sources["test_sets"] = (package_name(d) for s in os.listdir(args.tests)
                            if os.path.isdir(os.path.join(args.tests, s))
                            for d in os.listdir(os.path.join(args.tests, s)))
    for label, names in sources.items():
        found = {registry.norm_key(n).strip("_") for n in names}
        if not found:
            raise SystemExit("no names read from " + label)
        counts[label] = len(found)
        keys |= found
    return keys, counts


def latest_manifest(name):
    """Returns the package.json of the latest version of name, or None when it cannot be fetched."""
    try:
        return json.loads(registry.get("https://registry.npmjs.org/%s/latest" % urllib.parse.quote(name, safe="@"), gap=GAP))
    except Exception:
        return None


def look_up(job, meta_dir):
    """Returns (outcome, row or None) for one (source, name, downloads) candidate."""
    source, name, downloads = job
    manifest = latest_manifest(name)
    if manifest is None:
        return "no_metadata", None
    text = install_scripts(json.dumps(manifest).encode("utf-8", "surrogatepass"))
    if not text:
        return "no_install_script", None
    if manifest.get("deprecated"):
        return "deprecated", None
    doc = registry.packument(name, meta_dir)
    published = ((doc or {}).get("time") or {}).get(manifest.get("version"), "")[:10]
    if not published or published > CUTOFF:
        return "too_recent_or_no_date", None
    return "kept", {"name": name, "version": manifest["version"], "source": source, "published": published,
                    "monthly_downloads": downloads, "trivial": trivial_scripts(text),
                    "scripts": text.decode("utf-8", "replace")}


def drop_broken_pages(folder):
    """Removes cached search pages that an interrupted run left half written, so that they are fetched again."""
    for name in os.listdir(folder):
        path = os.path.join(folder, name)
        try:
            with open(path) as f:
                json.load(f)
        except ValueError:
            os.remove(path)
            print("dropped broken page", name, flush=True)


def finished_lookups(path):
    """
    Returns {name: [outcome, row or None]} of the lookups an interrupted run
    saved in path, and rewrites path without a line that was cut off.
    Packages without metadata are left out, so that they are tried again.
    """
    done = {}
    if os.path.exists(path):
        with open(path, encoding="utf-8") as f:
            for line in f:
                try:
                    name, outcome, row = json.loads(line)
                except ValueError:
                    continue
                if outcome != "no_metadata":
                    done[name] = [outcome, row]
    with open(path + ".part", "w", encoding="utf-8") as f:
        for name, (outcome, row) in done.items():
            f.write(json.dumps([name, outcome, row]) + "\n")
    os.replace(path + ".part", path)
    return done


def main():
    """Collects the install scripts of benign npm packages from registry metadata, without any package code."""
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--malware-index", required=True)
    ap.add_argument("--malware", required=True)
    ap.add_argument("--benign", required=True)
    ap.add_argument("--tests", required=True)
    ap.add_argument("--source", choices=["popular", "search"], required=True)
    ap.add_argument("--jobs", type=int, default=5)
    args = ap.parse_args()
    meta_dir = os.path.join(args.out, "metadata")
    for d in (meta_dir, os.path.join(args.out, "search")):
        os.makedirs(d, exist_ok=True)

    banned, counts = banned_keys(args)
    print("banned", len(banned), counts, flush=True)
    popular = registry.high_impact_names(args.out)
    if args.source == "popular":
        jobs = [("popular", n, None) for n in popular]
    else:
        drop_broken_pages(os.path.join(args.out, "search"))
        registry.KEYWORDS = EXTRA_KEYWORDS + registry.KEYWORDS
        found = registry.search_candidates(os.path.join(args.out, "search"), 4)
        known = set(popular)
        jobs = [("search", n, dl) for n, (date, dl) in sorted(found.items())
                if n not in known and dl is not None and dl >= MIN_DOWNLOADS and date <= CUTOFF]
    total = len(jobs)
    jobs = [j for j in jobs if registry.norm_key(j[1]).strip("_") not in banned]
    print("candidates", total, "after exclusion", len(jobs), flush=True)

    log_path = os.path.join(args.out, "lookups_%s.jsonl" % args.source)
    done = finished_lookups(log_path)
    print("already looked up", len(done), flush=True)
    outcomes, rows = {}, []
    with concurrent.futures.ThreadPoolExecutor(args.jobs) as ex, open(log_path, "a", encoding="utf-8") as log:
        results = ex.map(lambda j: done.get(j[1]) or look_up(j, meta_dir), jobs)
        for i, (job, (outcome, row)) in enumerate(zip(jobs, results), 1):
            if job[1] not in done:
                log.write(json.dumps([job[1], outcome, row]) + "\n")
                log.flush()
            outcomes[outcome] = outcomes.get(outcome, 0) + 1
            if row:
                rows.append(row)
            if i % 500 == 0:
                print("looked up", i, "of", len(jobs), outcomes, flush=True)
    rows.sort(key=lambda r: r["name"])
    with open(os.path.join(args.out, "benign_scripts_%s.jsonl" % args.source), "w", encoding="utf-8") as f:
        for r in rows:
            f.write(json.dumps(r) + "\n")
    summary = {"banned": counts, "candidates": total, "looked_up": len(jobs), "outcomes": outcomes,
               "kept": len(rows), "not_trivial": sum(not r["trivial"] for r in rows),
               "distinct_not_trivial": len({r["scripts"] for r in rows if not r["trivial"]})}
    with open(os.path.join(args.out, "summary_%s.json" % args.source), "w") as f:
        json.dump(summary, f, indent=1)
    print("DONE", json.dumps(summary), flush=True)


if __name__ == "__main__":
    main()
