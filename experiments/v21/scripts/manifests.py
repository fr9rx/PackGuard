import argparse
import collections
import csv
import json
import math
import multiprocessing
import os
import re
import tarfile

EXPECTED = ("repository", "author", "license", "description", "keywords", "homepage", "bugs", "files", "main", "types", "devDependencies", "dependencies", "scripts", "engines")
WORD = re.compile(r"[a-z]{2,24}")


def read_manifest(path):
    """Returns the path of a .tgz and the package.json in its first folder as text, read without unpacking anything."""
    try:
        with tarfile.open(path, "r|gz") as t:
            for m in t:
                if m.isfile() and re.fullmatch(r"[^/]+/package\.json", m.name):
                    return path, t.extractfile(m).read(1 << 19).decode("utf-8", "replace").lstrip("\ufeff")
    except (OSError, EOFError, tarfile.TarError):
        pass
    return path, ""


def signs_of(text, known, without):
    """
    Returns the signs of one package.json: which usual fields are missing, the shape of the version, the words of the name, the
    description and the keywords, the names of its dependencies, and whether one of them is the name of a known malicious package.
    Kinds of signs named in without are left out.
    """
    try:
        m = json.loads(text)
    except ValueError:
        return {"broken"}
    if not isinstance(m, dict):
        return {"broken"}
    found = {"missing:" + k for k in EXPECTED if not m.get(k)} | {"field:" + k[:30] for k in m}
    major = re.match(r"\d+", str(m.get("version", "")))
    found.add("major:%d" % min(len(major.group()), 4) if major else "major:none")
    found |= {"name:" + w for w in WORD.findall(str(m.get("name", "")).lower())}
    found |= {"about:" + w for w in WORD.findall(str(m.get("description", "")).lower())}
    words = m.get("keywords")
    found |= {"key:" + str(w).lower()[:30] for w in words} if isinstance(words, list) else set()
    found.add("license:" + str(m.get("license"))[:20])
    for kind in ("dependencies", "optionalDependencies"):
        names = m.get(kind)
        for name, version in names.items() if isinstance(names, dict) else ():
            found.add("needs:" + name)
            if name in known:
                found.add("needs known malware")
            if re.match(r"(https?:|git|file:)", str(version)):
                found.add("needs an address")
    scripts = m.get("scripts")
    for name, command in scripts.items() if isinstance(scripts, dict) else ():
        found.add("script:" + name[:30])
        if name == "test":
            found.add("test:" + str(command)[:60])
    return {s for s in found if s.split(":")[0] not in without}


def package_name(path):
    """Returns the npm name of a package file called scope__name@version.tgz."""
    return os.path.basename(path).rsplit("@", 1)[0].replace("__", "/", 1)


def main():
    """
    manifests.py <output of veto_trial> --malware <folder>... --harmless <folder>... --cache <file> --out <table>: counts in how
    many malicious and harmless packages every sign of a package.json occurs, all versions of one name together counting once,
    and adds the evidence for malware of every package in the table as new columns: the sum of the bits of all signs, the sum of
    the eight strongest for malware, and the mean. Packages of the table never take part in the counts.
    """
    parser = argparse.ArgumentParser()
    parser.add_argument("table")
    parser.add_argument("--malware", nargs="+", required=True)
    parser.add_argument("--harmless", nargs="+", required=True)
    parser.add_argument("--cache", required=True)
    parser.add_argument("--out", required=True)
    given = parser.parse_args()
    with open(given.table, encoding="utf-8") as f:
        rows = list(csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE))
    counted = {s: [os.path.join(d, n) for d in folders for n in sorted(os.listdir(d)) if n.endswith(".tgz")]
               for s, folders in (("M", given.malware), ("H", given.harmless))}
    texts = {}
    if os.path.exists(given.cache):
        with open(given.cache, encoding="utf-8") as f:
            texts = dict(map(json.loads, f))
    wanted = [p for p in counted["M"] + counted["H"] + [r["path"] for r in rows] if p not in texts]
    with multiprocessing.Pool(2) as pool, open(given.cache, "a", encoding="utf-8") as f:
        for path, text in pool.imap_unordered(read_manifest, wanted, 16):
            texts[path] = text
            f.write(json.dumps([path, text]) + "\n")
    print("package.json read:", len(texts), "without one:", sum(not t for t in texts.values()), flush=True)
    known = {package_name(p) for p in counted["M"]}
    for label, without in (("all", ()), ("plain", ("about", "key", "name", "test", "license"))):
        counts, sizes = {}, {}
        for side, paths in counted.items():
            versions = collections.defaultdict(list)
            for path in paths:
                versions[package_name(path)].append(path)
            seen = collections.Counter()
            for name, group in versions.items():
                for sign in set().union(*(signs_of(texts[p], known - {name}, without) for p in group[-1:])):
                    seen[sign] += 1
            counts[side], sizes[side] = seen, len(versions)

        def bits(sign):
            """Returns the bits of evidence for malware that a sign gives."""
            shares = [(counts[s][sign] + 0.5) / (sizes[s] + 1) for s in "MH"]
            return math.log2(shares[0] / shares[1])

        for r in rows:
            values = sorted((bits(s) for s in signs_of(texts[r["path"]], known, without) if counts["M"][s] + counts["H"][s] >= 3), reverse=True)
            r["manifest_sum_" + label] = "%.4f" % sum(values)
            r["manifest_top_" + label] = "%.4f" % sum(v for v in values[:8] if v > 0)
            r["manifest_mean_" + label] = "%.4f" % (sum(values) / max(8, len(values)))
        print(label, "names", sizes, "strongest:", ", ".join("%s %d:%d" % (s, counts["M"][s], counts["H"][s]) for s in
              sorted((s for s in counts["M"] if counts["M"][s] >= 40), key=bits, reverse=True)[:24]), flush=True)
    needs = collections.Counter(r["side"] for r in rows if "needs known malware" in signs_of(texts[r["path"]], known, ()))
    print("packages of the table that need known malware:", dict(needs))
    with open(given.out, "w", encoding="utf-8", newline="") as f:
        table = csv.DictWriter(f, list(rows[0]), delimiter="\t", quoting=csv.QUOTE_NONE, quotechar=None, lineterminator="\n")
        table.writeheader()
        table.writerows(rows)


if __name__ == "__main__":
    main()
