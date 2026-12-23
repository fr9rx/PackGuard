"""Tells whether rewritten packages are flagged for their own code or for what the tool added, from the scan reports."""

import argparse
import json
import os
import re

VIEWS = (("raw", "chunks"), ("normalised", "normalized_chunks"), ("ast", "ast_chunks"))


def load(path):
    """Returns the JSON object at path."""
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def group(folder):
    """Returns the package name of a <name>@<version> folder without its version, in calibrate's spelling."""
    cut = folder.rfind("@")
    name = folder[:cut] if cut > 0 else folder
    return re.sub(r"[/@_]+", "/", name.lower().lstrip("@"))


def matched_package(chunk):
    """Returns the reference package folder a chunk is closest to."""
    match = chunk.get("match")
    path = match if isinstance(match, str) else "/".join(
        str(match[k]) for k in ("package", "file") if match and match.get(k))
    return path.split("/")[0] if path else ""


def js_bytes(folder):
    """Returns how many bytes of JavaScript a package folder holds."""
    return sum(os.path.getsize(os.path.join(d, f)) for d, _, files in os.walk(folder)
               for f in files if f.endswith((".js", ".mjs", ".cjs")))


def read_variant(reports, targets, obfuscated):
    """Returns, for one side and tool, the flagged packages per view, how many match their own name, and what they match."""
    out = {"packages": 0, "flagged": 0, "js_bytes": 0, "own": 0, "other_only": 0, "only_obfuscated_matches": 0,
           "top_matches": {}, "views": {v: {"flagged": 0, "own": 0} for v, _ in VIEWS}}
    for file in sorted(n for n in os.listdir(reports) if n.endswith(".json")):
        report = load(os.path.join(reports, file))
        name = file[:-5]
        out["packages"] += 1
        out["js_bytes"] += js_bytes(os.path.join(targets, name))
        own_any = False
        matches = set()
        for view, key in VIEWS:
            hits = [c for c in report.get(key) or [] if c.get("flagged") and not c.get("ignored")]
            found = {matched_package(c) for c in hits}
            own = any(group(m) == group(name) for m in found)
            out["views"][view]["flagged"] += bool(hits)
            out["views"][view]["own"] += own
            own_any |= own
            matches |= found
        if report.get("flagged"):
            out["flagged"] += 1
            out["own"] += own_any
            out["other_only"] += not own_any
            out["only_obfuscated_matches"] += matches <= obfuscated
            for m in matches:
                out["top_matches"][m] = out["top_matches"].get(m, 0) + 1
    ranked = sorted(out["top_matches"].items(), key=lambda kv: (-kv[1], kv[0]))
    out["distinct_matches"] = len(ranked)
    out["top_matches"] = dict(ranked[:5])
    return out


def is_obfuscated(path):
    """Returns whether names of the form javascript-obfuscator gives by default (_0x1a2b) occur 20 times or more."""
    with open(path, "rb") as f:
        return len(re.findall(rb"_0x[0-9a-f]{4,6}", f.read())) >= 20


def obfuscated_packages(folder):
    """Returns the packages in folder that hold an obfuscated file, and how many packages there are."""
    packages = os.listdir(folder)
    found = {p for p in packages
             if any(is_obfuscated(os.path.join(d, f)) for d, _, files in os.walk(os.path.join(folder, p)) for f in files)}
    return found, len(packages)


def main():
    """Reads every finished variant below --reports and writes one JSON object to --out."""
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--reports", required=True)
    ap.add_argument("--targets", required=True)
    ap.add_argument("--references", required=True, help="folder with the malware and benign references")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    names = sorted(n[:-5] for n in os.listdir(args.reports) if n.endswith(".done"))
    found = {side: obfuscated_packages(os.path.join(args.references, side)) for side in ("malware", "benign")}
    references = {side: {"obfuscated": len(hits), "packages": total} for side, (hits, total) in found.items()}
    result = {n: read_variant(os.path.join(args.reports, n), os.path.join(args.targets, n), found["malware"][0])
              for n in names}
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump({"variants": result, "references": references}, f, indent=1)
    print("references with obfuscator output:", references)
    for n, r in result.items():
        print("%-24s flagged %3d | own code %3d, only other packages %3d, only obfuscated ones %3d | %s | %.1f MB | top %s" % (
            n, r["flagged"], r["own"], r["other_only"], r["only_obfuscated_matches"],
            ", ".join("%s %d (own %d)" % (v, c["flagged"], c["own"]) for v, c in r["views"].items()),
            r["js_bytes"] / 1e6, list(r["top_matches"].items())[:3]))


if __name__ == "__main__":
    main()
