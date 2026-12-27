import argparse
import collections
import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "v15", "scripts"))

from judge import read_scores, value
from prepare import norm_name

APPROVED = ("malpkg", "npmanalysis", "npmzoo")


def index_samples(path):
    """Yields (source, path at the source, bytes, name, version, record) of every sample in v9's index."""
    with open(path) as f:
        samples = json.load(f)["samples"]
    for key, record in samples.items():
        source, at, size = key.split("|")[:3]
        parts = at.split("/")
        name = "/".join(parts[1 if source == "datadog" else 0:-2]).replace("##", "/")
        yield source, at, int(size), name, parts[-2], record


def main():
    """
    Lists the calibrate packages that today's checks miss: distance with the
    package's own name hidden, the keyword rule on install commands and the
    JavaScript count model in v15's five parts. For those that only start a .js
    file it adds where their original archive is.
    """
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", required=True, help="v15's data folder, only read")
    ap.add_argument("--targets", required=True, help="v18's targets.json: what distance and the keyword rule miss")
    ap.add_argument("--js-setting", required=True, help="v17's setting.json, the JavaScript count model as shipped")
    ap.add_argument("--index", required=True)
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    with open(os.path.join(args.data, "packages.json")) as f:
        packages = json.load(f)
    with open(args.targets) as f:
        missed = json.load(f)["missed"]
    with open(args.js_setting) as f:
        js = json.load(f)
    scores = {}
    for part in sorted({p["part"] for p in packages}):
        scores.update(read_scores(args.data, "js", "parts_%d" % part))
    left = [i for i in missed if not value(scores.get(i), (js["order"], js["window"])) > js["threshold"]]

    copies = collections.defaultdict(list)
    unread = collections.Counter()
    for source, at, size, name, version, record in index_samples(args.index):
        if "scripts_len" in record:
            copies[(norm_name(name), version)].append((source, at, size, record["scripts_len"], record["scripts_trivial"]))
        else:
            unread[str(record)[:60]] += 1
    rows, kinds = [], collections.Counter()
    for i in left:
        folder = packages[i]["folder"]
        found = copies.get((packages[i]["name"], folder.rsplit("@", 1)[1]), [])
        only_js = any(length and trivial for _, _, _, length, trivial in found)
        other = any(length and not trivial for _, _, _, length, trivial in found)
        kind = "not in the index" if not found else "other script" if other else "only starts a .js file" if only_js else "no script"
        kinds[kind] += 1
        rows.append({"folder": folder, "path": packages[i]["path"], "kind": kind,
                     "sources": [{"source": s, "path": at, "bytes": size} for s, at, size, _, _ in sorted(found)]})
    with open(args.out, "w") as f:
        json.dump(rows, f, indent=1)
    wanted = [r for r in rows if r["kind"] == "only starts a .js file"]
    here = [r for r in wanted if any(s["source"] in APPROVED for s in r["sources"])]
    print("missed by distance and the keyword rule", len(missed), "caught by the JavaScript model", len(missed) - len(left),
          "left", len(left), dict(kinds))
    print("only start a .js file", len(wanted), "of them at an approved source", len(here), "only at DataDog",
          len(wanted) - len(here))
    print("samples v9 could not read", sum(unread.values()), unread.most_common(3))
    print("sources", collections.Counter(tuple(sorted({s["source"] for s in r["sources"]})) for r in wanted))


if __name__ == "__main__":
    main()
