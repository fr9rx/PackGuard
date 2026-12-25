import argparse
import collections
import json
import os

EXAMPLE = ("new_mal_shape", "@capacitor-bmo__biometric@9999.0.1")


def main():
    """
    Counts which shape weighs most in the malware test packages that the
    model flags, from the reports of 'measure.py sets', and keeps the shapes
    of one example and of every flagged benign package.
    """
    ap = argparse.ArgumentParser()
    ap.add_argument("--reports", required=True, help="the folder quick/ of measure.py's work folder")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    heaviest, anywhere, kept, hits = collections.Counter(), collections.Counter(), {}, 0
    for name in sorted(os.listdir(args.reports)):
        if not name.startswith(("new_mal_", "known_mal_")) and name != "benign":
            continue
        for file in sorted(os.listdir(os.path.join(args.reports, name))):
            with open(os.path.join(args.reports, name, file), encoding="utf-8") as f:
                report = json.load(f)
            if not report["count_flagged"]:
                continue
            if name == "benign" or (name, file[:-len(".json")]) == EXAMPLE:
                kept["%s %s" % (name, file[:-len(".json")])] = {k: report[k] for k in ("count_score", "count_match",
                                                                                       "count_shapes")}
            if name != "benign":
                hits += 1
                heaviest.update(s["shape"] for s in report["count_shapes"][:1])
                anywhere.update({s["shape"] for s in report["count_shapes"]})
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump({"flagged_malware": hits, "weighs_most_in": heaviest.most_common(20), "named_in": anywhere.most_common(20),
                   "packages": kept}, f, indent=1, ensure_ascii=False)
    print(hits, heaviest.most_common(5))


if __name__ == "__main__":
    main()
