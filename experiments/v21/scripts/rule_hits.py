import argparse
import json
import os


def main():
    """Names the packages that each rule matches and those that the rules flag, from the output of packguard rules --check."""
    parser = argparse.ArgumentParser()
    parser.add_argument("tried")
    parser.add_argument("--rules", nargs="*", default=[])
    parser.add_argument("--most", type=int, default=9)
    args = parser.parse_args()
    hits, flagged = {}, []
    with open(args.tried, encoding="utf-8") as f:
        for line in f:
            tried = json.loads(line)
            package = os.path.basename(tried["package"])[:44]
            for rule in tried.get("matched", []):
                hits.setdefault(rule, []).append(package)
            if tried.get("flagged"):
                flagged.append((package, tried["points"], tried["matched"]))
    for rule in args.rules or sorted(hits, key=lambda x: -len(hits[x])):
        packages = hits.get(rule, [])
        print("%-32s %5d  %s" % (rule, len(packages), " ".join(packages[:args.most])))
    print("%d packages flagged by rules" % len(flagged))
    for package, points, matched in flagged[:args.most * 6]:
        print("   %-44s %3d  %s" % (package, points, " ".join(matched)))


if __name__ == "__main__":
    main()
