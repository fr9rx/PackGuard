import argparse
import json
from collections import Counter

from digest import digest
from groups import group_of
from rule_table import own_name


def main():
    """
    Describes in words, by group of attack, the hard counted malware that no rule matches: one package per name. Prints
    names of functions and short texts only, never code.
    """
    parser = argparse.ArgumentParser()
    parser.add_argument("tried", help="output of packguard rules --check")
    parser.add_argument("hard", help="paths of the hard packages")
    parser.add_argument("--group", nargs="*", default=[])
    parser.add_argument("--first", type=int, default=0)
    parser.add_argument("--count", type=int, default=15)
    parser.add_argument("--most", type=int, default=20)
    args = parser.parse_args()
    with open(args.hard, encoding="utf-8") as f:
        hard = {line.strip() for line in f}
    left, seen = {}, set()
    with open(args.tried, encoding="utf-8") as f:
        for tried in map(json.loads, f):
            path = tried["package"]
            if path in hard and tried.get("matched") == [] and own_name(path) not in seen:
                seen.add(own_name(path))
                left.setdefault(group_of(tried["actions"]), []).append((path, tried["actions"]))
    print(Counter({group: len(x) for group, x in left.items()}))
    for group in args.group:
        for path, actions in left.get(group, [])[args.first:args.first + args.count]:
            print("%s: %s\n  does: %s" % (group, path.rsplit("/", 1)[-1], " ".join(actions)))
            print("\n".join(x[:420] for x in digest(path, args.most)))


if __name__ == "__main__":
    main()
