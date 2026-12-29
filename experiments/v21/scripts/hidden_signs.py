import argparse
import json
import os
import re
import sys
import tarfile
from collections import Counter, defaultdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from groups import group_of
from rule_table import own_name

QUOTE = rb"[\"'`]"
SIGNS = {
    "old packer": rb"eval\(function\(p, ?a, ?c, ?k",
    "base91": rb"\b8191\b[^\n]{0,30}\b88\b",
    "times 91": rb"\* ?(91|0x5b)\b",
    "switch on a sum": rb"switch ?\([\w$]{1,14} ?\+ ?[\w$]{1,14}( ?\+ ?[\w$]{1,14})*\)",
    "all arguments": rb"\(\.\.\.[A-Za-z_$][\w$]{0,14}\)",
    "long text": QUOTE + rb"[A-Za-z0-9+/=]{2000}",
    "long hex": QUOTE + rb"[0-9a-fA-F]{1000}",
    "hex escapes": rb"(\\x[0-9a-fA-F]{2}){12}",
    "unicode escapes": rb"(\\u[0-9a-fA-F]{4}){12}",
    "letter codes": rb"(\b\d{2,3}, ?){60}",
    "hex codes": rb"(0x[0-9a-f]{1,2}, ?){40}",
    "eval": rb"\beval ?\(",
    "eval by another way": rb"\(0, ?eval\)|\[" + QUOTE + rb"eval" + QUOTE + rb"\]|(global|globalThis|window)\.eval",
    "new Function": rb"new Function ?\(",
    "only brackets": rb"[\[\]()!+]{300}",
    "turned text": rb"\.split\(" + QUOTE + rb"{2}\)\.reverse\(\)\.join\(",
    "long line": rb"[^\n]{5000}",
    "vm": rb"require\(" + QUOTE + rb"(node:)?vm" + QUOTE + rb"\)",
    "compile": rb"\._compile\(",
    "atob": rb"\batob\(",
    "names of a scrambler": rb"\b_0x[0-9a-f]{4,6}\b",
}


def signs_of(path, most=600_000):
    """Returns the names of the signs found in the JavaScript of a package file, of which only the first bytes of each file are read."""
    code = []
    with tarfile.open(path, "r:*") as package:
        for entry in package:
            if entry.isfile() and re.search(r"\.[cm]?js$", entry.name) and "/node_modules/" not in entry.name:
                code.append(package.extractfile(entry).read(most))
    code = b"\n".join(code)
    return [name for name, pattern in SIGNS.items() if re.search(pattern, code)]


def main():
    """
    Counts signs of hidden code in packages, by group of attack: in malware that no rule matches, or in harmless packages to
    see how common a sign is there. Prints names of signs and packages only, never code.
    """
    parser = argparse.ArgumentParser()
    parser.add_argument("tried", help="output of packguard rules --check")
    parser.add_argument("--hard", help="paths of the packages to look at; without it all of them")
    parser.add_argument("--every", type=int, default=1)
    parser.add_argument("--matched", action="store_true", help="also those that a rule matches")
    parser.add_argument("--show", nargs="*", default=[], help="groups to list package by package")
    args = parser.parse_args()
    hard = None
    if args.hard:
        with open(args.hard, encoding="utf-8") as f:
            hard = {line.strip() for line in f}
    counts, sizes, seen, shown = defaultdict(Counter), Counter(), set(), []
    with open(args.tried, encoding="utf-8") as f:
        for tried in list(map(json.loads, f))[::args.every]:
            path = tried["package"]
            if (hard is not None and path not in hard) or not args.matched and tried.get("matched") != [] or own_name(path) in seen:
                continue
            seen.add(own_name(path))
            try:
                found = signs_of(path)
            except (tarfile.TarError, OSError, EOFError):
                continue
            group = group_of(tried.get("actions", []))
            sizes[group] += 1
            counts[group].update(found)
            if group in args.show and found:
                shown.append("%s: %s: %s" % (group, path.rsplit("/", 1)[-1][:44], ", ".join(found)))
    total = sum(counts.values(), Counter())
    print("all %d: %s" % (sum(sizes.values()), ", ".join("%s %d" % x for x in total.most_common())))
    for group, size in sizes.most_common():
        print("%s %d: %s" % (group, size, ", ".join("%s %d" % x for x in counts[group].most_common(10))))
    print("\n".join(shown))


if __name__ == "__main__":
    main()
