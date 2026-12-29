import argparse
import json
import multiprocessing
import os
import re
import sys
import tarfile
from collections import Counter, defaultdict

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

COMMAND = re.compile(r"\b(?:npm\s+(?:i|install|add)|yarn\s+(?:global\s+)?add|pnpm\s+(?:i|add|install)|bun\s+add)((?:\s+-{1,2}[\w-]+)*)\s+((?:@[\w.-]+/)?[a-zA-Z][\w.-]*)")
SIGNS = ("name one letter off", "name holds popular", "name is popular in other spelling", "readme installs only others", "readme installs a popular other",
         "readme never says its name", "repository of a popular other", "repository unlike its name", "main unlike its name")
POPULAR, NEAR, PLAIN = set(), {}, {}


def plain(name):
    """Returns a name in one spelling: small letters without scope, signs, and the words js and node."""
    return re.sub(r"[^a-z0-9]", "", re.sub(r"(^|[-_.])(js|node)(?=$|[-_.])", "", name.lower().rsplit("/", 1)[-1]))


def shorter(name):
    """Returns name and every text that is name without one letter."""
    return {name} | {name[:i] + name[i + 1:] for i in range(len(name))}


def prepare(names):
    """Gives a worker process the popular names and an index of them with one letter left out."""
    POPULAR.update(names)
    for name in names:
        if not name.startswith("@") and len(name) >= 5:
            PLAIN.setdefault(plain(name), name)
            for text in shorter(name):
                NEAR.setdefault(text, set()).add(name)


def is_near(a, b):
    """Returns whether two names differ by one letter that is added, missing, another one, or by two neighbours that are swapped."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) != len(b):
        long, short = (a, b) if len(a) > len(b) else (b, a)
        return any(long[:i] + long[i + 1:] == short for i in range(len(long)))
    wrong = [i for i in range(len(a)) if a[i] != b[i]]
    return len(wrong) == 1 or len(wrong) == 2 and wrong[1] == wrong[0] + 1 and a[wrong[0]] == b[wrong[1]] and a[wrong[1]] == b[wrong[0]]


def signs_of(path):
    """Returns the signs that a package pretends to be another one, from its package.json and its readme."""
    about, readme = None, ""
    with tarfile.open(path, "r:*") as package:
        for entry in package:
            inside = entry.name.split("/", 1)[-1]
            if entry.isfile() and inside == "package.json":
                try:
                    about = json.loads(package.extractfile(entry).read(1_000_000).decode("utf-8-sig", "replace"))
                except ValueError:
                    pass
            elif entry.isfile() and re.match(r"readme(\.|$)", inside, re.I) and len(readme) < entry.size:
                readme = package.extractfile(entry).read(300_000).decode("utf-8", "replace")
    if not isinstance(about, dict) or not isinstance(about.get("name"), str):
        return None
    name, has = about["name"], set()
    bare = name.rsplit("/", 1)[-1].lower()
    is_popular = name in POPULAR
    if not is_popular and not name.startswith("@"):
        if len(bare) >= 5 and any(is_near(bare, other) for text in shorter(bare) for other in NEAR.get(text, ())):
            has.add("name one letter off")
        if PLAIN.get(plain(name), name) != name and len(plain(name)) >= 4:
            has.add("name is popular in other spelling")
        parts = re.split(r"[-_.]", bare)
        if len(parts) > 1 and any("-".join(parts[i:j]) in POPULAR and len("-".join(parts[i:j])) >= 5 for i in range(len(parts)) for j in range(i + 1, len(parts) + 1)
                                  if j - i < len(parts)):
            has.add("name holds popular")
    installs = [found.group(2).split("@")[0] if not found.group(2).startswith("@") else found.group(2) for found in COMMAND.finditer(readme)]
    if installs and name not in installs:
        has.add("readme installs only others")
        needs = {d for key in ("dependencies", "peerDependencies", "devDependencies") if isinstance(about.get(key), dict) for d in about[key]}
        if any(x in POPULAR and x not in needs for x in installs):
            has.add("readme installs a popular other")
    if len(readme) >= 500 and name.lower() not in readme.lower() and bare not in readme.lower():
        has.add("readme never says its name")
    home = about.get("repository")
    home = home.get("url") if isinstance(home, dict) else home
    if isinstance(home, str) and home:
        tail = re.sub(r"(\.git)?(#.*)?/*$", "", home).rsplit("/", 1)[-1].lower()
        inside_other = isinstance(about.get("repository"), dict) and about["repository"].get("directory")
        if tail and tail != bare and not inside_other and not is_popular:
            if tail in POPULAR and not name.startswith("@"):
                has.add("repository of a popular other")
            if plain(tail) not in plain(name) and plain(name) not in plain(tail):
                has.add("repository unlike its name")
    main = about.get("main")
    if isinstance(main, str):
        stem = re.sub(r"(\.min)?\.[cm]?js$", "", main.rsplit("/", 1)[-1]).lower()
        if stem != bare and stem in POPULAR and len(stem) >= 5 and not is_popular:
            has.add("main unlike its name")
    return has


def line_of(entry):
    """Returns (side, path, signs) for a list line "M path" or "H path", signs being None when the package has no name."""
    try:
        return entry[0], entry[2:], signs_of(entry[2:])
    except (tarfile.TarError, OSError, EOFError):
        return entry[0], entry[2:], None


def main():
    """
    Measures signs that a package pretends to be another one: how often malware and harmless packages show each. Reads lines
    "M path" or "H path" from stdin. Prints counts, and writes the signs per package to --out.
    """
    parser = argparse.ArgumentParser()
    parser.add_argument("popular", help="text file with one popular name per line")
    parser.add_argument("--hard", help="paths of malware that is hard to find, counted on its own")
    parser.add_argument("--threads", type=int, default=2)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    with open(args.popular, encoding="utf-8") as f:
        popular = [line.strip() for line in f if line.strip()]
    hard = set()
    if args.hard:
        with open(args.hard, encoding="utf-8") as f:
            hard = {line.strip() for line in f}
    entries = [line.rstrip("\n") for line in sys.stdin if line.strip()]
    counts, sizes = defaultdict(Counter), Counter()
    with multiprocessing.Pool(args.threads, prepare, (popular,)) as pool, open(args.out, "w", encoding="utf-8", newline="\n") as out:
        for side, path, has in pool.imap(line_of, entries, chunksize=32):
            if has is None:
                continue
            out.write("%s\t%s\t%s\n" % (side, path, ",".join(sorted(has))))
            for kind in [side] + (["hard"] if path in hard else []):
                sizes[kind] += 1
                counts[kind].update(has)
    print("%-36s %s" % ("sign", " ".join("%16s" % ("%s %d" % x) for x in sorted(sizes.items()))))
    for sign in SIGNS:
        print("%-36s %s" % (sign, " ".join("%15.2f%%" % (100 * counts[kind][sign] / sizes[kind]) for kind in sorted(sizes))))


if __name__ == "__main__":
    main()
