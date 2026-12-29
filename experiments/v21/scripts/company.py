import argparse
import hashlib
import json
import multiprocessing
import re
import tarfile

from rule_table import own_name

FACTS = ("needs", "author", "home", "file")
FILE_LEAST = 200
FILE_MOST = 20_000_000


def person(value):
    """Returns the e-mail address or name in the author field of a package.json, in lower case, or None."""
    if isinstance(value, dict):
        value = value.get("email") or value.get("name")
    if not isinstance(value, str) or len(value.strip()) < 3:
        return None
    mail = re.search(r"[\w.+-]+@[\w-]+\.[\w.]+", value)
    return (mail.group() if mail else value).strip().lower()


def facts(path):
    """Returns the name of a package and its facts: names it depends on, author, repository, and hashes of its files."""
    found = {kind: set() for kind in FACTS}
    try:
        with tarfile.open(path, "r:*") as package:
            for entry in package:
                inside = entry.name.split("/", 1)[-1]
                if not entry.isfile() or inside.startswith("package_info-"):
                    continue
                if inside == "package.json":
                    about = json.loads(package.extractfile(entry).read(1_000_000).decode("utf-8", "replace"))
                    if not isinstance(about, dict):
                        continue
                    for field in ("dependencies", "optionalDependencies", "peerDependencies"):
                        if isinstance(about.get(field), dict):
                            found["needs"].update(about[field])
                    who = person(about.get("author"))
                    home = about.get("repository")
                    home = home.get("url") if isinstance(home, dict) else home
                    found["author"].update([who] if who else [])
                    if isinstance(home, str) and "/" in home:
                        found["home"].add(re.sub(r"^.*?github\.com[/:]|\.git$", "", home.lower()))
                elif FILE_LEAST <= entry.size <= FILE_MOST and not re.search(r"licen[sc]e|copying", inside, re.I):
                    found["file"].add(hashlib.sha1(package.extractfile(entry).read()).hexdigest()[:16])
    except (tarfile.TarError, OSError, EOFError, ValueError):
        pass
    return own_name(path), {kind: sorted(x) for kind, x in found.items()}


def read_all(path, every):
    """Returns the facts of every package in a list."""
    with open(path, encoding="utf-8") as f:
        paths = [line.strip().removeprefix("M ").removeprefix("H ") for line in f][::every]
    with multiprocessing.Pool(3) as pool:
        return list(pool.imap(facts, paths, chunksize=16)), paths


def later(args):
    """Measures the same on packages that came later than the counted ones: lists of "M path" and "H path" lines."""
    malware, _ = read_all(args.malware, 1)
    harmless, _ = read_all(args.harmless, args.every)
    known, clean = {k: set() for k in FACTS}, {k: set() for k in FACTS}
    for name, found in malware:
        known["needs"].add(name.replace("__", "/", 1) if name.startswith("@") else name)
        for kind in FACTS[1:]:
            known[kind].update(found[kind])
    for _, found in harmless:
        for kind in FACTS:
            clean[kind].update(found[kind])
    for path in args.later:
        with open(path, encoding="utf-8") as f:
            sides = [line[0] for line in f if line.strip()]
        tested, paths = read_all(path, 1)
        for side in sorted(set(sides), reverse=True):
            rows = [(p, n, f) for s, p, (n, f) in zip(sides, paths, tested) if s == side]
            hits = {k: {p for p, n, f in rows if set(f[k]) & (known[k] - clean[k])} for k in FACTS}
            print("%s %s, %d packages: %s, any %d" % (path.rsplit("/", 1)[-1], side, len(rows),
                                                      ", ".join("%s %d" % (k, len(hits[k])) for k in FACTS),
                                                      len(set().union(*hits.values()))))
            for kind in FACTS:
                print("\t".join(["", path.rsplit("/", 1)[-1], side, kind] + sorted(x.rsplit("/", 1)[-1] for x in hits[kind])))


def main():
    """
    Measures how many packages keep the company of known malware: they depend on a package that is malware, or share an author,
    a repository or a file with malware of another name, and no known harmless package does.
    """
    parser = argparse.ArgumentParser()
    parser.add_argument("--malware", required=True)
    parser.add_argument("--harmless", required=True)
    parser.add_argument("--hard")
    parser.add_argument("--later", nargs="*")
    parser.add_argument("--every", type=int, default=1)
    args = parser.parse_args()
    if args.later:
        later(args)
        return
    malware, paths = read_all(args.malware, 1)
    harmless, _ = read_all(args.harmless, args.every)
    with open(args.hard, encoding="utf-8") as f:
        hard = {line.strip() for line in f}
    names = {name.replace("__", "/", 1) if name.startswith("@") else name for name, _ in malware}
    known, clean, tested = {k: {} for k in FACTS}, {k: set() for k in FACTS}, harmless[1::2]
    for name, found in malware:
        for kind in FACTS:
            for x in found[kind]:
                known[kind].setdefault(x, set()).add(name)
    for _, found in harmless[::2]:
        for kind in FACTS:
            clean[kind].update(found[kind])
    needed = names - clean["needs"]

    def says(name, found, kind):
        """Returns whether this fact of a package speaks for malware."""
        if kind == "needs":
            own = name.replace("__", "/", 1) if name.startswith("@") else name
            return any(x in needed and x != own for x in found["needs"])
        return any(x not in clean[kind] and known[kind].get(x, set()) - {name} for x in found[kind])

    print("%-8s %8s %7s %12s   of %d malware, %d hard, %d harmless packages that were not counted"
          % ("fact", "malware", "hard", "harmless", len(malware), len(hard), len(tested)))
    for kinds in [(k,) for k in FACTS] + [FACTS]:
        hits = [any(says(n, f, k) for k in kinds) for n, f in malware]
        wrong = sum(any(says(n, f, k) for k in kinds) for n, f in tested)
        print("%-8s %8d %7d %12d" % ("any" if len(kinds) > 1 else kinds[0], sum(hits),
                                     sum(h and p in hard for h, p in zip(hits, paths)), wrong))


if __name__ == "__main__":
    main()
