import argparse
import json
import multiprocessing
import os
import re
import sys
import tarfile

FACTS = ("hook runs js", "hook runs other", "no repository", "no description", "no license", "no readme", "3 files", "8 files", "under 5 KB",
         "under 50 KB", "over 1 MB", "no dependencies", "version over 90", "version 1.0.0", "version 0", "has bin", "no main", "empty test",
         "has build", "dev dependencies", "no author", "types", "license file", "has tests", "no keywords", "native file", "shell file",
         "dist folder", "scoped", "one js file", "has lock or ci", "no package.json")
HOOKS = ("preinstall", "install", "postinstall")
NATIVE = re.compile(r"\.(node|exe|dll|so|dylib|bin|scr)$", re.I)
SHELL = re.compile(r"\.(sh|bat|cmd|ps1|vbs)$", re.I)


def facts_of(path):
    """Returns the set of facts of a package that need no look at its code."""
    names, size, about, readme = [], 0, None, 0
    with tarfile.open(path, "r:*") as package:
        for entry in package:
            inside = entry.name.split("/", 1)[-1]
            if not entry.isfile() or inside.startswith(("package_info-", "node_modules/")) or "/node_modules/" in inside:
                continue
            names.append(inside)
            size += entry.size
            if inside == "package.json":
                try:
                    about = json.loads(package.extractfile(entry).read(1_000_000).decode("utf-8", "replace"))
                except ValueError:
                    pass
            elif re.match(r"readme(\.|$)", inside, re.I):
                readme = max(readme, entry.size)
    has = set()
    if not isinstance(about, dict):
        about = {}
        has.add("no package.json")
    scripts = about.get("scripts") if isinstance(about.get("scripts"), dict) else {}
    for hook in HOOKS:
        if isinstance(scripts.get(hook), str):
            has.add("hook runs js" if re.match(r"\s*(node|bun)\s", scripts[hook]) else "hook runs other")
    version = str(about.get("version", ""))
    major = re.match(r"\d+", version)
    tests = {"no repository": not about.get("repository") and not about.get("homepage"), "no description": not about.get("description"),
             "no license": not about.get("license"), "no readme": readme < 200, "3 files": len(names) <= 3, "8 files": len(names) <= 8,
             "under 5 KB": size < 5_000, "under 50 KB": size < 50_000, "over 1 MB": size > 1_000_000,
             "no dependencies": not about.get("dependencies"), "version over 90": bool(major) and int(major.group()[:6]) >= 90,
             "version 1.0.0": version == "1.0.0", "version 0": version.startswith("0."), "has bin": bool(about.get("bin")),
             "no main": not about.get("main") and not about.get("exports"), "empty test": "no test specified" in str(scripts.get("test")),
             "has build": "build" in scripts, "dev dependencies": bool(about.get("devDependencies")), "no author": not about.get("author"),
             "types": any(n.endswith(".d.ts") for n in names), "license file": any(re.match(r"licen[sc]e", n, re.I) for n in names),
             "has tests": any(re.search(r"(^|/)(__)?tests?(__)?/|\.(test|spec)\.", n) for n in names), "no keywords": not about.get("keywords"),
             "native file": any(NATIVE.search(n) for n in names), "shell file": any(SHELL.search(n) for n in names),
             "dist folder": any(n.startswith(("dist/", "lib/", "build/")) for n in names), "scoped": str(about.get("name", "")).startswith("@"),
             "one js file": sum(bool(re.search(r"\.[cm]?js$", n)) for n in names) == 1,
             "has lock or ci": any(re.search(r"(^|/)(\.github/|\.travis|\.eslintrc|tsconfig|yarn\.lock|\.npmignore)", n) for n in names)}
    return has | {name for name, is_true in tests.items() if is_true}


def line_of(entry):
    """Returns the output line for a list line "M path" or "H path": side, file name and the facts as a number, or None."""
    side, path = entry[0], entry[2:]
    try:
        has = facts_of(path)
    except (tarfile.TarError, OSError, EOFError):
        return None
    return "%s\t%s\t%x\n" % (side, os.path.basename(path), sum(1 << i for i, name in enumerate(FACTS) if name in has))


def main():
    """Writes facts about packages, such as "no readme" or "a hook runs JavaScript", for lines "M path" or "H path" from stdin."""
    parser = argparse.ArgumentParser()
    parser.add_argument("--threads", type=int, default=2)
    args = parser.parse_args()
    entries = [line.rstrip("\n") for line in sys.stdin if line.strip()]
    with multiprocessing.Pool(args.threads) as pool:
        for line in pool.imap(line_of, entries, chunksize=32):
            if line:
                sys.stdout.write(line)


if __name__ == "__main__":
    main()
