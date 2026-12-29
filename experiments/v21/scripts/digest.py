import argparse
import json
import re
import tarfile
from collections import Counter

NAME = re.compile(r"(?<![\w$.])[A-Za-z_$][\w$]{0,40}(?:\s?\.\s?[A-Za-z_$][\w$]{0,40}){0,4}(?=\s?\()")
WORDS = re.compile(r"[\"'`]([^\"'`\\\n]{3,48})[\"'`]")
PLAIN = re.compile(r"^[\w .,:/@?=&%+*#~-]+$")
DULL = {"use strict", "utf8", "utf-8", "function", "object", "string", "undefined", "default", "number", "error", "data", "end", "base64"}


def digest(path, most):
    """Returns a short description of a package: its files with sizes, install scripts, dependencies, called names and texts."""
    files, calls, texts, about = [], Counter(), Counter(), {}
    with tarfile.open(path, "r:*") as package:
        for entry in package:
            if not entry.isfile():
                continue
            inside = entry.name.split("/", 1)[-1]
            files.append((entry.size, inside))
            if inside == "package.json":
                try:
                    about = json.loads(package.extractfile(entry).read(200_000))
                except ValueError:
                    about = {}
            elif re.search(r"\.[cm]?js$", inside) and "test" not in inside:
                code = package.extractfile(entry).read(600_000).decode("utf-8", "replace")
                calls.update(re.sub(r"\s", "", x)[-40:] for x in NAME.findall(code))
                texts.update(x for x in WORDS.findall(code) if PLAIN.match(x) and x.lower() not in DULL)
    files.sort(reverse=True)
    lines = ["  files %d: %s" % (len(files), ", ".join("%s %d" % (n[-32:], s) for s, n in files[:6]))]
    if isinstance(about, dict):
        scripts = about.get("scripts") if isinstance(about.get("scripts"), dict) else {}
        hooks = {k: str(v)[:60] for k, v in scripts.items() if "install" in k or k == "prepare"}
        needs = about.get("dependencies") if isinstance(about.get("dependencies"), dict) else {}
        lines.append("  says: %s | hooks: %s | needs: %s" % (str(about.get("description"))[:90], hooks, " ".join(list(needs)[:12])))
    lines.append("  calls: " + " ".join(x for x, _ in calls.most_common(most)))
    lines.append("  texts: " + " | ".join(x for x, _ in texts.most_common(most)))
    return lines


def main():
    """Describes the packages in a list in words: names of what they call and short texts only, never their code."""
    parser = argparse.ArgumentParser()
    parser.add_argument("list")
    parser.add_argument("--every", type=int, default=1)
    parser.add_argument("--first", type=int, default=0)
    parser.add_argument("--count", type=int, default=20)
    parser.add_argument("--most", type=int, default=28)
    args = parser.parse_args()
    with open(args.list, encoding="utf-8") as f:
        paths = [line.strip() for line in f][args.first::args.every][:args.count]
    for path in paths:
        print(path.rsplit("/", 1)[-1])
        try:
            print("\n".join(digest(path, args.most)))
        except (tarfile.TarError, OSError, EOFError) as problem:
            print("  cannot be read:", problem)


if __name__ == "__main__":
    main()
