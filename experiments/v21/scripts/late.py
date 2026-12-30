import argparse
import json
import os
import shutil

BASE = os.path.expanduser("~/pg-light")


def main():
    """
    late.py <first day> <list of the check packages for veto_trial> <new list>: splits the malware that add_malware.py kept into
    what was reported before that day, linked in parts/more/added, and what came later, linked in parts/more/late. The later
    packages judge the scanner: the new list has them in place of the malware of the check set, next to the same harmless
    packages. Packages that were taken over are in neither.
    """
    parser = argparse.ArgumentParser()
    parser.add_argument("day")
    parser.add_argument("check")
    parser.add_argument("out")
    given = parser.parse_args()
    folders = {name: os.path.join(BASE, "parts", "more", name, "malware") for name in ("added", "late")}
    for folder in folders.values():
        shutil.rmtree(folder, ignore_errors=True)
        os.makedirs(folder)
    published = {}
    with open(os.path.join(BASE, "manifest", "more_malware.jsonl")) as f:
        for line in f:
            row = json.loads(line)
            if row["part"] in ("older", "newer"):
                published["%s@%s.tgz" % (row["name"].replace("/", "__"), row["version"])] = (row["part"], row["published"])
    late = []
    for name, (part, day) in sorted(published.items()):
        kind = "late" if day >= given.day else "added"
        os.symlink(os.path.join(BASE, "parts", "more", part, "malware", name), os.path.join(folders[kind], name))
        if kind == "late":
            late.append(os.path.join(folders[kind], name))
    with open(given.check) as f:
        lines = f.read().splitlines()
    example = next(line for line in lines if line.startswith("M"))
    with open(given.out, "w") as f:
        for line in lines:
            if not line.startswith("M"):
                f.write(line + "\n")
        for path in late:
            f.write(example[:example.index("/")] + path + "\n")
    print("added", len(published) - len(late), "late", len(late), "- a malware line begins with", repr(example[:example.index("/")]))


if __name__ == "__main__":
    main()
