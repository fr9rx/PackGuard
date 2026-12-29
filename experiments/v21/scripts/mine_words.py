import argparse
import multiprocessing
import os
import re
import tarfile

from rule_table import own_name

FILE_MOST = 400_000
PACKAGE_MOST = 3_000_000
NAME = re.compile(rb"[A-Za-z_$][\w$]{3,40}")
TEXT = re.compile(rb"\"([^\"\\\n]{4,60})\"|'([^'\\\n]{4,60})'|`([^`\\\n$]{4,60})`")
KNOWN = set()


def words(path):
    """Returns the package's name and its words: n: names and s: short texts of its code, f: file names, m: texts of package.json."""
    found, left = set(), PACKAGE_MOST
    try:
        with tarfile.open(path, "r:*") as package:
            for entry in package:
                if not entry.isfile():
                    continue
                inside = entry.name.split("/", 1)[-1]
                found.add(b"f:" + os.path.basename(inside).lower().encode()[:60])
                is_code, is_manifest = re.search(r"\.[cm]?js$", inside), inside == "package.json"
                if not (is_code or is_manifest) or left <= 0:
                    continue
                data = package.extractfile(entry).read(FILE_MOST)
                left -= len(data)
                if is_code:
                    found.update(b"n:" + x for x in NAME.findall(data))
                    found.update(b"s:" + (a or b or c).lower() for a, b, c in TEXT.findall(data))
                else:
                    found.update(b"m:" + (a or b or c).lower() for a, b, c in TEXT.findall(data))
    except (tarfile.TarError, OSError, EOFError, ValueError):
        return own_name(path), None
    return own_name(path), found & KNOWN if KNOWN else found


def keep(known):
    """Tells a worker process which words are looked for."""
    KNOWN.update(known)


def main():
    """
    Finds words that many malware names and hardly any harmless packages use. Prints one line per word: how many malware names
    have it, how many harmless packages, the word, and up to 3 of the names. Nothing longer than a word of 60 letters leaves it.
    """
    parser = argparse.ArgumentParser()
    parser.add_argument("--malware", required=True)
    parser.add_argument("--harmless", required=True)
    parser.add_argument("--least", type=int, default=4)
    parser.add_argument("--most", type=int, default=3)
    parser.add_argument("--every", type=int, default=1)
    parser.add_argument("-j", type=int, default=3)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    malware = [line.rstrip("\n") for line in open(args.malware, encoding="utf-8")]
    harmless = [line.rstrip("\n") for line in open(args.harmless, encoding="utf-8")][::args.every]
    users = {}
    with multiprocessing.Pool(args.j) as pool:
        for name, found in pool.imap_unordered(words, malware, chunksize=8):
            for word in found or ():
                owners = users.get(word)
                if owners is None:
                    users[word] = {name}
                else:
                    owners.add(name)
    users = {w: o for w, o in users.items() if len(o) >= args.least}
    count = dict.fromkeys(users, 0)
    with multiprocessing.Pool(args.j, keep, (set(users),)) as pool:
        for _, found in pool.imap_unordered(words, harmless, chunksize=32):
            for word in found or ():
                count[word] += 1
    rows = sorted((w for w in users if count[w] <= args.most), key=lambda w: (-len(users[w]), w))
    with open(args.out, "w", encoding="utf-8") as out:
        for word in rows:
            shown = word.decode("utf-8", "replace")
            out.write("%d\t%d\t%s\t%s\n" % (len(users[word]), count[word], shown, " ".join(sorted(users[word])[:3])))
    print("%d malware packages, %d harmless ones, %d words in %d names or more, %d of them rare in harmless code"
          % (len(malware), len(harmless), len(users), args.least, len(rows)))


if __name__ == "__main__":
    main()
