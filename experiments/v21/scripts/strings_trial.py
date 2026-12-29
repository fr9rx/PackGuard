import argparse
import array
import collections
import csv
import math
import multiprocessing
import os
import re
import sys
import tarfile
import zlib

STRING = re.compile(r"\"((?:[^\"\\\n]|\\.){3,4000})\"|'((?:[^'\\\n]|\\.){3,4000})'|`((?:[^`\\]|\\.){3,8000})`", re.S)
PART = re.compile(r"[a-z0-9][a-z0-9-]*(?:\.[a-z0-9-]+)+|[a-z]{3,24}|\d{2,6}|[^\sa-z0-9]{2,6}")
SLOTS = 1 << 24
FILE_END = 0xFFFFFFFF
MOST_BYTES = 4 << 20
MOST_PARTS = 400000


def slots_of(path):
    """
    Returns the path of a .tgz and the parts of all strings in its JavaScript files in order, each as the number of a slot: a
    word, a host or file name, a number or a run of signs, and each of them once more together with the part before it in the
    same string. The files are read as text, never unpacked. A slot is shared by the few parts whose checksum ends the same.
    """
    out = array.array("I")
    try:
        with tarfile.open(path, "r|gz") as t:
            for m in t:
                if not m.isfile() or not re.search(r"\.(js|cjs|mjs)$", m.name.lower()) or m.name.lower().endswith(".min.js") and m.size > MOST_BYTES:
                    continue
                text = t.extractfile(m).read(MOST_BYTES).decode("utf-8", "replace")
                for groups in STRING.findall(text):
                    last = ""
                    for part in PART.findall((groups[0] or groups[1] or groups[2]).lower()):
                        out.append(zlib.crc32(part.encode()) % SLOTS)
                        if last:
                            out.append(zlib.crc32((last + " " + part).encode()) % SLOTS)
                        last = part
                    if len(out) > MOST_PARTS:
                        break
                out.append(FILE_END)
                if len(out) > MOST_PARTS:
                    break
    except (OSError, EOFError, tarfile.TarError):
        pass
    return path, out.tobytes()


def package_name(path):
    """Returns the name of a package file called name@version.tgz."""
    return os.path.basename(path).rsplit("@", 1)[0]


def main():
    """
    strings_trial.py <table> --malware <folder>... --harmless <folder>... --out <table>: tries a check of the text inside
    strings, which the code check leaves out. Counts in how many malicious and harmless package names every part of a string
    occurs and adds the evidence for malware of every package in the table as new columns: the sum of the 8 and of the 24
    strongest different parts, and the best mean over 16, 32 and 64 parts in a row. A part that fewer than three names hold gives
    no evidence. Packages of the table never take part in the counts.
    """
    parser = argparse.ArgumentParser()
    parser.add_argument("table")
    parser.add_argument("--malware", nargs="+", required=True)
    parser.add_argument("--harmless", nargs="+", required=True)
    parser.add_argument("--out", required=True)
    given = parser.parse_args()
    with open(given.table, encoding="utf-8") as f:
        rows = list(csv.DictReader(f, delimiter="\t", quoting=csv.QUOTE_NONE))
    counts, names = [array.array("H", bytes(2 * SLOTS)) for _ in range(2)], [0, 0]
    with multiprocessing.Pool(2, maxtasksperchild=400) as pool:
        for side, folders in enumerate((given.malware, given.harmless)):
            paths = [os.path.join(d, n) for d in folders for n in os.listdir(d) if n.endswith(".tgz")]
            paths.sort(key=package_name)
            now, held = None, set()
            for path, data in pool.imap(slots_of, paths, 8):
                if package_name(path) != now:
                    for slot in held:
                        counts[side][slot] += 1
                    now, held = package_name(path), set()
                    names[side] += 1
                held.update(array.array("I", data))
                held.discard(FILE_END)
            for slot in held:
                counts[side][slot] += 1
            print("side", side, "packages", len(paths), "names", names[side], flush=True)
        by_path = {r["path"]: r for r in rows}
        spare = math.log2((names[1] + 1) / (names[0] + 1))
        for path, data in pool.imap_unordered(slots_of, list(by_path), 8):
            row, slots, known = by_path[path], array.array("I", data), {}
            for slot in set(slots):
                if slot != FILE_END:
                    m, h = counts[0][slot], counts[1][slot]
                    known[slot] = math.log2((m + 0.5) / (h + 0.5)) + spare if m + h >= 3 else 0.0
            strongest = sorted((v for v in known.values() if v > 0), reverse=True)
            row["strings_top8"] = "%.4f" % sum(strongest[:8])
            row["strings_top24"] = "%.4f" % sum(strongest[:24])
            row["string_parts"] = str(max(1, len(slots)))
            for width in (16, 32, 64):
                best, total, run = -1e6, 0.0, collections.deque()
                for slot in slots:
                    if slot == FILE_END:
                        total = 0.0
                        run.clear()
                        continue
                    run.append(known[slot])
                    total += known[slot]
                    if len(run) > width:
                        total -= run.popleft()
                    best = max(best, total / width)
                row["strings_run%d" % width] = "%.4f" % best
    with open(given.out, "w", encoding="utf-8", newline="") as f:
        table = csv.DictWriter(f, list(rows[0]), delimiter="\t", quoting=csv.QUOTE_NONE, quotechar=None, lineterminator="\n")
        table.writeheader()
        table.writerows(rows)
    print("written", given.out, len(rows))


if __name__ == "__main__":
    sys.exit(main())
