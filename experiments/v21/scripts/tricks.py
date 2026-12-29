import argparse
import collections
import json
import multiprocessing
import os
import re
import sys
import tarfile
import urllib.parse

GROUPS = ("dependencies", "optionalDependencies", "peerDependencies", "devDependencies")
KNOWN_HOSTS = re.compile(r"(^|\.)(npmjs\.org|npmjs\.com|yarnpkg\.com|npmmirror\.com|github\.com|githubusercontent\.com|gitlab\.com|bitbucket\.org)$")
OWN_CODE = re.compile(r"<!@?\(\s*(?:node|sh|bash|python3?)\s+(?!-)[\w./\\-]+")
HOSTS = {
    "webhook or bot": re.compile(rb"discord(?:app)?\.com/api/webhooks|api\.telegram\.org/bot|hooks\.slack\.com/services", re.I),
    "tunnel or request catcher": re.compile(rb"trycloudflare\.com|ngrok(?:-free)?\.(?:io|app)|webhook\.site|requestbin|pipedream\.net|oast\.\w+|interact\.sh|burpcollaborator|requestcatcher|beeceptor", re.I),
    "cloud keys address": re.compile(rb"169\.254\.169\.254|100\.100\.100\.200|metadata\.google\.internal"),
    "plain IP address": re.compile(rb"https?://(?!127\.|0\.0\.0\.0|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|169\.254|100\.100)\d{1,3}(?:\.\d{1,3}){3}[:/\"'`]"),
    "browser or wallet files": re.compile(rb"Login Data|Local Extension Settings|Local State|\.config/solana|exodus\.wallet|\.aws/credentials|/etc/passwd|\.ssh/id_"),
}


def foreign(manifest, groups):
    """Returns whether a package.json takes one of its packages from a web address that is neither npm nor a known code host."""
    for group in groups:
        listed = manifest.get(group)
        for wanted in listed.values() if isinstance(listed, dict) else ():
            if isinstance(wanted, str) and re.match(r"https?://", wanted.strip(), re.I):
                if not KNOWN_HOSTS.search(urllib.parse.urlsplit(wanted.strip()).hostname or ""):
                    return True
    return False


def tricks_of(line):
    """Returns the side of a line of the list and the tricks that the package on it uses. The package is read, never unpacked."""
    side, path = line.split(" ", 1)
    found, code = set(), 0
    try:
        with tarfile.open(path, "r|gz") as t:
            for m in t:
                t.members.clear()
                parts = m.name.split("/")
                if not m.isfile() or "node_modules" in parts:
                    continue
                if len(parts) == 2 and parts[1] == "package.json":
                    manifest = json.loads(t.extractfile(m).read(1 << 20).decode("utf-8", "replace"))
                    found |= {"foreign dependency"} if foreign(manifest, GROUPS[:2]) else set()
                    found |= {"foreign dependency of any kind"} if foreign(manifest, GROUPS) else set()
                elif len(parts) == 2 and parts[1] == "binding.gyp":
                    if OWN_CODE.search(t.extractfile(m).read(1 << 20).decode("utf-8", "replace")):
                        found.add("binding.gyp starts a file")
                elif re.search(r"\.(js|cjs|mjs)$", m.name.lower()) and code < 8 << 20:
                    data = t.extractfile(m).read(2 << 20)
                    code += len(data)
                    found |= {name for name, form in HOSTS.items() if form.search(data)}
    except (OSError, EOFError, ValueError, AttributeError, tarfile.TarError):
        found.add("not read")
    return side, os.path.basename(path), sorted(found)


def main():
    """
    tricks.py <list for veto_trial> [--missed <file with names in its first column>]: counts how many malware packages and how
    many harmless ones use each of a few tricks that public reports describe in malware without install scripts, and how many of
    the packages that light mode misses do.
    """
    parser = argparse.ArgumentParser()
    parser.add_argument("list")
    parser.add_argument("--missed")
    given = parser.parse_args()
    with open(given.list) as f:
        lines = f.read().splitlines()
    missed = set()
    if given.missed:
        with open(given.missed, encoding="utf-8") as f:
            missed = {line.split("\t")[0] for line in f}
    counts, totals = collections.Counter(), collections.Counter()
    with multiprocessing.Pool(2) as pool:
        for side, name, found in pool.imap_unordered(tricks_of, lines, 16):
            for group in [side] + (["missed"] if name in missed else []):
                totals[group] += 1
                for trick in found:
                    counts[trick, group] += 1
    print("malware %d, of those missed %d, harmless %d" % (totals["M"], totals["missed"], totals["H"]))
    for trick in sorted({t for t, _ in counts}, key=lambda t: -counts[t, "M"]):
        print("%-32s malware %3d  missed %3d  harmless %3d (%.2f%%)" % (
            trick, counts[trick, "M"], counts[trick, "missed"], counts[trick, "H"], 100 * counts[trick, "H"] / max(1, totals["H"])))


if __name__ == "__main__":
    sys.exit(main())
