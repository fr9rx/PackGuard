"""Counts how many reference packages use each hiding trick. Files are read as text and never run."""

import argparse
import os
import re
from collections import Counter
from multiprocessing import Pool

N = rb"_0x[0-9a-f]+"
KEY = rb"(?:['\"][A-Za-z]{5}['\"]|[A-Za-z]{5})"
TEXT = rb"['\"`][^'\"`\n]{%d,}['\"`]"
TABLE_LOOP = rb"(?:\[\s*'push'\s*\]|\.push)\s*\(\s*[\w$]+\s*(?:\[\s*'shift'\s*\]|\.shift)\s*\("
OPERATOR = (KEY + rb"\s*:\s*function\s*\(\s*" + N + rb"\s*,\s*" + N + rb"\s*\)\s*\{\s*return\s+" + N
            + rb"\s*(?:[-+*/%&|^<>]|[=!]==?|[<>]=|instanceof|in)+\s*" + N + rb"\s*;?\s*\}")
CALL = (KEY + rb"\s*:\s*function\s*\(\s*" + N + rb"(?:\s*,\s*" + N + rb")*\s*\)\s*\{\s*return\s+" + N
        + rb"\(\s*(?:" + N + rb"(?:\s*,\s*" + N + rb")*)?\s*\)\s*;?\s*\}")

TOOL = {
    "string table, rotated until a checksum fits": TABLE_LOOP,
    "table is a function": rb"function\s+" + N + rb"\(\)\s*\{\s*(?:var|const|let)\s+" + N + rb"\s*=\s*\[",
    "table strings in base64": rb"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789\+/=",
    "functions wrapped around the decoder": (rb"function\s+" + N + rb"\((?:" + N + rb",?\s*){1,5}\)\s*\{\s*return\s+"
                                             + N + rb"\("),
    "operator or call in a lookup object": OPERATOR + rb"|" + CALL,
    "string in a lookup object": KEY + rb"\s*:\s*" + N + rb"\(\s*(?:0x[0-9a-f]+|'0x[0-9a-f]+')",
    "shuffled blocks": rb"switch\s*\(\s*" + N + rb"\s*\[\s*" + N + rb"\s*\+\+\s*\]\s*\)",
    "self defending code": rb"\(\(\(\.\+\)\+\)\+\)\+\$",
}
SMALL = {
    "array of strings joined": (rb"\[\s*(?:['\"][^'\"\n]{0,40}['\"]\s*,\s*){3,}['\"][^'\"\n]{0,40}['\"]\s*\]"
                                rb"\s*\.\s*join\s*\("),
    "string reversed": rb"reverse['\"\]]*\s*\(\s*\)\s*[.\[]\s*['\"]?join",
    "XOR": rb"fromCharCode\s*\)?\]?\s*\([^;]{0,120}\^",
}
SECRET = {
    "long text (200+) in the file": TEXT % 200,
    "runs code made from text": rb"\beval\s*\(|new\s+Function|_compile|runInThisContext|runInNewContext",
}
RULES = {group: {name: re.compile(rule) for name, rule in rules.items()}
         for group, rules in (("tool", TOOL), ("small", SMALL), ("secret", SECRET))}


def is_tool_output(data):
    """Returns whether names of the form javascript-obfuscator gives by default occur 20 times or more, as in v13."""
    return len(re.findall(rb"_0x[0-9a-f]{4,6}", data)) >= 20


def has_plain_key(data):
    """Returns whether the key of a createDecipher call is a literal, in the call or in the variable it names."""
    for m in re.finditer(rb"createDecipher(?:iv)?['\"\]]*\s*\(\s*[^,()]{1,80}(?:\([^()]*\))?[^,()]{0,40},\s*([^,]{1,200})",
                         data):
        key = m.group(1).strip()
        if re.search(TEXT % 8, key):
            return True
        name = re.match(rb"(?:Buffer\.from\(\s*)?([\w$]+)", key)
        given = name and re.search(rb"(?:^|[^\w$.])" + re.escape(name.group(1)) + rb"\s*=\s*([^;\n]{1,300})", data)
        if given and re.search(TEXT % 8, given.group(1)) and not re.search(rb"scrypt|pbkdf2|createHash|process\.env",
                                                                         given.group(1)):
            return True
    return False


def small_tricks(data):
    """Returns the small string tricks a file uses."""
    found = {name for name, rule in RULES["small"].items() if rule.search(data)}
    if len(re.findall(rb"['\"]\s*\+\s*['\"]", data)) >= 20:
        found.add("strings joined, 20 times or more")
    if b"fromCharCode" in data and re.search(rb"\[\s*(?:(?:0x[0-9a-f]+|\d+)\s*,\s*){15}", data):
        found.add("number list to text")
    return found


def read_package(folder):
    """Returns the tricks found in the JavaScript files of one package, each counted once."""
    found = set()
    for d, _, files in os.walk(folder):
        for f in files:
            if not f.endswith((".js", ".mjs", ".cjs")):
                continue
            with open(os.path.join(d, f), "rb") as handle:
                data = handle.read(1 << 20)
            found.add("any JavaScript")
            if is_tool_output(data):
                found.add("tool: output of javascript-obfuscator")
                found |= {"tool: " + name for name, rule in RULES["tool"].items() if rule.search(data)}
                if RULES["tool"]["table strings in base64"].search(data) and re.search(rb"%\s*(?:0x100|256)\b", data):
                    found.add("tool: table strings in base64 and RC4")
            else:
                hits = {"small: " + name for name in small_tricks(data)}
                found |= hits | ({"small: any of them, outside tool output"} if hits else set())
            if b"createDecipher" in data:
                found.add("decryption: createDecipher")
                found |= {"decryption: " + name for name, rule in RULES["secret"].items() if rule.search(data)}
                if has_plain_key(data):
                    found.add("decryption: key is a literal in the file")
    return Counter(found)


def main():
    """Prints the counts for the malware and the benign references."""
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--references", required=True, help="folder with malware/ and benign/")
    ap.add_argument("--jobs", type=int, default=2)
    args = ap.parse_args()
    totals = {}
    with Pool(args.jobs) as pool:
        for side in ("malware", "benign"):
            root = os.path.join(args.references, side)
            folders = [os.path.join(root, p) for p in sorted(os.listdir(root))]
            totals[side] = Counter()
            for found in pool.imap_unordered(read_package, folders, chunksize=32):
                totals[side].update(found)
            totals[side]["packages"] = len(folders)
    print("| Trick | Malware | Benign |\n|---|---|---|")
    for name in sorted(set(totals["malware"]) | set(totals["benign"])):
        print("| %s | %d | %d |" % (name, totals["malware"][name], totals["benign"][name]))


if __name__ == "__main__":
    main()
