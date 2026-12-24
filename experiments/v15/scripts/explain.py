import argparse
import collections
import csv
import json
import os
import re

NETWORK = re.compile(rb"https?:|\bcurl\b|\bwget\b|nslookup|\bdig\b|\bnc\b|\bping\b|\.(?:oast|burpcollaborator|requestbin|pipedream)", re.I)
OBFUSCATED = re.compile(rb"\b_0x[0-9a-f]{4,}")
BUDGET = 0.006
SCRIPTS_FILE = "install_scripts.txt"


def harmless(data, limit=110):
    """Returns the start of data as text that no program would run or link to."""
    text = data[:limit].decode("utf-8", "replace").replace("\n", " | ")
    for word, instead in (("http", "hxxp"), (".", "[.]"), ("eval", "ev-al"), ("child_process", "child-process"),
                          ("curl", "cu-rl"), ("wget", "wg-et"), ("base64", "base-64"), ("powershell", "power-shell")):
        text = text.replace(word, instead)
    return text


def grams(data):
    """Returns the set of 4-byte pieces of data, whitespace ignored."""
    s = b"".join(data.split())
    return {s[i:i + 4] for i in range(max(1, len(s) - 3))}


def share(part, whole):
    """Returns 'part of whole (percent)'."""
    return "%d of %d (%.1f%%)" % (part, whole, 100 * part / whole if whole else 0)


def formats(label, texts):
    """Prints how the files of one side are written, to show differences that come from collecting them."""
    n = len(texts)
    lengths = sorted(map(len, texts))
    print(label, n, "| ends with newline", share(sum(t.endswith(b"\n") for t in texts), n),
          "| carriage return", share(sum(b"\r" in t for t in texts), n),
          "| not ASCII", share(sum(not t.isascii() for t in texts), n),
          "| length median", lengths[n // 2], "p90", lengths[n * 9 // 10])
    print("   first words", collections.Counter(t.split()[0][:12].decode("utf-8", "replace") for t in texts if t.split()).most_common(10))


def by_length(packages, texts, targets, benign):
    """Returns (caught, flagged) of the rule 'script longer than T', with T set in the other parts as judge.py does."""
    caught = flagged = 0
    for part in range(5):
        lengths = sorted((len(texts[i]) for i in benign if packages[i]["part"] != part), reverse=True)
        limit = lengths[int(len(lengths) * BUDGET)]
        caught += sum(len(texts[i]) > limit for i in targets if packages[i]["part"] == part)
        flagged += sum(len(texts[i]) > limit for i in benign if packages[i]["part"] == part)
    return caught, flagged


def main():
    """Looks behind the result: file formats, near-copies, simple rules to compare with, and what was flagged."""
    ap = argparse.ArgumentParser()
    ap.add_argument("--data", required=True)
    ap.add_argument("--calibrated", required=True)
    ap.add_argument("--results", required=True)
    ap.add_argument("--rule", required=True)
    ap.add_argument("--show", action="store_true")
    args = ap.parse_args()
    packages = json.load(open(os.path.join(args.data, "packages.json")))
    details = json.load(open(os.path.join(args.results, "details.json")))
    with open(args.calibrated, newline="") as f:
        missed = {r["package"] for r in csv.DictReader(f)
                  if r["sample"] == "malware" and r["held_out"] == "name" and r["R1"] == "0"}
    texts = {i: open(os.path.join(p["path"], SCRIPTS_FILE), "rb").read() for i, p in enumerate(packages) if p["script"]}
    malware = [i for i in texts if packages[i]["side"] == "malware"]
    benign = [i for i in texts if packages[i]["side"] == "benign_scripts"]
    targets = [i for i in malware if packages[i]["folder"] in missed]
    caught = {d["number"] for d in details["caught"]["scripts"]}

    print("== how the files are written")
    formats("malware", [texts[i] for i in malware])
    formats("missed malware", [texts[i] for i in targets])
    formats("benign", [texts[i] for i in benign])

    print("== nearest counted malware script, by shared 4-byte pieces")
    pieces = {i: grams(texts[i]) for i in malware}
    near = {}
    for i in targets:
        near[i] = max(len(pieces[i] & pieces[j]) / len(pieces[i] | pieces[j])
                      for j in malware if packages[j]["part"] != packages[i]["part"])
    for low, high in ((0.8, 1.01), (0.5, 0.8), (0.3, 0.5), (0, 0.3)):
        group = [i for i in targets if low <= near[i] < high]
        print("similarity %.1f to %.1f: caught" % (low, min(high, 1)), share(len(caught & set(group)), len(group)))

    print("== simple rules on the same scripts")
    print("count model: caught", share(len(caught), len(targets)), "benign", share(len(details["alarms"]["scripts"]), len(benign)))
    c, f = by_length(packages, texts, targets, benign)
    print("longer than T: caught", share(c, len(targets)), "benign", share(f, len(benign)))
    hit = {i for i in targets if NETWORK.search(texts[i])}
    print("network word: caught", share(len(hit), len(targets)), "benign",
          share(sum(bool(NETWORK.search(texts[i])) for i in benign), len(benign)))
    print("caught without a network word", len(caught - hit), "| network word but not caught", len(hit - caught))
    rule = {int(line.split()[0]) for line in open(args.rule) if line.split()[1] == "1"}
    known, alarms = rule & set(targets), {d["number"] for d in details["alarms"]["scripts"]}
    print("the scanner's own rule (--mode new): caught", share(len(known), len(targets)), "benign",
          share(len(rule & set(benign)), len(benign)))
    print("caught by both", len(known & caught), "| only the model", len(caught - known), "| only the rule",
          len(known - caught), "| benign flagged by both", len(rule & alarms), "| by either", len((rule & set(benign)) | alarms))
    print("all counted malware scripts: rule", share(len(rule & set(malware)), len(malware)))

    if args.show:
        print("== missed by the count model")
        for i in [i for i in targets if i not in caught][:12]:
            print("  ", harmless(texts[i]))
        print("== caught, every 12th")
        for i in sorted(caught)[::12]:
            print("   %.2f" % near[i], harmless(texts[i]))
    print("== benign scripts flagged")
    for d in details["alarms"]["scripts"]:
        window = texts[d["number"]][d["at"]:d["at"] + d["window"]]
        print("  ", d["package"], "%.2f (T %.2f)" % (d["score"], d["threshold"]), harmless(window))
    with open(os.path.join(args.results, "benign_scripts.csv"), "w", newline="") as f:
        out = csv.writer(f)
        out.writerow(["package", "published", "part", "starts_local_file_only"])
        out.writerows([p["folder"], p["date"], p["part"], p["trivial_script"]]
                      for p in packages if p["side"] == "benign_scripts")

    vocab = open(os.path.join(args.data, "js.vocab")).read().split("\n")
    starts = [line.split() for line in open(os.path.join(args.data, "js.files"))]
    paths = [line.rstrip("\n").split("\t")[1] for line in open(os.path.join(args.data, "js.list"))]
    with open(os.path.join(args.data, "js.symbols"), "rb") as symbols:
        for kind in ("alarms", "caught"):
            tool = [len(OBFUSCATED.findall(open(paths[d["file"]], "rb").read())) >= 20 for d in details[kind]["js"]]
            print("== JavaScript", kind, "| best window in javascript-obfuscator output:", share(sum(tool), len(tool)))
            for d, hidden in zip(details[kind]["js"], tool):
                symbols.seek(2 * (int(starts[d["file"]][1]) + d["at"] + 100))
                raw = symbols.read(2 * 22)
                words = " ".join(vocab[int.from_bytes(raw[k:k + 2], "little")] for k in range(0, len(raw), 2))
                print("   %s %.2f (T %.2f) file %d bytes, %s tokens, obfuscated %d: %s" % (
                    d["package"][:38], d["score"], d["threshold"], os.path.getsize(paths[d["file"]]),
                    starts[d["file"]][2], hidden, words[:90]))


if __name__ == "__main__":
    main()
