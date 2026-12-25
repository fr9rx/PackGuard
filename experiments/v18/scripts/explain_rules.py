import argparse
import json
import math

SHOWN = 20


def evidence(m, b, total_m, total_b):
    """
    Returns how clearly a rule points to one side: the log-likelihood ratio in
    bits of its counts against equal rates on both sides, negative when benign
    code holds it more often than malware.
    """
    expected_m = (m + b) * total_m / (total_m + total_b)
    bits = sum(2 * n * math.log2(n / e) for n, e in ((m, expected_m), (b, m + b - expected_m)) if n)
    return bits if m > expected_m else -bits


def main():
    """Writes the most frequent rules and those that point most clearly to malware and to benign code."""
    ap = argparse.ArgumentParser()
    ap.add_argument("--rules", required=True, help="the .rules file of grammar_score")
    ap.add_argument("--texts", required=True, help="the output of print_rules")
    ap.add_argument("--out", required=True)
    args = ap.parse_args()
    rows = []
    texts = open(args.texts, encoding="utf-8").read().splitlines()
    for k, (line, text) in enumerate(zip(open(args.rules), texts, strict=True)):
        _, _, count, groups, m, b = map(int, line.split())
        tokens, shape = text.split("\t", 1)
        rows.append({"rule": k, "shape": shape, "tokens": int(tokens), "joined": count, "groups": groups,
                     "malware": m, "benign": b})
    total_m, total_b = sum(r["malware"] for r in rows), sum(r["benign"] for r in rows)
    for r in rows:
        r["evidence_bits"] = round(evidence(r["malware"], r["benign"], total_m, total_b))
    by_evidence = sorted(rows, key=lambda r: r["evidence_bits"])
    lengths = sorted(r["tokens"] for r in rows)
    result = {"rules": len(rows), "median_tokens": lengths[len(rows) // 2], "longest_tokens": lengths[-1],
              "most_frequent": sorted(rows, key=lambda r: -r["joined"])[:SHOWN],
              "towards_malware": by_evidence[::-1][:SHOWN], "towards_benign": by_evidence[:SHOWN]}
    with open(args.out, "w", encoding="utf-8") as f:
        json.dump(result, f, indent=1, ensure_ascii=False)
    for name in ("most_frequent", "towards_malware", "towards_benign"):
        print("==", name)
        for r in result[name]:
            print("  %-60s %4d tokens, joined %7d in %5d groups, malware %6d, benign %6d" % (
                r["shape"][:60], r["tokens"], r["joined"], r["groups"], r["malware"], r["benign"]))


if __name__ == "__main__":
    main()
