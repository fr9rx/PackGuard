import json
import os
import sys


def number(x):
    """Returns x as text, or nothing when there was nothing to judge."""
    return "" if x is None else "%.6g" % x


def main():
    """
    scores.py <output of packguard scan --mode light>... > table: writes one line per package with how far the score of every
    check lies over its limit, the points of its rules, whether a strong rule matches, and whether light mode flags it. The side
    comes from the folder. A field is empty when the check had nothing to judge.
    """
    print("side\tpackage\tcode\twords\tcommands\tstarted\tmaps\tpoints\tstrong\tflagged")
    for path in sys.argv[1:]:
        with open(path, encoding="utf-8") as f:
            for line in f:
                try:
                    x = json.loads(line)
                except ValueError:
                    continue
                if x.get("event") != "report":
                    continue
                r = x["report"]

                def over(part, score="score", limit="threshold"):
                    """Returns how far a score lies over its limit, or None."""
                    p = r if part is None else r.get(part) or {}
                    return None if p.get(score) is None or p.get(limit) is None else p[score] - p[limit]

                words = r.get("word_points") or {}
                rules = r.get("rules") or {}
                print("\t".join(["H" if "/benign/" in x["path"] else "M", os.path.basename(x["path"]),
                                 number(over(None, "count_score", "count_threshold")),
                                 number(over("word_points") if words.get("score") else None), number(over("script_model")),
                                 number(over("started_code")), number(over("behaviour")), str(rules.get("points", 0)),
                                 str(int(any(m["strong"] for m in rules.get("matched", [])))), str(int(r["flagged"]))]))


if __name__ == "__main__":
    main()
