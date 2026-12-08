import argparse
import csv
import json
import os
import sys

CAUSES = {
    1: "Shared template or generated boilerplate",
    2: "Accidental match",
    3: "Short chunk (under 256 B)",
    4: "Minified or bundler-generated code",
    5: "Benign label may be wrong",
    6: "New reference added at 125%",
    7: "Library code copied into a malware reference",
}
RUNS = ("p100", "p125")
EXPECT = {"p100": 69, "p125": 92}
TOTAL = 600


def read_csv(path):
    """Returns the rows of a CSV file as a list of dicts."""
    with open(path, encoding="utf-8", newline="") as f:
        return list(csv.DictReader(f))


def pct(n, d):
    """Returns n/d as a percentage string with one decimal."""
    return "%.1f%%" % (100.0 * n / d) if d else "-"


def md_escape(text):
    """Returns text safe for a Markdown table cell."""
    return str(text).replace("|", "\\|").replace("\n", " ")


def check(signals, hand):
    """Checks that the hand causes cover exactly the flagged packages, that the run totals reproduce
    the step 6 result and that every cause is known. Returns a list of error strings."""
    errors = []
    sig = {r["package"] for r in signals}
    got = {r["package"] for r in hand}
    if len(hand) != len(got):
        errors.append("duplicate package rows in hand_causes.csv")
    for p in sorted(sig - got):
        errors.append("no hand cause for " + p)
    for p in sorted(got - sig):
        errors.append("hand cause for a package that is not flagged: " + p)
    for run in RUNS:
        n = sum(1 for r in signals if run in r["runs"].split("+"))
        if n != EXPECT[run]:
            errors.append("%s has %d flagged packages, expected %d" % (run, n, EXPECT[run]))
    for r in hand:
        if int(r["cause"]) not in CAUSES:
            errors.append("unknown cause %s for %s" % (r["cause"], r["package"]))
        if r["secondary"] and int(r["secondary"]) not in CAUSES:
            errors.append("unknown secondary cause %s for %s" % (r["secondary"], r["package"]))
        if (int(r["cause"]) == 6) != (r["package"] in {s["package"] for s in signals if s["runs"] == "p125"}):
            errors.append("cause 6 must be used exactly for the packages flagged only at 125%: " + r["package"])
    by_sig = {s["package"]: s for s in signals}
    for r in hand:
        s = by_sig.get(r["package"])
        if s is None:
            continue
        first = s["first_run"]
        cause = int(r["cause"])
        short_only = s["norm_short_only_" + first] == "True"
        if cause == 3 and int(s["max_length"]) >= 256:
            errors.append("cause 3 but a flagging chunk is 256 bytes or more: " + r["package"])
        if cause != 6 and short_only and cause != 3:
            errors.append("flagged only by short normalised chunks but not cause 3: " + r["package"])
        if cause == 6 and short_only and r["secondary"] != "3":
            errors.append("flagged only by short normalised chunks but likely kind is not 3: " + r["package"])
    return errors


def main():
    """Merges the triage signals, the hand-checked causes and the label check into the per-package
    and per-cause tables, after checking that the counts reproduce 69/600 and 92/600 and add up."""
    ap = argparse.ArgumentParser()
    ap.add_argument("--results", default=os.path.join(os.path.dirname(__file__), "..", "results"))
    args = ap.parse_args()
    res = os.path.abspath(args.results)
    signals = read_csv(os.path.join(res, "triage_signals.csv"))
    hand = read_csv(os.path.join(res, "hand_causes.csv"))
    with open(os.path.join(res, "label_check.json"), encoding="utf-8") as f:
        labels = json.load(f)
    errors = check(signals, hand)
    if errors:
        sys.exit("\n".join(errors))

    by_pkg = {r["package"]: r for r in hand}
    rows = []
    for s in signals:
        h = by_pkg[s["package"]]
        lab = labels.get(s["package"], {})
        cause = int(h["cause"])
        rows.append({
            "package": s["package"],
            "runs": s["runs"],
            "cause": cause,
            "cause_name": CAUSES[cause],
            "secondary": h["secondary"],
            "script_cause": s["proposed_cause"],
            "changed_by_hand": int(s["proposed_cause"]) != cause,
            "lowest_ncd_file": s["best_file"],
            "lowest_ncd_view": s["best_view"],
            "lowest_ncd": s["best_ncd"],
            "lowest_ncd_benign": s["best_benign_ncd"],
            "lowest_ncd_match": s["best_match"],
            "ref_packages": s["refs"],
            "flag_chunks_p100": s["chunks_p100"],
            "flag_chunks_p125": s["chunks_p125"],
            "short_norm_only_p100": s["norm_short_only_p100"],
            "short_norm_only_p125": s["norm_short_only_p125"],
            "monthly_downloads": lab.get("monthly_downloads", ""),
            "osv_malicious": " ".join(lab.get("osv_malicious", [])),
            "security_holding": lab.get("security_holding", ""),
            "note": h["note"],
        })

    with open(os.path.join(res, "per_package.csv"), "w", encoding="utf-8", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)

    counts = {run: {c: 0 for c in CAUSES} for run in RUNS}
    for r in rows:
        for run in r["runs"].split("+"):
            counts[run][r["cause"]] += 1
    for run in RUNS:
        if sum(counts[run].values()) != EXPECT[run]:
            sys.exit("cause counts for %s add up to %d, not %d" % (run, sum(counts[run].values()), EXPECT[run]))
    secondary_6 = {c: 0 for c in CAUSES}
    for r in rows:
        if r["cause"] == 6 and r["secondary"]:
            secondary_6[int(r["secondary"])] += 1
    short_only = {run: sum(1 for r in rows if run in r["runs"].split("+") and r["short_norm_only_" + run] == "True")
                  for run in RUNS}
    changed = [r for r in rows if r["changed_by_hand"]]
    flagged_malicious = [r for r in rows if r["osv_malicious"] or r["security_holding"] is True]

    out = []
    out.append("## False alarms by cause\n")
    out.append("Main cause per flagged benign package (600 held-out benign packages, `--mode known -B`).\n")
    out.append("| # | Cause | 100% refs | % of 69 | 125% refs | % of 92 |")
    out.append("|---|---|---:|---:|---:|---:|")
    for c, name in CAUSES.items():
        out.append("| %d | %s | %d | %s | %d | %s |" % (
            c, name, counts["p100"][c], pct(counts["p100"][c], EXPECT["p100"]),
            counts["p125"][c], pct(counts["p125"][c], EXPECT["p125"])))
    out.append("| | **Total** | **%d** (%s of 600) | | **%d** (%s of 600) | |\n" % (
        EXPECT["p100"], pct(EXPECT["p100"], TOTAL), EXPECT["p125"], pct(EXPECT["p125"], TOTAL)))
    out.append("## Likely kind of the %d packages flagged only at 125%%\n" % sum(secondary_6.values()))
    out.append("Judged from the benign side only: the malware text they matched is no longer on disk.\n")
    out.append("| Likely kind | Packages |")
    out.append("|---|---:|")
    for c, n in secondary_6.items():
        if n:
            out.append("| %d %s | %d |" % (c, CAUSES[c], n))
    out.append("")
    out.append("## Packages flagged only by normalised chunks under 256 bytes\n")
    out.append("| Run | Packages | % of flagged |")
    out.append("|---|---:|---:|")
    for run in RUNS:
        out.append("| %s | %d | %s |" % (run, short_only[run], pct(short_only[run], EXPECT[run])))
    out.append("")
    out.append("## Checks\n")
    out.append("- Totals reproduced from the reports: 69/600 (100%) and 92/600 (125%).")
    out.append("- Cause counts add up to both totals.")
    out.append("- Script cause changed by hand for %d of %d packages." % (len(changed), len(rows)))
    out.append("- Benign packages with an OSV `MAL-` advisory or an npm security holding version: %d." % len(flagged_malicious))
    with open(os.path.join(res, "cause_counts.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(out) + "\n")

    table = ["| Package | Runs | Cause | Also | Script | Lowest-NCD flagging chunk | View | NCD | Benign NCD | Its malware match | Note |",
             "|---|---|---:|---:|---:|---|---|---:|---:|---|---|"]
    for r in sorted(rows, key=lambda r: (r["cause"], r["package"])):
        table.append("| %s |" % " | ".join(md_escape(x) for x in (
            r["package"], r["runs"], r["cause"], r["secondary"], r["script_cause"], r["lowest_ncd_file"],
            r["lowest_ncd_view"], r["lowest_ncd"], r["lowest_ncd_benign"], r["lowest_ncd_match"], r["note"])))
    with open(os.path.join(res, "per_package.md"), "w", encoding="utf-8") as f:
        f.write("## Flagged benign packages\n\nCauses: " + "; ".join(
            "%d %s" % (c, n) for c, n in CAUSES.items()) + ". \"Also\" is a second cause that also applies, "
            "from another flagging chunk or the same one (for packages flagged only at 125%, the likely kind "
            "judged from the benign side). The 125% count of a package flagged in both runs uses its 100% cause. "
            "\"Script\" is the cause the triage script proposed. The chunk columns show the flagging chunk "
            "with the lowest NCD in the first run that flagged the package; when the cause was decided by "
            "another chunk (the lowest-NCD chunk of 256 bytes or more), the note names it.\n\n"
            + "\n".join(table) + "\n")

    for run in RUNS:
        print(run, {c: n for c, n in counts[run].items() if n}, "sum", sum(counts[run].values()))
    print("short normalised only:", short_only)
    print("secondary kinds of the 125%-only packages:", {c: n for c, n in secondary_6.items() if n})
    print("changed by hand:", len(changed), "| OSV or security holding:", len(flagged_malicious))


if __name__ == "__main__":
    main()
