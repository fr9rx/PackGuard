import argparse
import itertools
import os

from scan_table import read_list, read_reports


def main():
    """
    Prints how many of the packages that a scan did not flag keep the company of known malware, for each kind of company, from
    the output of company.py --later and that of scans: <list name>=<scan output>=<list> for every set.
    """
    parser = argparse.ArgumentParser()
    parser.add_argument("company")
    parser.add_argument("sets", nargs="+")
    args = parser.parse_args()
    hits = {}
    with open(args.company, encoding="utf-8") as f:
        for line in f:
            if line.startswith("\t"):
                _, name, side, kind, *packages = line.rstrip("\n").split("\t")
                hits[name, side, kind] = set(packages)
    kinds = sorted({kind for _, _, kind in hits})
    for entry in args.sets:
        name, scan, listing = entry.split("=")
        reports, _ = read_reports(scan)
        for side in "MH":
            unflagged = {os.path.basename(p) for p, s in read_list(listing).items()
                         if s == side and p in reports and not reports[p].get("flagged")}
            if not unflagged:
                continue
            print("%s %s: %d not flagged today" % (name, side, len(unflagged)))
            for size in (1, 2, len(kinds)):
                for some in itertools.combinations(kinds, size):
                    print("   %-28s %4d more" % (" ".join(some), len(set().union(*(hits.get((name, side, k), set())
                                                                                   for k in some)) & unflagged)))


if __name__ == "__main__":
    main()
