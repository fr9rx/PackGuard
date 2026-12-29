import argparse
import json
import os
import re
import subprocess
import time


def light(program, *args):
    """Runs packguard light and returns what it said."""
    done = subprocess.run([program, "light", *args], capture_output=True, text=True)
    if done.returncode != 0:
        raise SystemExit("light %s failed: %s" % (" ".join(args), done.stderr[-500:]))
    return done.stderr


def pieces(text, side):
    """Returns how many pieces of code and packages a run of light counted for one side."""
    found = re.search(r"%s: code: (\d+) pieces of (\d+) packages" % side, text)
    return int(found[1]), int(found[2])


def main():
    """
    ratio.py <packguard> --malware <folder>... --harmless <folder>... --check <malware folder> <harmless folder>
    --work <folder>: trains the malware file and the harmless file alone on every folder given, smallest first, and
    measures every pair on packages that none of them counted. Prints how much malware each pair catches at the same share
    of false alarms, with the ratio of harmless to malware code. That shows which ratio catches the most, and whether it
    stays the same when both sides grow. Everything is also written to ratio.json in the work folder.
    """
    parser = argparse.ArgumentParser()
    parser.add_argument("program")
    parser.add_argument("--malware", nargs="+", required=True)
    parser.add_argument("--harmless", nargs="+", required=True)
    parser.add_argument("--check", nargs=2, required=True)
    parser.add_argument("--work", required=True)
    parser.add_argument("--view", default="ast")
    parser.add_argument("--threads", default="2")
    given = parser.parse_args()
    program = os.path.abspath(given.program)
    os.makedirs(given.work, exist_ok=True)
    made = {}
    for side in ("malware", "harmless"):
        for i, folder in enumerate(getattr(given, side)):
            path = os.path.join(given.work, "%s_%d.model" % (side, i))
            start = time.time()
            text = light(program, "--side", side, "--view", given.view, "-j", given.threads, "-o", path, folder)
            made[side, i] = (path, *pieces(text, side))
            print("%s %d: %d pieces of %d packages, %.0f s" % (side, i, *made[side, i][1:], time.time() - start), flush=True)
    rows = []
    for m in range(len(given.malware)):
        for h in range(len(given.harmless)):
            (bad, bad_pieces, bad_packages), (good, good_pieces, good_packages) = made["malware", m], made["harmless", h]
            text = light(program, "--limits", "--model", bad, "--model", good, "-j", given.threads, "-B", given.check[1],
                         "-o", os.path.join(given.work, "pair_%d_%d.model" % (m, h)), given.check[0])
            levels = {float(a): (int(b), int(c), int(d), int(e)) for a, b, c, d, e in re.findall(
                r"limits for ([\d.]+)%[^:]*: (\d+) of (\d+) malware packages caught, (\d+) of (\d+) harmless", text)}
            rows.append({"malware": m, "harmless": h, "malware_pieces": bad_pieces, "harmless_pieces": good_pieces,
                         "malware_packages": bad_packages, "harmless_packages": good_packages, "levels": levels})
            caught = ", ".join("%g%%: %.1f%%" % (a, 100 * v[0] / v[1]) for a, v in sorted(levels.items()))
            print("malware %d with harmless %d, %.2f harmless pieces per malware piece: caught at %s" % (
                m, h, good_pieces / bad_pieces, caught), flush=True)
    with open(os.path.join(given.work, "ratio.json"), "w") as f:
        json.dump(rows, f, indent=1)


if __name__ == "__main__":
    main()
