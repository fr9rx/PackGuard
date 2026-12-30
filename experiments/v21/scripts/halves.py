import argparse
import collections
import json
import os
import random
import shutil
import subprocess
import time

CHECKS = {"code": "count_flagged", "words": "word_points", "commands": "script_model", "started code": "started_code"}


def flagged_by(report):
    """Returns the names of the checks that flag the package of a light report."""
    return [name for name, key in CHECKS.items() if (report.get(key) if key == "count_flagged" else (report.get(key) or {}).get("flagged"))]


def main():
    """
    halves.py <packguard> <malware.model> <harmless.model> <malware folder> <harmless folder> --work <folder>: how well light
    mode does on packages that had no part in anything. The packages are split into two random halves. The limits are measured
    with packguard light --limits on one half, and the other half is scanned with them, then the other way round. Prints how
    many packages are flagged at every level asked for and by which checks, and writes the names to halves.json.
    """
    parser = argparse.ArgumentParser()
    parser.add_argument("program")
    parser.add_argument("malware_model")
    parser.add_argument("harmless_model")
    parser.add_argument("malware")
    parser.add_argument("harmless")
    parser.add_argument("--work", required=True)
    parser.add_argument("--at", nargs="+", default=["1", "2"])
    parser.add_argument("--threads", default="2")
    given = parser.parse_args()
    program, chance = os.path.abspath(given.program), random.Random(21)
    shutil.rmtree(given.work, ignore_errors=True)
    folders = {}
    for side, folder in (("malware", given.malware), ("harmless", given.harmless)):
        names = sorted(os.listdir(folder))
        chance.shuffle(names)
        for half in (0, 1):
            folders[side, half] = os.path.join(given.work, side, str(half))
            os.makedirs(folders[side, half])
            for name in names[half::2]:
                os.symlink(os.path.realpath(os.path.join(folder, name)), os.path.join(folders[side, half], name))
    flagged, seen, failed = collections.defaultdict(dict), collections.Counter(), 0
    for half in (0, 1):
        model, start = os.path.join(given.work, "limits_%d.model" % half), time.time()
        done = subprocess.run([program, "light", "--limits", "--model", given.malware_model, "--model", given.harmless_model,
                               "-j", given.threads, "-o", model, "-B", folders["harmless", half], folders["malware", half]],
                              capture_output=True, text=True)
        if done.returncode != 0:
            raise SystemExit(done.stderr[-800:])
        print("half %d: limits in %.0f s" % (half, time.time() - start))
        print("\n".join(line[11:] for line in done.stderr.splitlines() if "limit" in line and "written" not in line), flush=True)
        for level in given.at:
            start = time.time()
            for side in ("malware", "harmless"):
                listed = os.path.join(given.work, "paths.txt")
                with open(listed, "w") as f:
                    f.writelines(os.path.join(folders[side, 1 - half], name) + "\n" for name in sorted(os.listdir(folders[side, 1 - half])))
                with open(listed) as paths, subprocess.Popen(
                        [program, "scan", "--mode", "light", "--model", model, "--model", given.harmless_model, "--false-alarms", level,
                         "-j", given.threads, "--jobs"], stdin=paths, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as scanner:
                    for line in scanner.stdout:
                        event = json.loads(line)
                        if event["event"] == "failed":
                            failed += 1
                        elif event["event"] == "report":
                            seen[side, level] += 1
                            if event["report"]["flagged"]:
                                flagged[side, level][os.path.basename(event["path"])] = flagged_by(event["report"])
            print("half %d scanned at %s%% in %.0f s" % (1 - half, level, time.time() - start), flush=True)
    for level in given.at:
        for side in ("malware", "harmless"):
            found, total = flagged[side, level], seen[side, level]
            by = collections.Counter(name for names in found.values() for name in names)
            alone = collections.Counter(names[0] for names in found.values() if len(names) == 1)
            print("at %s%%: %s: %d of %d flagged, %.1f%%; %s" % (level, side, len(found), total, 100 * len(found) / max(1, total), ", ".join(
                "%s %d (alone %d)" % (name, by[name], alone[name]) for name in CHECKS)))
    print("packages that could not be scanned:", failed)
    with open(os.path.join(given.work, "halves.json"), "w") as f:
        json.dump({"%s at %s" % key: value for key, value in flagged.items()}, f, indent=1)


if __name__ == "__main__":
    main()
