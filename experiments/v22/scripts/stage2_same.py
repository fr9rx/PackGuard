import argparse
import glob
import json
import os
import random
import subprocess
import sys
from pathlib import Path


def main():
    """
    Checks whether Stage 2 says the same about a package when it reads the files themselves, as stage2_all.py does, and when it
    reads the code in a light mode report (packguard scan --all-code): the chunks of the report as they are, and as the app
    does it (frontend/stage2/bridge.py), put together to whole files again and only the first part of a large package. Takes
    random packages out of the answers of stage2_all.py and prints for each side how many are flagged in each of the three ways,
    and of how many the app reads only a part. Without --chunks the way of the chunks, which needs much memory, is left out.
    """
    parser = argparse.ArgumentParser()
    parser.add_argument("code", help="the folder that holds stage2_filter.py")
    parser.add_argument("model")
    parser.add_argument("answers", help="folder with answers_*.jsonl")
    parser.add_argument("packguard")
    parser.add_argument("malware_file")
    parser.add_argument("harmless_file")
    parser.add_argument("--malware", type=int, default=150)
    parser.add_argument("--harmless", type=int, default=450)
    parser.add_argument("--part", default="0/1", help="which part of the packages, as number/of how many")
    parser.add_argument("--chunks", action="store_true", help="also read the chunks of the report as they are")
    args = parser.parse_args()
    sys.path[:0] = [str(Path(__file__).resolve().parents[3] / "frontend" / "stage2"), args.code]
    from bridge import read_first, score, whole_files
    from stage2_filter import PackGuardStage2Model
    before = {}
    for path in glob.glob(os.path.join(args.answers, "answers_*.jsonl")):
        with open(path, encoding="utf-8") as f:
            before.update((row["path"], row) for row in map(json.loads, (line for line in f if line.endswith("\n"))) if "prob" in row)
    part, parts = map(int, args.part.split("/"))
    chosen = []
    for side, count in (("M", args.malware), ("H", args.harmless)):
        chosen += random.Random(22).sample(sorted(p for p, row in before.items() if row["side"] == side), count)
    scan = subprocess.Popen([args.packguard, "scan", "--mode", "light", "--model", args.malware_file, "--model", args.harmless_file,
                             "--all-code", "--jobs", "-j", "1"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, encoding="utf-8")
    model = PackGuardStage2Model(model_dir=Path(args.model), threads=1)
    ways = ("files", "chunks", "app") if args.chunks else ("files", "app")
    counts = {side: dict.fromkeys(("packages", "no code", "in part", *ways, *(way + " differ" for way in ways[1:])), 0) for side in "MH"}
    for path in chosen[part::parts]:
        scan.stdin.write(path + "\n")
        scan.stdin.flush()
        row = {}
        while row.get("event") not in ("report", "failed"):
            row = json.loads(scan.stdout.readline())
        own = counts[before[path]["side"]]
        own["packages"] += 1
        if row["event"] == "failed" or not row["report"]["chunks"]:
            own["no code"] += 1
            continue
        report, is_part = read_first(whole_files(row["report"]))
        own["in part"] += is_part
        flagged = {"files": before[path]["flagged"], "app": score(model, report)[1]}
        if args.chunks:
            flagged["chunks"] = score(model, row["report"])[1]
        del row, report
        for way in ways:
            own[way] += flagged[way]
        for way in ways[1:]:
            own[way + " differ"] += flagged[way] != flagged["files"]
        print(json.dumps(counts), flush=True)
    scan.stdin.close()
    scan.wait()


if __name__ == "__main__":
    main()
