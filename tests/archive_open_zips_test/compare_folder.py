import argparse
import io
import json
import random
import re
import subprocess
import sys
import tarfile
import time
import zipfile
from concurrent.futures import ProcessPoolExecutor, ThreadPoolExecutor
from pathlib import Path

SECONDS = re.compile(rb'"seconds": [0-9.]+')


def unpack(job):
    path, folder = job
    with zipfile.ZipFile(path) as source:
        source.extractall(folder, pwd=b"infected")


def pack(folder, target):
    with tarfile.open(target, "w:gz", compresslevel=1) as tar:
        for path in sorted(folder.rglob("*"), reverse=True):
            if path.is_file():
                data = path.read_bytes()
                info = tarfile.TarInfo("package/" + path.relative_to(folder).as_posix())
                info.size = len(data)
                tar.addfile(info, io.BytesIO(data))


def scan(exe, options, refs, targets, out):
    out.mkdir(parents=True, exist_ok=True)
    start = time.time()
    done = subprocess.run([exe, *options, *refs[0], "-d", str(out), *refs[1], *map(str, targets)], capture_output=True)
    if done.returncode != 0:
        raise SystemExit(f"{out.name} failed: {done.stderr.decode('utf-8', 'replace')[-600:]}")
    reports = {path.name: SECONDS.sub(b'"seconds": 0', path.read_bytes()) for path in out.glob("*.json")}
    return reports, time.time() - start


def scan_jobs(exe, options, refs, targets):
    start = time.time()
    done = subprocess.run([exe, *options, *refs[0], "--jobs", *refs[1]], input="\n".join(map(str, targets)).encode(),
                          capture_output=True)
    events = [json.loads(line) for line in done.stdout.splitlines()]
    reports = [event for event in events if event["event"] == "report"]
    if [event["path"] for event in reports] != list(map(str, targets)):
        raise SystemExit(f"--jobs answered for other packages: {done.stderr.decode('utf-8', 'replace')[-600:]}")
    names = [Path(event["path"]).name.removesuffix(".tgz") + ".json" for event in reports]
    return {name: {**event["report"], "seconds": 0} for name, event in zip(names, reports)}, time.time() - start


def main():
    parser = argparse.ArgumentParser(description="Compare scans with references from zips and from folders")
    parser.add_argument("exe")
    parser.add_argument("work", type=Path, help="folder for the unpacked references and the reports")
    parser.add_argument("--malware", nargs="+", required=True, help="zips used as malware references")
    parser.add_argument("--benign", nargs="+", required=True, help="zips used as benign references")
    parser.add_argument("--targets", nargs="+", default=[], help="zips the scanned packages are drawn from")
    parser.add_argument("--malware-folder", type=Path, help="the malware references already unpacked")
    parser.add_argument("--benign-folder", type=Path, help="the benign references already unpacked")
    parser.add_argument("--target-folder", type=Path, nargs="+", help="folders the packages are drawn from evenly")
    parser.add_argument("--at-once", type=int, default=2, help="how many scans run at the same time")
    parser.add_argument("--count", type=int, default=60)
    parser.add_argument("--old", help="a scanner from before the zip options, to compare folder scans with")
    parser.add_argument("--threads", default="4")
    parser.add_argument("--options", action="append", help="one set of scan options; repeatable")
    args = parser.parse_args()
    args.exe = str(Path(args.exe).resolve())
    args.old = str(Path(args.old).resolve()) if args.old else None

    args.work.mkdir(parents=True, exist_ok=True)
    malware = args.malware_folder or args.work / "malware"
    benign = args.benign_folder or args.work / "benign"
    sets = {"targets": args.targets}
    if args.malware_folder is None:
        sets["malware"] = args.malware
    if args.benign_folder is None:
        sets["benign"] = args.benign
    missing =[(path, args.work / name) for name, paths in sets.items() for path in paths
               if not (args.work / f"{name}.done").exists()]
    with ProcessPoolExecutor() as pool:
        list(pool.map(unpack, missing))
    for name in sets:
        (args.work / f"{name}.done").touch()
    sources = args.target_folder or [args.work / "targets"]
    folders = []
    for number, source in enumerate(sources):
        share = args.count // len(sources) + (number < args.count % len(sources))
        found = sorted(path for path in source.iterdir() if path.is_dir())
        folders += sorted(random.Random(1).sample(found, share))
    packed = args.work / "tgz"
    packed.mkdir(exist_ok=True)
    tgz = [packed / f"{folder.name}.tgz" for folder in folders]
    with ThreadPoolExecutor(8) as pool:
        list(pool.map(pack, folders, tgz))

    by_folder = (["-B", str(benign)], [str(malware)])
    by_zip = ([part for path in args.malware for part in ("--ref-zip", path)]
              + [part for path in args.benign for part in ("--benign-zip", path)], [])
    failed = 0
    for number, text in enumerate(args.options or ["--mode known", "--mode known -a 0.45 -k 5"]):
        options = [*text.split(), "-j", args.threads]
        out = args.work / f"reports{number}"
        with ThreadPoolExecutor(args.at_once) as pool:
            runs = {
                "folder": pool.submit(scan, args.exe, options, by_folder, folders, out / "folder"),
                "zips": pool.submit(scan, args.exe, options, by_zip, folders, out / "zips"),
                "zips, .tgz packages": pool.submit(scan, args.exe, options, by_zip, tgz, out / "tgz"),
            }
            if args.old:
                runs["old scanner, folder"] = pool.submit(scan, args.old, options, by_folder, folders, out / "old")
            jobs = pool.submit(scan_jobs, args.exe, options, by_zip, tgz)
            results = {name: run.result() for name, run in runs.items()}
            jobs = jobs.result()
        want = results["folder"][0]
        flagged = sum(b'\n  "flagged": true' in report for report in want.values())
        print(f"{text}: {len(want)} packages, {flagged} flagged")
        for name, (reports, seconds) in results.items():
            same = sum(reports.get(key) == report for key, report in want.items())
            failed += same != args.count or len(reports) != args.count
            print(f"  {name}: {same} of {args.count} byte-identical apart from seconds, {seconds:.1f} s")
        parsed = {key: {**json.loads(report), "seconds": 0} for key, report in want.items()}
        same = sum(jobs[0].get(key) == report for key, report in parsed.items())
        failed += same != args.count
        print(f"  --jobs, zips, .tgz packages: {same} of {args.count} equal, {jobs[1]:.1f} s")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
