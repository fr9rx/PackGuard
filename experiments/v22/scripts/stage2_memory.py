import argparse
import json
import subprocess
import sys
import threading
import time
from pathlib import Path


def peak(pid):
    """Returns the most memory a process has used so far, in MiB."""
    with open("/proc/%d/status" % pid) as f:
        return next(int(line.split()[1]) // 1024 for line in f if line.startswith("VmHWM"))


def main():
    """
    Puts packages to Stage 2 as the app does, through frontend/stage2/bridge.py with a light mode report that holds all code, and
    prints for each one the size of the report, the seconds, the answer and the most memory Stage 2 has used up to then. Give the
    small ones first, because that number never falls. Linux only.
    """
    parser = argparse.ArgumentParser()
    parser.add_argument("app", help="folder with bridge.py and the files of Stage 2")
    parser.add_argument("model")
    parser.add_argument("packguard")
    parser.add_argument("malware_file")
    parser.add_argument("harmless_file")
    parser.add_argument("packages", nargs="+")
    args = parser.parse_args()
    scan = subprocess.Popen([args.packguard, "scan", "--mode", "light", "--model", args.malware_file, "--model", args.harmless_file,
                             "--all-code", "--jobs", "-j", "1"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    bridge = subprocess.Popen([sys.executable, "-I", "-B", str(Path(args.app) / "bridge.py"), "--model-dir", args.model],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
    print("ready:", bridge.stdout.readline().decode().strip(), peak(bridge.pid), "MiB", flush=True)
    for number, path in enumerate(args.packages, 1):
        scan.stdin.write(path.encode() + b"\n")
        scan.stdin.flush()
        row = {}
        while row.get("event") not in ("report", "failed"):
            line = scan.stdout.readline()
            row = json.loads(line)
        if row["event"] == "failed":
            print("package %d could not be read" % number, flush=True)
            continue
        code = sum(len(chunk["text"]) for chunk in row["report"]["chunks"])
        request = b'{"id":%d,"report":%s}\n' % (number, json.dumps(row["report"]).encode())
        del row
        began = time.monotonic()
        threading.Thread(target=lambda: (bridge.stdin.write(request), bridge.stdin.flush())).start()
        answer = bridge.stdout.readline().decode().strip()
        print("package %d: %.1f MB of report, %.1f MB of code in it, %.1f s, at most %s MiB, %s" %
              (number, len(request) / 1e6, code / 1e6, time.monotonic() - began, peak(bridge.pid) if answer else "?", answer[:120] or "Stage 2 ended"), flush=True)
        if not answer:
            break
    scan.stdin.close()
    bridge.stdin.close()


if __name__ == "__main__":
    main()
