import gzip
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
LAB = os.path.join(REPO, "docs", "stage1-guide", "lab")
WORK = os.path.join(HERE, "made")
FIELDS = ("file", "kind", "start", "text")
failures = []


def check(ok, what):
    """Prints PASS or FAIL with what was checked."""
    print("%s %s" % ("PASS" if ok else "FAIL", what))
    if not ok:
        failures.append(what)


def run(program, *args, text=""):
    """Runs the scanner with text on standard input and returns the finished process."""
    return subprocess.run([program, *args], input=text, capture_output=True, text=True, encoding="utf-8")


def reports(folder):
    """Returns {file name: report} of the reports in folder, without the scan time."""
    out = {}
    for name in sorted(os.listdir(folder)):
        with open(os.path.join(folder, name), encoding="utf-8") as f:
            out[name] = json.load(f)
        out[name].pop("seconds")
    return out


def scan(program, model, paths, name, *options):
    """Scans paths in light mode and returns the reports, written to a folder called name."""
    folder = os.path.join(WORK, name)
    os.makedirs(folder)
    done = run(program, "scan", "--mode", "light", *model, "-d", folder, *options, *paths)
    check(done.returncode == 0, "%s: the scan succeeds" % name)
    return reports(folder)


def pack(files, path):
    """Writes files, {name: bytes}, as an npm package file to path, the same bytes every time."""
    with open(path, "wb") as f, gzip.GzipFile("", "wb", fileobj=f, mtime=0) as z, tarfile.open(fileobj=z, mode="w") as t:
        for name, data in files.items():
            entry = tarfile.TarInfo("package/" + name)
            entry.size = len(data)
            t.addfile(entry, io.BytesIO(data))


def main():
    """check.py [packguard]: scans the lab packages with a model of the lab references. What is made stays in the folder "made"."""
    program = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(REPO, "build", "packguard.exe"))
    shutil.rmtree(WORK, ignore_errors=True)
    os.makedirs(WORK)
    model = ["--model", os.path.join(WORK, "lab-malware.model"), "--model", os.path.join(WORK, "lab-harmless.model")]
    refs, benign = os.path.join(LAB, "refs"), os.path.join(LAB, "benign")
    check(run(program, "light", "-B", benign, "-o", os.path.join(WORK, "lab.model"), refs).returncode == 0,
          "the lab references make a malware file and a harmless file")
    targets = [e.path for e in sorted(os.scandir(os.path.join(LAB, "targets")), key=lambda e: e.name)]
    one = scan(program, model, targets, "one_thread", "-j", "1")
    check(one == scan(program, model, targets, "eight_threads", "-j", "8"), "1 thread and 8 threads write the same reports")

    known = os.path.join(WORK, "known")
    os.makedirs(known)
    run(program, "scan", "--mode", "known", "-B", benign, "-d", known, refs, *targets)
    compared = reports(known)
    flagged = [name for name, r in one.items() if r["flagged"]]
    check(one["copy@1.0.0.json"]["flagged"] and not one["unrelated@1.0.0.json"]["flagged"], "a copy is flagged, unrelated code is not")
    check(all(r["mode"] == "light" and len(r["model"]) == 33 and r["score"] is None for r in one.values()),
          "every report names the mode and both files and has no distance")
    check(all([{k: c[k] for k in FIELDS} for c in compared[n]["chunks"]] == one[n]["chunks"] for n in flagged),
          "the %d flagged packages list the same code as known mode, which stage 2 reads" % len(flagged))
    check(all(one[n]["chunks"] == [] for n in one if n not in flagged), "packages that are not flagged list no code")
    every = scan(program, model, targets, "all_code", "--all-code")
    check(all([{k: c[k] for k in FIELDS} for c in compared[n]["chunks"]] == every[n]["chunks"] for n in every),
          "with --all-code all %d packages list the same code as known mode" % len(every))
    check(all({k: v for k, v in every[n].items() if k != "chunks"} == {k: v for k, v in one[n].items() if k != "chunks"} for n in one),
          "--all-code changes nothing else")
    check(run(program, "scan", "--mode", "known", "--all-code", refs, targets[0]).returncode == 2, "--all-code needs light mode")

    lines = run(program, "scan", "--mode", "light", *model, "--jobs",
                text="".join(p + "\n" for p in targets[:3] + [os.path.join(WORK, "missing")] + targets[3:]))
    events = [json.loads(line) for line in lines.stdout.splitlines()]
    check([e["event"] for e in events] == ["ready"] + 3 * ["report"] + ["failed"] + (len(targets) - 3) * ["report"],
          "--jobs answers every path in order, a missing one with failed")
    found = {os.path.basename(e["path"]) + ".json": e["report"] for e in events if e["event"] == "report"}
    check(all({k: v for k, v in found[n].items() if k != "seconds"} == one[n] for n in one), "--jobs sends the same reports")

    packed = os.path.join(WORK, "copy@1.0.0.tgz")
    folder = os.path.join(LAB, "targets", "copy@1.0.0")
    copied = {}
    for name in sorted(os.listdir(folder)):
        with open(os.path.join(folder, name), "rb") as f:
            copied[name] = f.read()
    pack(copied, packed)
    check(scan(program, model, [packed], "packed")["copy@1.0.0.json"] == one["copy@1.0.0.json"], "a package file is judged like its folder")
    pack({"index.js": b"var a = 1", "node_modules/other/index.js": b"var a = 1"}, os.path.join(WORK, "bundle@1.0.0.tgz"))
    done = run(program, "scan", "--mode", "light", *model, "--jobs", text=os.path.join(WORK, "bundle@1.0.0.tgz") + "\n")
    check([json.loads(line)["event"] for line in done.stdout.splitlines()] == ["ready", "unscanned", "report"],
          "files bundled inside a package are said to be unscanned")
    print("%d failure(s)" % len(failures))
    print("FAILED" if failures else "ALL PASS")
    raise SystemExit(bool(failures))


if __name__ == "__main__":
    main()
