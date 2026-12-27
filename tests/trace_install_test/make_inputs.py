import concurrent.futures
import gzip
import io
import os
import shutil
import subprocess
import sys
import tarfile

from cases import CASES, COPIED, PLAIN, TGZ_CASES

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
EXE = os.path.abspath(sys.argv[1]) if len(sys.argv) > 1 else os.path.join(REPO, "build", "packguard.exe")
OFF, ON = ["--trace", "0", "--script-model", "0"], ["--trace", "1", "--script-model", "0"]
MODEL, BOTH = ["--trace", "0", "--script-model", "1"], ["--trace", "1", "--script-model", "1"]
RUNS = {"folder_off": ("folders", OFF), "folder_on": ("folders", ON), "tgz_off": ("tgz", OFF), "tgz_on": ("tgz", ON),
        "folder_on_j1": ("folders", ON + ["-j", "1"]), "folder_model": ("folders", MODEL), "tgz_model": ("tgz", MODEL),
        "folder_both": ("folders", BOTH), "tgz_both": ("tgz", BOTH)}


def write(path, text):
    """Writes text, which holds only characters below 256, to path byte by byte."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f:
        f.write(text.encode("latin-1"))


def write_tgz(path, files):
    """Writes files as an npm package file, the same bytes every time."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "wb") as f, gzip.GzipFile("", "wb", 6, f, 0) as packed, \
            tarfile.open(fileobj=packed, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name, text in files.items():
            info = tarfile.TarInfo("package/" + name)
            info.size = len(text)
            tar.addfile(info, io.BytesIO(text.encode("latin-1")))


def scan(name):
    """Scans every package of one run into reports/<name>."""
    kind, args = RUNS[name]
    out = os.path.join(HERE, "reports", name)
    os.makedirs(out)
    ending, cases = (".tgz", [*CASES, *TGZ_CASES]) if kind == "tgz" else ("", CASES)
    packages = [os.path.join(HERE, kind, case + "@1.0.0" + ending) for case in cases]
    p = subprocess.run([EXE, "--mode", "known", "-j", "2"] + args + ["-B", os.path.join(HERE, "benign"), "-d", out,
                        os.path.join(HERE, "refs")] + packages, capture_output=True, text=True, errors="replace")
    if p.returncode != 0:
        raise SystemExit(name + " failed:\n" + p.stderr[-3000:])


def main():
    """
    Writes every case as a folder and as a .tgz, and scans both with and without tracing. The files of TGZ_CASES differ
    only in the case of letters, which a folder on Windows cannot hold, so those are packed only.
    """
    for folder in ("refs", "benign", "folders", "tgz", "reports"):
        shutil.rmtree(os.path.join(HERE, folder), ignore_errors=True)
    write(os.path.join(HERE, "refs", "evil@1.0.0", "index.js"), COPIED)
    write(os.path.join(HERE, "benign", "fine@1.0.0", "index.js"), PLAIN)
    for case, (files, _) in CASES.items():
        for name, text in files.items():
            write(os.path.join(HERE, "folders", case + "@1.0.0", *name.split("/")), text)
        write_tgz(os.path.join(HERE, "tgz", case + "@1.0.0.tgz"), files)
    for case, (files, _) in TGZ_CASES.items():
        write_tgz(os.path.join(HERE, "tgz", case + "@1.0.0.tgz"), files)
    with concurrent.futures.ThreadPoolExecutor(3) as pool:
        list(pool.map(scan, RUNS))
    print("scanned", len(CASES) + len(TGZ_CASES), "packages in", len(RUNS), "runs")


if __name__ == "__main__":
    main()
