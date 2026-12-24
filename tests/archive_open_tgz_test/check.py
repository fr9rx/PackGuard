import json
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent


def run(lister, path, want):
    done = subprocess.run([lister, str(path)], capture_output=True, timeout=60)
    got = done.stdout.decode("utf-8").splitlines()
    message = done.stderr.decode("utf-8", "replace").strip()
    if want == "error":
        ok = done.returncode == 1 and message.startswith("packguard: ") and "Sanitizer" not in message
        return ok, f"{path.name}: exit {done.returncode}, {message[:200]}"
    return done.returncode == 0 and got == want, f"{path.name}: exit {done.returncode}, {message[:200]} {got[:4]}"


def main():
    lister = str(Path(sys.argv[1]).resolve())
    jobs = []
    for folder in (HERE, HERE.parent / "archive_open_zips_test"):
        expected = json.loads((folder / "expected.json").read_text(encoding="utf-8"))
        jobs += [(lister, folder / "inputs" / name, want) for name, want in expected.items()]
    with ThreadPoolExecutor(8) as pool:
        results = list(pool.map(lambda job: run(*job), jobs))
    for ok, text in results:
        if not ok or "-v" in sys.argv:
            print("ok  " if ok else "FAIL", text)
    failed = sum(not ok for ok, _ in results)
    print(f"{len(results) - failed} of {len(results)} archives as expected")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
