import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def main():
    scanner = str(Path(sys.argv[1]).resolve())
    good = str(HERE / "inputs" / "package").encode()
    lines = [good, b"x" * 2_000_000, good, good + b"\0more", b"a\x1ab", good + b"\r", b"", good]
    want = [True, False, True, False, False, True, True]
    done = subprocess.run([scanner, "--jobs", str(HERE / "inputs" / "references")], input=b"\n".join(lines),
                          capture_output=True, timeout=60)
    results = []
    for line in done.stdout.decode("utf-8").splitlines():
        event = json.loads(line)["event"]
        if event in ("report", "failed"):
            results.append(event == "report")
    fine = results == want and done.returncode == 1
    print("every line has its own answer" if fine else f"FAIL: exit {done.returncode}, {results}, want {want}")
    return 0 if fine else 1


if __name__ == "__main__":
    sys.exit(main())
