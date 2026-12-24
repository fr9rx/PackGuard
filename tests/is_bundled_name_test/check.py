import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent


def main():
    scanner = str(Path(sys.argv[1]).resolve())
    references = str(HERE.parent / "line_reader_take_test" / "inputs" / "references")
    plain, bundled = (str(HERE / "inputs" / name) for name in ("plain.tgz", "bundled.tgz"))
    lines = "\n".join([bundled, plain, bundled]).encode()
    done = subprocess.run([scanner, "--jobs", references], input=lines, capture_output=True, timeout=60)
    events = [json.loads(line) for line in done.stdout.decode("utf-8").splitlines()]
    got = [(event["event"], event["path"], event.get("files")) for event in events
           if event["event"] in ("unscanned", "report", "failed")]
    want = [("unscanned", bundled, 4), ("report", bundled, None), ("report", plain, None),
            ("unscanned", bundled, 4), ("report", bundled, None)]
    fine = got == want and done.returncode == 0
    print("bundled files are counted" if fine else f"FAIL: exit {done.returncode}, {got}")
    return 0 if fine else 1


if __name__ == "__main__":
    sys.exit(main())
