import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
FOLDER = os.path.join(HERE, "inputs")


def main():
    """Runs sort_commands_check, whose path is the argument, on every input and compares with the expected result."""
    failed = 0
    names = sorted(n for n in os.listdir(FOLDER) if n.endswith(".txt"))
    for name in names:
        case, *kind = name[:-len(".txt")].split(".")
        p = subprocess.run([os.path.abspath(sys.argv[1]), os.path.join(FOLDER, name)] + (kind or ["lines"]),
                           capture_output=True)
        got = p.stdout.replace(b"\r\n", b"\n") if os.name == "nt" else p.stdout
        with open(os.path.join(FOLDER, case + ".out"), "rb") as f:
            want = f.read()
        ok = p.returncode == 0 and got == want
        failed += not ok
        print("PASS" if ok else "FAIL", case)
        if not ok:
            print("  want", want, "\n  got ", got, p.stderr)
    print("ALL PASS" if failed == 0 and names else "%d FAILED" % failed)
    return 1 if failed or not names else 0


if __name__ == "__main__":
    sys.exit(main())
