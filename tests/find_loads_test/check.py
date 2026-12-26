import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
FOLDER = os.path.join(HERE, "inputs")


def main():
    """Runs find_loads_check, whose path is the argument, on every input and compares with the expected loads."""
    failed = 0
    names = sorted(n[:-4] for n in os.listdir(FOLDER) if n.endswith(".txt"))
    for name in names:
        p = subprocess.run([os.path.abspath(sys.argv[1]), os.path.join(FOLDER, name + ".txt")], capture_output=True)
        got = p.stdout.replace(b"\r\n", b"\n")
        out = os.path.join(FOLDER, name + ".out")
        want = got
        if os.path.exists(out):
            with open(out, "rb") as f:
                want = f.read()
        ok = p.returncode == 0 and got == want
        failed += not ok
        print("PASS" if ok else "FAIL", name, "" if os.path.exists(out) else "(only has to end well)")
        if not ok:
            print("  want", want[:300], "\n  got ", got[:300], p.stderr)
    print("ALL PASS" if failed == 0 and names else "%d FAILED" % failed)
    return 1 if failed or not names else 0


if __name__ == "__main__":
    sys.exit(main())
