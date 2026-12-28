import argparse
import concurrent.futures
import os
import shutil
import subprocess
import sys
import time

REPO = os.path.abspath(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".."))
TESTS = ("parse_args_test", "write_package_test", "calibrate_test", "clean_mode_test", "is_bundled_name_test",
         "line_reader_take_test", "trace_install_test")


def copy_tests(work):
    """Copies all test folders this runs into work, because some of them read the inputs of another."""
    for name in TESTS:
        folder = os.path.join(work, name)
        shutil.rmtree(folder, ignore_errors=True)
        shutil.copytree(os.path.join(REPO, "tests", name), folder)
    return work


def run_test(name, program, root):
    """
    Runs make_inputs.py and check.py of the test folder name in root with the
    scanner at program. Returns (name, whether it passed, one line about it,
    the lines that are no PASS).
    """
    folder = os.path.join(root, name)
    start, said, code = time.time(), "", 0
    for script in ("make_inputs.py", "check.py"):
        if code == 0 and os.path.exists(os.path.join(folder, script)):
            done = subprocess.run([sys.executable, "-B", script, program], cwd=folder, capture_output=True, text=True,
                                  encoding="utf-8", errors="replace")
            code, said = done.returncode, done.stdout + done.stderr
    lines = said.splitlines()
    passed = sum(line.startswith("PASS") for line in lines)
    return name, code == 0, "%s: exit %d, %d PASS, %.0f s" % (name, code, passed, time.time() - start), \
        [line for line in lines if not line.startswith("PASS")]


def main():
    """Runs the tests that start the scanner, several at the same time, and exits with the number that failed."""
    ap = argparse.ArgumentParser()
    ap.add_argument("program", help="the scanner to test")
    ap.add_argument("--work", default=os.path.join(REPO, "build", "v20-tests", "scan"))
    ap.add_argument("--in-place", action="store_true", help="also update the generated files that are kept in tests/")
    ap.add_argument("--at-once", type=int, default=4)
    ap.add_argument("tests", nargs="*", default=TESTS)
    args = ap.parse_args()
    program = os.path.abspath(args.program)
    root = os.path.join(REPO, "tests") if args.in_place else copy_tests(os.path.abspath(args.work))
    failed = 0
    with concurrent.futures.ThreadPoolExecutor(args.at_once) as pool:
        for name, ok, line, rest in pool.map(lambda t: run_test(t, program, root), args.tests):
            failed += not ok
            print(line)
            for text in rest[-1:] if ok else rest[-40:]:
                print("   ", text[:300])
    return failed


if __name__ == "__main__":
    sys.exit(main())
