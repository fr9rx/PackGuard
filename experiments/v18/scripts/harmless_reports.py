import argparse
import glob
import hashlib
import json
import os
import re
import subprocess

SECONDS = re.compile(rb'^\s*"seconds":[^\n]*\n', re.MULTILINE)
FILES = ("tests/js_parse_test/*.js", "tests/js_parse_test/*/*.js", "tests/clean_js_test/*.js", "tests/clean_js_test/*/*.js",
         "tests/clean_mode_test/targets/*", "docs/stage1-guide/lab/targets/*", "tests/write_package_test/targets_count/*")


def main():
    """
    Scans the repository's own harmless files with --grammar 1 and writes the
    SHA-256 of every report without its time, so that two machines can be compared.
    """
    ap = argparse.ArgumentParser()
    for name in ("bin", "work", "out"):
        ap.add_argument("--" + name, required=True)
    args = ap.parse_args()
    args.bin, args.work, args.out = (os.path.abspath(p) for p in (args.bin, args.work, args.out))
    os.chdir(os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", ".."))
    result = {}
    flagged = 0
    for k, pattern in enumerate(FILES):
        packages = sorted(p.replace(os.sep, "/") for p in glob.glob(pattern))
        for mode in ("off", "only", "both"):
            out = os.path.join(args.work, "%d_%s" % (k, mode))
            os.makedirs(out, exist_ok=True)
            if packages:
                subprocess.run([args.bin, "--mode", "known", "--grammar", "1", "--clean", mode, "-a", "0.45", "-j", "2",
                                "-d", out, "tests/clean_mode_test/refs", *packages], check=True, stderr=subprocess.DEVNULL)
            for name in sorted(os.listdir(out)):
                with open(os.path.join(out, name), "rb") as f:
                    text = f.read()
                flagged += "count_shapes" in json.loads(text)
                result["%s %s %s" % (pattern, mode, name)] = hashlib.sha256(SECONDS.sub(b"", text)).hexdigest()
    with open(args.out, "w", newline="\n") as f:
        json.dump(result, f, indent=0)
    print("%d reports, %d with shapes" % (len(result), flagged))


if __name__ == "__main__":
    main()
