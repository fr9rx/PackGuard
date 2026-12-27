import concurrent.futures
import json
import os
import shutil
import subprocess
import sys
import time

from cases import PLAIN, TOO_MUCH, manifest
from make_inputs import EXE, HERE, write_tgz

LIMIT = float(sys.argv[2]) if len(sys.argv) > 2 else 20.0
NAME = "abcdefghijklmnop"


def spelling(i):
    """Returns NAME with capitals where i has a bit set, so that every i gives the same name in another spelling."""
    return "".join(c.upper() if i >> k & 1 else c for k, c in enumerate(NAME))


def packages():
    """Yields a name and the files of each package that once took minutes to follow, or could."""
    deep = "/".join("a" for _ in range(500))
    yield "one_command_many_spellings", {"package.json": manifest(("node %s;" % NAME) * 4096),
                                         **{spelling(i): "" for i in range(2000)}}
    yield "many_commands_many_spellings", {"package.json": manifest("".join("node %s;" % spelling(i) for i in range(4096))),
                                           **{spelling(i): "" for i in range(2000)}}
    yield "large_manifest", {"package.json": manifest("node .;" * 4096, main="a.dat", pad="a" * 4000000), "a.dat": PLAIN}
    yield "one_manifest_many_paths", {"package.json": manifest("".join("cd a%d/..;node .;" % i for i in range(2048)),
                                                              main="a.dat", pad="a" * 400000), "a.dat": PLAIN}
    yield "many_manifests", {"package.json": manifest("".join("node %s;" % spelling(i) for i in range(4096))),
                             **{spelling(i) + "/package.json": '{"main": "a%d.dat"}' % i for i in range(4096)},
                             **{spelling(i) + "/a%d.dat" % i: "" for i in range(4096)}}
    yield "many_unread", {"package.json": manifest(";".join("sh %d.sh" % i for i in range(20))),
                          **{"%d.sh" % i: "".join("python q/%d_%d.py\n" % (i, k) for k in range(4096)) for i in range(20)}}
    yield "many_shell_files", {"package.json": manifest("sh a.sh"), "a.sh": "sh b.sh",
                               "b.sh": "".join("sh %d.sh\n" % i for i in range(1990)),
                               **{"%d.sh" % i: "sh 1989.sh\n" * 400 for i in range(1990)}}
    yield "deep_scripts", {"package.json": manifest("cd %s;" % deep + "".join("npm run s%d;" % i for i in range(4000))),
                           deep[:90] + "/x": ""}
    yield "open_ends", {"package.json": manifest("sh a.sh"), "a.sh": "$(" * 200000 + "`\"'" * 200000 + "<<x '\n" * 50000}
    yield "nested_words", {"package.json": manifest("sh a.sh"), "a.sh": "eval \"$(" * 20000 + "node b.js" + ")\"" * 20000}
    yield "folders_kept", {"package.json": manifest("sh a.sh"), "a.sh": ("pushd %s;(" % deep) * 5000 + "popd;)" * 5000}
    for word in ("npm exec $(", "powershell -c $(", "sh -c $(", "npx $("):
        yield "text_doubles_" + word.split()[0], {"package.json": manifest("sh a.sh"),
                                                  "a.sh": word * 9 + "x " * 200000 + ")" * 9 + "\nnode build.dat\n", "build.dat": PLAIN}
    yield "small_commands", {"package.json": manifest("sh a.sh"), "a.sh": "a;" * 3000000 + "b #\n" * 1000000 + "\nnode build.dat\n",
                             "build.dat": PLAIN}
    yield "documents_without_end", {"package.json": manifest("sh a.sh"), "build.dat": PLAIN,
                                    "a.sh": "".join("cat <<E%d <<A\nx\n" % i for i in range(200000)) + "node build.dat\n"}
    yield "joined_lines", {"package.json": manifest("a.bat; b.bat; c.bat"), "build.dat": PLAIN,
                           "a.bat": "X=^\n" + "a^\n" * 1000000 + "\nnode build.dat\n",
                           "b.bat": "X=" + "a" * 1000 + "^\n" * 1000000 + "\nnode build.dat\n",
                           "c.bat": "a" * 1000000 + "^\n" * 1000000 + "\nnode build.dat\n"}
    yield "spellings_first", {"package.json": manifest("node %s; node build.dat" % NAME), "build.dat": PLAIN,
                              **{spelling(i): "" for i in range(20000)}}


def scan(name):
    """Scans one package with tracing and the model on. Returns its name, the seconds, the exit code and the report."""
    path = os.path.join(HERE, "hostile", name + "@1.0.0.tgz")
    begin = time.monotonic()
    try:
        p = subprocess.run([EXE, "--mode", "known", "-j", "1", "--trace", "1", "--script-model", "1", "-n", "0", "-p", "1",
                            "-B", os.path.join(HERE, "benign"), os.path.join(HERE, "refs"), path],
                           capture_output=True, timeout=LIMIT * 5)
    except subprocess.TimeoutExpired:
        return name, LIMIT * 5, None, None
    return name, time.monotonic() - begin, p.returncode, json.loads(p.stdout) if p.returncode == 0 else p.stderr[-500:]


def main():
    """
    Writes the packages and checks that each scan ends in time with a report that says what was left out, and that it
    still follows build.dat. With a third argument no scan may take more MiB than that, which only Linux can tell.
    """
    shutil.rmtree(os.path.join(HERE, "hostile"), ignore_errors=True)
    names, followed = [], set()
    for name, files in packages():
        write_tgz(os.path.join(HERE, "hostile", name + "@1.0.0.tgz"), files)
        names.append(name)
        followed |= {name} if "build.dat" in files else set()
    failed = 0
    with concurrent.futures.ThreadPoolExecutor(3) as pool:
        for name, seconds, code, report in pool.map(scan, names):
            items = report["install_trace"]["items"] if code == 0 else []
            is_cut = bool(items) and items[-1].get("reason") == TOO_MUCH
            is_found = name not in followed or any(i["name"] == "build.dat" and i["kind"] == "js" for i in items)
            ok = code == 0 and seconds < LIMIT and len(items) <= 2000 and is_found
            failed += not ok
            print("%s %s: %.1f s, %d items%s" % ("PASS" if ok else "FAIL", name, seconds, len(items), ", cut" if is_cut else ""),
                  report if code not in (0, None) else "")
    if len(sys.argv) > 3:
        import resource
        most = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss / 1024
        failed += most > float(sys.argv[3])
        print("%s the largest scan took %.0f MiB" % ("PASS" if most <= float(sys.argv[3]) else "FAIL", most))
    print("ALL PASS" if failed == 0 else "%d FAILED" % failed)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
