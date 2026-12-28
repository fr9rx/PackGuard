import json
import os
import resource
import shutil
import subprocess
import sys
import time

MB = 1000 * 1000


def cases():
    """
    Returns {name: JavaScript} made to cost the fixed names, the kinds of
    strings and the points as much as possible: very long names, strings and
    streams, deep nesting, broken quotes and words that look like the marks of
    the streams.
    """
    long_name = "a" * MB
    return {
        "long_name": "x.%s = 1; x['%s'];" % (long_name, long_name),
        "long_string": "f('%s');" % ("curl " * (MB // 5)),
        "long_string_of_parts": "f('%s');" % ("/etc/" * (MB // 5)),
        "long_escapes": "f('%s');" % ("\\u0063\\x75" * (MB // 10)),
        "long_host": "f('%s.com');" % ("a.b-" * (MB // 4)),
        "long_ipv6": "f('%s');" % ("1:" * (MB // 2)),
        "many_strings": "f(%s);" % ",".join("'curl -s http://a.b'" for _ in range(50000)),
        "many_modules": "\n".join("var a%d = require('child_process').execSync('id -u');" % i for i in range(20000)),
        "many_keys": "x = {%s};" % ",".join("exec: 1, 'hostname': 2, ['spawn']: 3" for _ in range(20000)),
        "deep_braces": "{" * 200000 + "exec" + "}" * 200000,
        "deep_objects": "x = " + "{exec:" * 5000 + "1" + "}" * 5000,
        "deep_brackets": "x" + "['exec'" * 100000,
        "deep_templates": "`${" * 20000 + "exec" + "}`" * 20000,
        "open_quote": "x.exec('" + "child_process" * 50000,
        "only_quotes": "\"'`" * 200000,
        "only_dots": "." * 500000 + "exec",
        "hash_names": "class A { %s }" % " ".join("#exec%d = 1;" % i for i in range(30000)),
        "own_marks": "I S N \"WEB\" 'IP' I.I(S) ".replace("\"", "\\\"") * 20000,
        "null_bytes": "x.exec\0('child\0_process');\n" * 20000,
        "not_utf8": "x.ex\udcffec('\udcc3(child_process'); // \udcff\n" * 20000,
        "same_blocks": "function a(){x.execSync('id -u')}\n" * 30000,
        "imports": "import {%s} from 'node:child_process';" % ",".join("exec as e%d" % i for i in range(30000)),
    }


def main():
    """
    hostile.py <scanner> <work folder> <seconds allowed>: scans each case on
    its own with every new part on and off and checks that it ends in time with
    a report that says the same whether the points are counted or not.
    """
    program, work, allowed = os.path.abspath(sys.argv[1]), sys.argv[2], float(sys.argv[3])
    shutil.rmtree(work, ignore_errors=True)
    tiny = os.path.join(work, "tiny", "pkg@1.0.0")
    os.makedirs(tiny)
    with open(os.path.join(tiny, "index.js"), "w") as f:
        f.write("module.exports = function add(a, b) { return a + b; };\n")
    bad, slowest = 0, (0, "")
    for name, code in cases().items():
        package = os.path.join(work, name + "@1.0.0")
        os.makedirs(package)
        with open(os.path.join(package, "index.js"), "w", encoding="utf-8", errors="surrogateescape", newline="\n") as f:
            f.write(code)
        scores = {}
        for names in ("0", "1"):
            for points in ("0", "1"):
                start = time.time()
                try:
                    done = subprocess.run([program, "--mode", "known", "--fixed-names", names, "--word-points", points, "-j", "1",
                                           os.path.dirname(tiny), package], capture_output=True, timeout=allowed)
                    report = json.loads(done.stdout.decode("utf-8")) if done.returncode == 0 else None
                    problem = b"" if report else done.stderr[-300:]
                except (subprocess.TimeoutExpired, ValueError) as e:
                    report, problem = None, str(e)[:200].encode()
                slowest = max(slowest, (time.time() - start, name))
                if report is None:
                    bad += 1
                    print("FAIL", name, names, points, problem.decode("utf-8", "replace"))
                else:
                    scores[names, points] = (report["count_score"], (report.get("word_points") or {}).get("words"))
        if len(scores) == 4 and (any(scores[n, "0"][0] != scores[n, "1"][0] for n in "01") or scores["0", "1"][1] != scores["1", "1"][1]):
            bad += 1
            print("FAIL", name, "the points and the count model depend on each other")
    peak = resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss / 1024
    print("%d hostile packages, %d bad, slowest %.1f s (%s), peak %.0f MiB" % (len(cases()), bad, slowest[0], slowest[1], peak))
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
