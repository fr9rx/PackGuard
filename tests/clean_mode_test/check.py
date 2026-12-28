import csv
import json
import os
import re
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True

import make_inputs
from make_inputs import BENIGN, FILES, PACKAGES, PAIRS, REFS, TARGETS, package

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
EXE = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(REPO, "build", "packguard.exe"))
OUT = os.path.join(HERE, "results")
SCAN = ["scan", "--mode", "known", "-B", BENIGN]
MODES = ("off", "only", "both")
ok = True
cache = {}


class Failed(Exception):
    """A run that a group of checks cannot go on without."""


def check(cond, msg):
    """Prints PASS or FAIL for one condition and records a failure."""
    global ok
    print(("PASS " if cond else "FAIL ") + msg)
    ok &= bool(cond)


def run(args):
    """Runs packguard with args and returns the finished process, its output as bytes."""
    return subprocess.run([EXE] + args, capture_output=True, timeout=60)


def must(args):
    """Runs packguard with args and returns the finished process, or raises Failed when its exit status is not 0."""
    p = run(args)
    if p.returncode != 0:
        shown = " ".join(os.path.relpath(a, HERE) if a.startswith(HERE) else a for a in args)
        lines = p.stderr.decode("utf-8", "replace").splitlines()
        raise Failed("exit %d of: %s (%s)" % (p.returncode, shown, lines[0] if lines else "no message"))
    return p


def timeless(data):
    """Returns a report's bytes with its run time set to 0."""
    return re.sub(rb'"seconds": [0-9.]+', b'"seconds": 0', data)


def scan(name, mode=None, extra=()):
    """Scans one target package in known mode and returns its report; equal scans run once."""
    key = (name, mode, tuple(extra))
    if key not in cache:
        args = SCAN + ["-j", "1"] + (["--clean", mode] if mode else []) + list(extra) + [REFS, package(name)]
        cache[key] = json.loads(must(args).stdout.decode("utf-8"))
    return cache[key]


def rows(report, key="chunks"):
    """Returns the chunk rows of a report by file and start."""
    return {(c["file"], c["start"]): c for c in report[key]}


def files(report, key="chunks"):
    """Returns the set of file names among a report's chunks."""
    return {c["file"] for c in report[key]}


def text(report, name):
    """Returns the chunk text of one file of a report."""
    return "".join(c["text"] for c in report["chunks"] if c["file"] == name)


def cleaned(path):
    """Returns what packguard clean prints for one file."""
    return must(["clean", path]).stdout


def check_off():
    """Checks that off is the default and that such a report holds nothing about cleaning."""
    for name in PACKAGES:
        args = SCAN + ["-j", "1"]
        tail = [REFS, package(name)]
        plain = timeless(must(args + tail).stdout)
        same = all(timeless(must(args + form + tail).stdout) == plain
                   for form in (["--clean", "off"], ["--clean=off"]))
        check(same, "%s: no --clean, --clean off and --clean=off give the same report" % name)
        report = json.loads(plain.decode("utf-8"))
        check("clean" not in report and not any("#clean" in f for f in files(report)),
              "%s: off has no clean field and no #clean file" % name)


COUNTS = {"plain": (0, 0, 0), "hidden": (1, 0, 0), "friendly": (0, 0, 0), "pieces": (1, 0, 0), "cut": (1, 0, 0),
          "evaluated": (1, 0, 0), "literal": (0, 0, 0), "mixed": (2, 1, 1)}


def check_counts(name, mode):
    """Checks the clean object of one report: its keys, its counts and where it stands."""
    report = scan(name, mode)
    got = report.get("clean", {})
    check(list(got) == ["mode", "changed", "solved", "unsolved"] and got.get("mode") == mode,
          "%s %s: clean holds mode, changed, solved and unsolved" % (name, mode))
    counts = (got.get("changed"), got.get("solved"), got.get("unsolved"))
    check(counts == COUNTS[name], "%s %s: changed, solved, unsolved are %s (got %s)"
          % (name, mode, COUNTS[name], counts))
    keys = list(report)
    before = [k for k in ("threshold", "flagged", "ast_threshold", "ast_flagged", "rule") if k in keys]
    after = [k for k in ("benign_vetoed", "seconds", "chunks") if k in keys]
    check("clean" in keys and all(keys.index(k) < keys.index("clean") for k in before)
          and all(keys.index(k) > keys.index("clean") for k in after), "%s %s: place of the clean field" % (name, mode))


def check_payload(name, code, label):
    """Checks that only finds a hidden piece of code as the payload file of index.js, and that off does not."""
    report = scan(name, "only")
    check("index.js#payload1" in files(report) and text(report, "index.js#payload1") == code,
          "only: %s appears as index.js#payload1" % label)
    check("index.js#payload1" in files(report, "normalized_chunks"),
          "only: %s has a normalised payload file too" % label)
    check(not any("#payload" in f for f in files(scan(name, "off"))), "off: %s is not found" % label)


def check_only():
    """Checks that only judges the cleaned text and nothing else, with right counts and payloads."""
    for name in PACKAGES:
        check_counts(name, "only")
        report, off = scan(name, "only"), scan(name, "off")
        check(not any("#clean" in f for f in files(report)), "%s only: no #clean file" % name)
        for f in sorted(files(off)):
            path = os.path.join(package(name), f)
            if f == "package.json":
                check(text(report, f) == text(off, f), "%s only: the install script is as with off" % name)
                continue
            check(text(report, f).encode("utf-8") == cleaned(path),
                  "%s only: the chunk text of %s is what packguard clean prints" % (name, f))
    hidden = text(scan("hidden", "only"), "index.js")
    check(all(words in hidden for words in make_inputs.HIDDEN_WORDS)
          and not any(sign in hidden for sign in ("fromCharCode", "reverse", "concat", ".join('')", "' + '")),
          "only: every hidden string of the copy is back")
    pieces = text(scan("pieces", "only"), "index.js")
    check("child_process" in pieces and "echo hello" in pieces and "temporary-folder" in pieces,
          "only: 'chi' + 'ld_' + 'process', a joined array and concat() become one string each")
    mixed = scan("mixed", "only")
    check("hello there" in text(mixed, "tool.js") and "parseInt" not in text(mixed, "tool.js"),
          "only: the obfuscated file has its strings back and no rotation")
    with open(os.path.join(package("mixed"), "broken.js"), "rb") as f:
        check(text(mixed, "broken.js").encode("utf-8") == f.read(), "only: a file that does not parse stays as it was")
    check(text(scan("plain", "only"), "index.js") == make_inputs.PLAIN, "only: a plain file stays as it was")
    check_payload("cut", make_inputs.PAYLOAD_CODE, "base64 cut into pieces")
    check_payload("evaluated", make_inputs.EVALUATED_CODE, "a joined string given to eval")
    check_payload("literal", make_inputs.LITERAL_CODE, "a literal given to eval")


def write_prepared(folder):
    """Writes the references, the benign code and the targets again below folder, their JavaScript cleaned already."""
    for source in (REFS, BENIGN, TARGETS):
        for root, _, names in os.walk(source):
            for name in names:
                path = os.path.join(root, name)
                if name.endswith(".js"):
                    data = cleaned(path)
                else:
                    with open(path, "rb") as f:
                        data = f.read()
                make_inputs.write(os.path.join(folder, os.path.relpath(path, HERE)), data)


def check_prepared():
    """Checks that only gives, in every view, the report that off gives on references and targets cleaned beforehand."""
    folder = os.path.join(OUT, "prepared")
    write_prepared(folder)
    refs, benign, targets = (os.path.join(folder, os.path.basename(f)) for f in (REFS, BENIGN, TARGETS))
    for name in PACKAGES:
        if name in ("evaluated", "literal"):
            continue
        p = must(["scan", "--mode", "known", "-B", benign, "-j", "1", "-a", "0.45", refs,
                  os.path.join(targets, os.path.basename(package(name)))])
        wanted, got = json.loads(p.stdout.decode("utf-8")), scan(name, "only", ("-a", "0.45"))
        differs = sorted(k for k in set(wanted) | set(got)
                         if k not in ("clean", "seconds") and wanted.get(k) != got.get(k))
        check(not differs, "%s only: the report is that of files cleaned beforehand (differs in %s)" % (name, differs))
    nearest = {mode: rows(scan("friendly", mode))[("index.js", 0)]["benign_ncd"] for mode in MODES}
    check(nearest["off"] > 0.5 and nearest["only"] < 0.1 and nearest["both"] < 0.1,
          "a hidden benign reference is recognised in only and both, not in off (benign_ncd %s)" % nearest)


AGAIN = {"plain": set(), "hidden": {"index.js#clean"}, "friendly": set(), "pieces": {"index.js#clean"},
         "cut": {"index.js#clean", "index.js#clean#payload1"},
         "evaluated": {"index.js#clean", "index.js#clean#payload1"}, "literal": {"index.js#clean#payload1"},
         "mixed": {"tool.js#clean", "pieces.js#clean"}}


def check_both():
    """Checks that both keeps every chunk of off and adds the cleaned files of those that changed."""
    for name in PACKAGES:
        check_counts(name, "both")
        report, off = scan(name, "both"), scan(name, "off")
        mine, theirs = rows(report), rows(off)
        check(all(k in mine and mine[k]["text"] == c["text"] and mine[k]["ncd"] <= c["ncd"]
                  for k, c in theirs.items()),
              "%s both: every chunk of off is there with its text and no larger distance" % name)
        expected = files(off) | AGAIN[name]
        for key in ("chunks", "normalized_chunks"):
            wanted = expected - ({"package.json"} if key == "normalized_chunks" else set())
            got = files(report, key)
            check(got == wanted, "%s both: the files of %s are %s (got %s)" % (name, key, sorted(wanted), sorted(got)))
        check(len(report["chunks"]) == len(mine), "%s both: no chunk appears twice" % name)
        for f in sorted(x for x in AGAIN[name] if x.endswith("#clean")):
            check(text(report, f) == text(scan(name, "only"), f[:-len("#clean")]),
                  "%s both: the text of %s is that of only" % (name, f))
        for grammar in ("0", "1"):
            off_score, only, both = (scan(name, mode, ("--grammar", grammar))["count_score"] for mode in MODES)
            check(both == max(off_score, only), "%s both, --grammar %s: the count score is the higher of off and only "
                  "(%s, %s, %s)" % (name, grammar, off_score, only, both))
    for grammar in ("0", "1"):
        named = [scan("literal", mode, ("--fixed-names", "0", "--grammar", grammar))["count_match"]["file"] for mode in MODES]
        check(named == ["index.js", "index.js#payload1", "index.js#clean#payload1"],
              "--grammar %s: the count model also reads code that only cleaning finds (got %s)" % (grammar, named))
    check(text(scan("cut", "both"), "index.js#clean#payload1") == make_inputs.PAYLOAD_CODE,
          "both: the payload cut into pieces appears as index.js#clean#payload1")


def check_flags():
    """Checks that a hidden copy of a reference is flagged only when cleaning is on."""
    off = scan("hidden", "off")
    check(off["flagged"] is False, "off: the hidden copy of a reference is not flagged")
    for mode in ("only", "both"):
        report = scan("hidden", mode)
        check(report["flagged"] is True, "%s: the hidden copy of a reference is flagged" % mode)
        check(any(m["package"] == "collector@1.0.0" for m in report["matched_packages"]),
              "%s: the hidden copy matches its original" % mode)
    for mode in MODES:
        check(scan("plain", mode)["flagged"] is False, "%s: the plain package is not flagged" % mode)


def check_decode():
    """Checks that -e decides about payload files with cleaning as without it."""
    for mode, name in (("only", "index.js#payload1"), ("both", "index.js#clean#payload1")):
        for level in ("0", "1", "2"):
            got = files(scan("cut", mode, ("-e", level)))
            found = {f for f in got if "#payload" in f}
            wanted = {name} if level == "2" else set()
            check(found == wanted, "%s -e %s: payload files are %s (got %s)" % (mode, level, sorted(wanted),
                                                                                sorted(found)))
    for mode, name in (("off", "index.js"), ("only", "index.js"), ("both", "index.js#clean")):
        plain, inline = (rows(scan("cut", mode, ("-e", level)), "normalized_chunks")[(name, 0)]["length"]
                         for level in ("0", "1"))
        check(inline == plain if mode == "off" else inline > plain,
              "%s -e 1: base64 cut into pieces is decoded in place only in cleaned code (length %d, with -e 0 %d)"
              % (mode, inline, plain))


def check_ast():
    """Checks that the AST view reads the cleaned files too."""
    for mode in ("only", "both"):
        report = scan("hidden", mode, ("-a", "0.45"))
        wanted = {"index.js"} if mode == "only" else {"index.js", "index.js#clean"}
        check("ast_chunks" in report and files(report, "ast_chunks") == wanted and report["flagged"] is True,
              "%s -a 0.45: the AST view holds %s and the copy is flagged" % (mode, sorted(wanted)))
        copy = rows(report, "ast_chunks")[("index.js" if mode == "only" else "index.js#clean", 0)]
        check(copy["ncd"] < 0.1, "%s -a 0.45: the AST view compares the cleaned code (ncd %s)" % (mode, copy["ncd"]))
        check(report["clean"]["mode"] == mode, "%s -a 0.45: the clean field is there" % mode)


def check_threads():
    """Checks that 1 and 3 threads write the same reports, several packages at once."""
    for mode in MODES:
        folders = []
        for threads in ("1", "3"):
            folder = os.path.join(OUT, "%s_j%s" % (mode, threads))
            os.makedirs(folder, exist_ok=True)
            must(SCAN + ["-j", threads, "-a", "0.45", "--clean", mode, "-d", folder, REFS]
                 + [package(n) for n in PACKAGES])
            folders.append(folder)
        same = True
        for name in PACKAGES:
            data = []
            for folder in folders:
                with open(os.path.join(folder, name + "@1.0.0.json"), "rb") as f:
                    data.append(timeless(f.read()))
            same &= data[0] == data[1]
        check(same, "%s: -j 1 and -j 3 write identical reports" % mode)


def calibrate(label, args, refs=REFS):
    """Calibrates on the references in refs with args and returns the JSON result and the CSV rows."""
    result, table = os.path.join(OUT, label + ".json"), os.path.join(OUT, label + ".csv")
    must(["calibrate", "-B", BENIGN, "--sample", "100"] + args + ["--packages", table, "-o", result, refs])
    with open(result, encoding="utf-8") as f:
        data = json.load(f)
    with open(table, encoding="utf-8", newline="") as f:
        return data, list(csv.reader(f))


def without_seconds(result):
    """Returns a calibration without its run time."""
    return {k: v for k, v in result.items() if k != "seconds"}


def check_calibrate():
    """Checks calibrate in every mode, its clean field and that the references keep their fingerprint."""
    runs = {"default": calibrate("default", []), "off": calibrate("off", ["--clean", "off"]),
            "only": calibrate("only", ["--clean", "only"]), "both": calibrate("both", ["--clean", "both"])}
    default, table = runs["default"]
    check(without_seconds(runs["off"][0]) == without_seconds(default) and runs["off"][1] == table
          and "clean" not in default, "calibrate: off is the default and writes no clean field")
    for mode in ("only", "both"):
        result, got = runs[mode]
        keys = list(result)
        check("clean" in keys and keys.index("clean") == keys.index("limits") + 1
              and result["clean"] == mode, "calibrate %s: clean follows limits and names the mode" % mode)
        check([k for k in keys if k != "clean"] == list(default),
              "calibrate %s: the other keys are those of off" % mode)
        check(got[0] == table[0] and [r[:3] for r in got] == [r[:3] for r in table],
              "calibrate %s: --packages has the columns and rows of off" % mode)
        check(all(result[k] == default[k] for k in ("malware_references", "benign_references")),
              "calibrate %s: the fingerprint of the references does not depend on cleaning" % mode)
    equals = calibrate("only_equals", ["--clean=only"])
    check(without_seconds(equals[0]) == without_seconds(runs["only"][0]) and equals[1] == runs["only"][1],
          "calibrate: --clean=only is --clean only")
    threaded = calibrate("both_j3", ["--clean", "both", "--ast", "1", "-j", "3"])
    single = calibrate("both_j1", ["--clean", "both", "--ast", "1", "-j", "1"])
    check(without_seconds(threaded[0]) == without_seconds(single[0]) and threaded[1] == single[1],
          "calibrate both --ast 1: -j 1 and -j 3 give the same result")


def check_pairs():
    """Checks that calibrate judges cleaned code, and that a cleaned file never matches its own package."""
    paired = {"collector@1.0.0", "reporter@1.0.0", "worker@1.0.0", "loader@1.0.0"}
    for mode in MODES:
        _, table = calibrate("pairs_" + mode, ["--clean", mode], PAIRS)
        caught = {r[2] for r in table[1:] if r[0] == "malware" and r[3] == "1"}
        wanted = set() if mode == "off" else paired
        check(len(table) == 1 + len(os.listdir(PAIRS)) + len(os.listdir(BENIGN)) and caught == wanted,
              "calibrate %s: R1 catches %s (got %s)" % (mode, sorted(wanted), sorted(caught)))


def check_warning():
    """Checks that scan -C warns when its mode is not the one of the calibration file, and never takes the file's."""
    for made in MODES:
        path = os.path.join(OUT, "made_%s.json" % made)
        must(["calibrate", "-B", BENIGN, "--sample", "100", "--clean", made, "-o", path, REFS])
        for used in (None,) + MODES:
            mode, label = used or "off", "made %s, scanned %s" % (made, used or "without --clean")
            p = must(SCAN + (["--clean", used] if used else []) + ["-C", path, REFS, package("plain")])
            lines = [x for x in p.stderr.decode("utf-8", "replace").splitlines() if "warning" in x]
            if made == mode:
                check(not lines, "%s: no warning (got %s)" % (label, lines))
            else:
                check(len(lines) == 1 and re.findall(r"--clean (\w+)", lines[0]) == [made, mode],
                      "%s: one warning, naming both modes (got %s)" % (label, lines))
            report = json.loads(p.stdout.decode("utf-8"))
            keys = list(report)
            check("rule" in keys and ("clean" not in keys if mode == "off" else report["clean"]["mode"] == mode
                                      and keys.index("clean") == keys.index("rule") + 1),
                  "%s: the report's clean field is that of the scan, right after rule" % label)


def check_command():
    """Checks packguard clean: exit statuses, its two outputs and that a plain file comes back byte for byte."""
    for name in ("plain.js", "crlf.js", "bom.js", "bytes.js", "empty.js"):
        path = os.path.join(FILES, name)
        with open(path, "rb") as f:
            data = f.read()
        p = run(["clean", path])
        check(p.returncode == 0 and p.stdout == data, "clean %s: exit 0 and the file byte for byte" % name)
        check(len(p.stderr.decode("utf-8", "replace").strip().splitlines()) == 1,
              "clean %s: one summary line on stderr" % name)
    got = cleaned(os.path.join(FILES, "bom_join.js"))
    lines = got.split(b"\r\n")
    check(got.startswith(b"\xef\xbb\xbfvar a = ") and len(lines) == 4 and b"child" in lines[0] and b"+" not in lines[0]
          and lines[1:] == [b"var b = '\xff\xfe';", b"console.log(a, b);", b""],
          "clean: a changed file keeps its BOM, line endings and other bytes")
    sample = cleaned(make_inputs.SAMPLE)
    check(b"hello there" in sample and b"who is that?" in sample and b"parseInt" not in sample,
          "clean: the obfuscated sample has its strings back")
    for path, wanted, unwanted in ((os.path.join(FILES, "plain.js"), {"unchanged"}, {"solved", "unsolved"}),
                                   (make_inputs.SAMPLE, {"changed", "solved"}, {"unsolved"}),
                                   (os.path.join(package("mixed"), "broken.js"), {"unchanged", "unsolved"}, set())):
        lines = must(["clean", path]).stderr.decode("utf-8", "replace").replace(path, "").strip().splitlines()
        words = set(re.findall(r"[a-z]+", lines[0])) if len(lines) == 1 else set()
        check(wanted <= words and not unwanted & words, "clean %s: the summary line says %s (got %s)"
              % (os.path.basename(path), " and ".join(sorted(wanted)), lines))
    for label, path in (("a missing file", os.path.join(FILES, "absent.js")), ("a folder", FILES)):
        p = run(["clean", path])
        check(p.returncode == 1 and not p.stdout and p.stderr, "clean: exit 1 for " + label)
    for label, args in (("no file", ["clean"]), ("two files", ["clean", make_inputs.SAMPLE, make_inputs.SAMPLE]),
                        ("an unknown option", ["clean", "--nope"])):
        check(run(args).returncode == 2, "clean: exit 2 for " + label)


def check_usage():
    """Checks that a bad value of --clean is a usage error for scan and calibrate."""
    tail = [REFS, package("plain")]
    unused = os.path.join(OUT, "unused.json")
    for label, args in (("on", ["--clean", "on"]), ("=on", ["--clean=on"]), ("ONLY", ["--clean", "ONLY"]),
                        ("an empty =", ["--clean="]), ("an empty value", ["--clean", ""]),
                        ("onlyx", ["--clean=onlyx"]), ("--cleanonly", ["--cleanonly"])):
        for command, rest in ((["scan"], tail), (["calibrate"], ["-o", unused, REFS])):
            p = run(command + args + rest)
            check(p.returncode == 2 and b"--clean" in p.stderr.split(b"\n")[0] and not p.stdout,
                  "%s: exit 2 for %s, with --clean in the message" % (command[0], label))
    for command in ("scan", "calibrate"):
        check(run([command, "--clean"]).returncode == 2, "%s: exit 2 for --clean without a value" % command)


def main():
    """Builds the inputs, runs every group of checks and returns 0 when all pass."""
    make_inputs.main()
    shutil.rmtree(OUT, ignore_errors=True)
    os.makedirs(OUT)
    for group in (check_off, check_usage, check_only, check_prepared, check_both, check_flags, check_decode, check_ast,
                  check_threads, check_calibrate, check_pairs, check_warning, check_command):
        try:
            group()
        except (Failed, KeyError, ValueError, OSError, subprocess.TimeoutExpired) as error:
            check(False, "%s stopped: %r" % (group.__name__, error))
    print("ALL PASS" if ok else "SOME FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
