"""Runs packguard calibrate and scan on the inputs of make_inputs.py and checks calibrate against physical removal."""
import concurrent.futures
import csv
import json
import os
import shutil
import subprocess
import sys

sys.dont_write_bytecode = True

from make_inputs import SHAPES, name_of, safe

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(os.path.dirname(HERE))
EXE = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(REPO, "build", "packguard.exe"))
RULES = [("R1", 1), ("R2", 2), ("R3", 3), ("R5", 5), ("M2", 2), ("M3", 3), ("M5", 5)]
REFS, BENIGN, SHAPED = (os.path.join(HERE, f) for f in ("refs", "benign", "shapes"))
REWRITTEN, REWRITTEN_BENIGN = (os.path.join(HERE, f) for f in ("rewritten", "rewritten_benign"))
OUT = os.path.join(HERE, "results")
ok = True


def check(cond, msg):
    """Prints PASS or FAIL for one condition and records a failure."""
    global ok
    print(("PASS " if cond else "FAIL ") + msg)
    ok &= bool(cond)


def run(args):
    """Runs packguard with args and returns the finished process."""
    return subprocess.run([EXE] + args, capture_output=True, text=True, encoding="utf-8")


def out(name):
    """Returns the path of one output file."""
    return os.path.join(OUT, name)


def calibrate(name, refs=REFS, benign=BENIGN, extra=()):
    """Runs one calibration and returns its JSON and its CSV rows."""
    args = ["calibrate"] + (["-B", benign] if benign else [])
    args += list(extra) + ["--packages", out(name + ".csv"), "-o", out(name + ".json"), refs]
    p = run(args)
    if p.returncode != 0:
        raise SystemExit("calibrate %s failed:\n%s" % (name, p.stderr))
    with open(out(name + ".json"), encoding="utf-8") as f:
        result = json.load(f)
    with open(out(name + ".csv"), encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))
    return result, rows


def rule_files(name, result):
    """Writes one calibration file per rule, equal to result apart from the chosen rule."""
    paths = {}
    for rule, k in RULES:
        copy = dict(result, rule=rule, k=k)
        paths[rule] = out("%s_%s.json" % (name, rule))
        with open(paths[rule], "w", newline="\n") as f:
            json.dump(copy, f, indent=2)
    return paths


def scan(refs, benign, package, calibration=None, extra=()):
    """Scans one package folder in known mode and returns its report and stderr."""
    args = ["scan", "--mode", "known", "--script-rule", "0", "--count-model", "0", "--word-points", "0", "-j", "1", "-B", benign]
    args += ["-C", calibration] if calibration else []
    args += list(extra)
    p = run(args + [refs, package])
    if p.returncode != 0:
        raise SystemExit("scan of %s failed:\n%s" % (package, p.stderr))
    return json.loads(p.stdout), p.stderr


def shape_of(folder):
    """Returns the shape folder of a malware package."""
    return next(shape for shape, folders in SHAPES.items() if folder in folders)


def held_out(layout, row):
    """Returns the reference folders and the package folder that physically repeat one CSV row."""
    package = row["package"]
    name = safe(name_of(package))
    loo = os.path.join(HERE, "loo")
    if layout == "rewritten":
        if row["sample"] == "benign":
            return REWRITTEN, os.path.join(loo, "rewritten_ben", name), os.path.join(REWRITTEN_BENIGN, package)
        return os.path.join(loo, "rewritten", name), REWRITTEN_BENIGN, os.path.join(REWRITTEN, package)
    if row["sample"] == "benign":
        refs = REFS if layout == "flat" else SHAPED
        return refs, os.path.join(loo, "ben", name), os.path.join(BENIGN, package)
    if layout == "flat":
        return os.path.join(loo, "mal", name), BENIGN, os.path.join(REFS, package)
    target = os.path.join(SHAPED, shape_of(package), package)
    if row["held_out"] == "name":
        return os.path.join(loo, "shape_name", name), BENIGN, target
    return os.path.join(loo, "shape_group", shape_of(package) + "+" + name), BENIGN, target


def leave_one_out(layout, rows, files, extra=()):
    """Scans every CSV row with its package physically removed, under every rule and with more scan options, and compares."""
    jobs = []
    for row in rows:
        refs, benign, package = held_out(layout, row)
        for rule, _ in RULES:
            jobs.append((row, rule, refs, benign, package))
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        flagged = list(pool.map(lambda j: int(scan(j[2], j[3], j[4], files[j[1]], extra)[0]["flagged"]), jobs))
    wrong = ["%s %s %s %s: calibrate %s, scan %d" % (j[0]["sample"], j[0]["held_out"], j[0]["package"], j[1],
                                                     j[0][j[1]], got)
             for j, got in zip(jobs, flagged) if int(j[0][j[1]]) != got]
    for line in wrong[:20]:
        print("  differs: " + line)
    check(not wrong, "%s layout: %d leave-one-out scans equal the CSV verdicts, %d differ"
          % (layout, len(jobs), len(wrong)))
    with open(out("scan_verdicts_%s.csv" % layout), "w", newline="\n") as f:
        f.write("sample,held_out,package,rule,flagged\n")
        for j, got in zip(jobs, flagged):
            f.write("%s,%s,%s,%s,%d\n" % (j[0]["sample"], j[0]["held_out"], j[0]["package"], j[1], got))


def expected_choice(result, tolerance):
    """Returns the rule choose_rule() should pick from the totals of a calibration file."""
    rules = result["rules"]
    base = rules[0]["package_recall"]["caught"]
    total = rules[0]["package_recall"]["total"]
    if total == 0 or rules[0]["false_alarms"] is None:
        return "R1"
    allowed = [(r["false_alarms"]["flagged"], r["k"], -r["package_recall"]["caught"], i, r["rule"])
               for i, r in enumerate(rules)
               if 100.0 * (base - r["package_recall"]["caught"]) / total <= tolerance + 1e-9]
    return min(allowed)[4]


def column(rows, sample, held, rule):
    """Returns the sum of one rule's CSV column over one sample."""
    return sum(int(r[rule]) for r in rows if r["sample"] == sample and r["held_out"] == held)


def check_totals(label, result, rows):
    """Checks that the totals of a calibration file are those of its CSV."""
    same = result["group_holdout_equals_package_holdout"]
    good = True
    for r in result["rules"]:
        rule = r["rule"]
        caught = column(rows, "malware", "name", rule)
        good &= r["package_recall"]["caught"] == caught
        good &= r["group_recall"]["caught"] == (caught if same else column(rows, "malware", "group", rule))
        if result["benign_references"] is not None:
            good &= r["false_alarms"]["flagged"] == column(rows, "benign", "name", rule)
        for key in ("package_recall", "group_recall", "false_alarms"):
            rate = r[key]
            if rate is None:
                continue
            hits = rate.get("caught", rate.get("flagged"))
            low, high = rate["interval"]
            good &= abs(rate["percent"] - 100.0 * hits / rate["total"]) < 0.001
            good &= low - 0.001 <= rate["percent"] <= high + 0.001
    good &= [r["rule"] for r in result["rules"]] == [rule for rule, _ in RULES]
    check(good, label + ": totals, percentages and intervals agree with the CSV")


def without_seconds(result):
    """Returns result without its run time."""
    return {k: v for k, v in result.items() if k != "seconds"}


def read_bytes(name):
    """Returns the bytes of one output file."""
    with open(out(name), "rb") as f:
        return f.read()


def check_flat():
    """Runs the main calibration and everything that must agree with it."""
    result, rows = calibrate("calibration", extra=["--sample", "1000"])
    malware = [r for r in rows if r["sample"] == "malware"]
    benign = [r for r in rows if r["sample"] == "benign"]
    check(len(malware) == len(os.listdir(REFS)) and len(benign) == len(os.listdir(BENIGN)),
          "--sample 1000 takes every package (%d malware, %d benign)" % (len(malware), len(benign)))
    check(result["sample"] == {"requested": 1000, "malware": len(malware), "benign": len(benign)}, "sample sizes")
    check(result["group_holdout_equals_package_holdout"] is True, "flat layout: group hold-out equals package")
    check(not any(r["held_out"] == "group" for r in rows), "flat layout: no separate group rows")
    check(any(r["R1"] == "1" and r["R2"] == "0" for r in malware), "some package is flagged by R1 and not by R2")
    check(any(r["R3"] == "1" for r in malware), "some malware package is flagged by R3")
    check(len({tuple(column(rows, s, "name", rule) for s in ("malware", "benign")) for rule, _ in RULES}) > 2,
          "the rules measure differently")
    check_totals("flat", result, rows)
    check(result["rule"] == expected_choice(result, 1.0), "chosen rule %s follows choose_rule" % result["rule"])
    check(result["k"] == dict(RULES)[result["rule"]]
          and result["statistic"] == ("mean" if result["rule"][0] == "M" else "kth"), "k and statistic of the rule")

    again, _ = calibrate("calibration_again", extra=["--sample", "1000"])
    check(without_seconds(again) == without_seconds(result)
          and read_bytes("calibration_again.csv") == read_bytes("calibration.csv"),
          "same seed gives identical output apart from seconds")
    for threads in ("1", "4"):
        other, _ = calibrate("calibration_j" + threads, extra=["--sample", "1000", "-j", threads])
        check(without_seconds(other) == without_seconds(result)
              and read_bytes("calibration_j%s.csv" % threads) == read_bytes("calibration.csv"),
              "-j %s gives the same result" % threads)
    wide, _ = calibrate("calibration_t100", extra=["--sample", "1000", "--recall-tolerance", "100"])
    check(wide["rule"] == expected_choice(wide, 100.0), "tolerance 100 chooses %s by choose_rule" % wide["rule"])

    few, few_rows = calibrate("sample3", extra=["--sample", "3", "--seed", "7"])
    picked = [r["package"] for r in few_rows if r["sample"] == "malware"]
    check(few["sample"] == {"requested": 3, "malware": 3, "benign": 3} and len(picked) == 3
          and len(set(picked)) == 3 and len(few_rows) == 6, "--sample 3 samples 3 of each")
    full = {(r["sample"], r["package"]): r for r in rows}
    check(all(full[(r["sample"], r["package"])] == r for r in few_rows),
          "a sampled package gets the same verdicts as in the full run")

    alone, alone_rows = calibrate("no_benign", benign=None, extra=["--sample", "1000"])
    check(alone["rule"] == "R1" and alone["benign_references"] is None
          and all(r["false_alarms"] is None for r in alone["rules"]), "without -B: R1 and false_alarms null")
    check(not any(r["sample"] == "benign" for r in alone_rows), "without -B: no benign rows")

    files = rule_files("calibration", result)
    leave_one_out("flat", rows, files)
    plain = [scan(REFS, BENIGN, os.path.join(REFS, f))[0] for f in sorted(os.listdir(REFS))]
    r1 = [scan(REFS, BENIGN, os.path.join(REFS, f), files["R1"])[0] for f in sorted(os.listdir(REFS))]
    check([p["flagged"] for p in plain] == [p["flagged"] for p in r1]
          and all(p["rule"] == "R1" for p in r1) and not any("rule" in p for p in plain),
          "scan -C with R1 flags what scan without -C flags")
    e2 = scan(REFS, BENIGN, os.path.join(REFS, "e2@1.0.0"), files["M5"])[0]
    check(any("#payload" in c["file"] for c in e2["chunks"]), "the reference with a payload really has a payload file")
    tiny = scan(REFS, BENIGN, os.path.join(REFS, "tiny1@1.0.0"), files["R1"])[0]
    check(tiny.get("low_confidence") is True, "the tiny package really takes the short-chunk fallback")
    return files


def check_shapes():
    """Calibrates the shape layout and repeats both hold-outs by physical removal."""
    result, rows = calibrate("shapes", refs=SHAPED, extra=["--sample", "1000"])
    check(result["group_holdout_equals_package_holdout"] is False, "shape layout: hold-outs differ")
    check(all(r["group_recall"]["caught"] <= r["package_recall"]["caught"] for r in result["rules"]),
          "shape layout: group recall <= package recall for every rule")
    check(any(r["group_recall"]["caught"] < r["package_recall"]["caught"] for r in result["rules"]),
          "shape layout: group recall is lower for some rule")
    check(any(r["group_recall"]["caught"] > 0 for r in result["rules"]), "shape layout: group recall is not 0")
    check_totals("shape", result, rows)
    check(result["rule"] == expected_choice(result, 1.0), "shape layout: chosen rule %s" % result["rule"])
    leave_one_out("shape", rows, rule_files("shapes", result))


def check_changed(files):
    """Checks that scan -C warns only when a reference folder no longer matches the calibration."""
    refs, benign = os.path.join(HERE, "changed", "refs"), os.path.join(HERE, "changed", "benign")
    shutil.rmtree(os.path.join(HERE, "changed"), ignore_errors=True)
    shutil.copytree(REFS, refs)
    shutil.copytree(BENIGN, benign)
    package = os.path.join(REFS, "a1@1.0.0")
    calibration = out("calibration.json")
    stderr = scan(refs, benign, package, calibration)[1]
    check("changed since" not in stderr, "unchanged copies: no warning")
    target = os.path.join(refs, "e1@1.0.0", "index.js")
    with open(target, "a", newline="\n") as f:
        f.write("let changed = 1;\n")
    stderr = scan(refs, benign, package, calibration)[1]
    check("the malware references changed" in stderr and "the benign references changed" not in stderr,
          "a changed malware file warns about the malware references only")
    target = os.path.join(benign, "plain1@1.0.0", "index.js")
    with open(target, "a", newline="\n") as f:
        f.write("let changed = 1;\n")
    stderr = scan(refs, benign, package, calibration)[1]
    check("the benign references changed" in stderr, "a changed benign file warns about the benign references")
    stderr = scan(REFS, BENIGN, package, out("no_benign.json"))[1]
    check("the benign references changed" in stderr, "-B given to a calibration made without it warns")


CANDIDATES = [(10 + 5 * i) / 100.0 for i in range(12)]
AST_COLUMNS = ["ast_%.2f" % t for t in CANDIDATES]


def expected_threshold(result, tolerance):
    """Returns the AST threshold choose_ast_threshold() should pick from the totals of a calibration file."""
    ast = result["ast"]
    base = ast["base"]
    if base["package_recall"]["total"] == 0 or base["false_alarms"] is None:
        return None
    limit = base["false_alarms"]
    allowed = [(-c["package_recall"]["caught"], c["threshold"]) for c in ast["candidates"]
               if 100.0 * (c["false_alarms"]["flagged"] - limit["flagged"]) / limit["total"] <= tolerance + 1e-9]
    if not allowed or -min(allowed)[0] <= base["package_recall"]["caught"]:
        return None
    return min(allowed)[1]


def check_ast_totals(label, result, rows, tolerance=1.0):
    """Checks the "ast" object of a calibration file against its CSV and recomputes the choice."""
    ast = result["ast"]
    rule = result["rule"]
    benign = result["benign_references"] is not None
    good = list(result)[-1] == "ast" and [c["threshold"] for c in ast["candidates"]] == CANDIDATES
    good &= ast["margin"] == 0.07 and ast["min_bytes"] == 256 and ast["alarm_tolerance"] == tolerance
    good &= list(rows[0])[-12:] == AST_COLUMNS
    for counts, key in [(ast["base"], rule)] + list(zip(ast["candidates"], AST_COLUMNS)):
        good &= counts["package_recall"]["caught"] == column(rows, "malware", "name", key)
        if benign:
            good &= counts["false_alarms"]["flagged"] == column(rows, "benign", "name", key)
        else:
            good &= counts["false_alarms"] is None
    check(good, label + ": the ast object agrees with the CSV columns")
    steps = [[int(r[k]) for k in [rule] + AST_COLUMNS] for r in rows]
    check(all(s == sorted(s) for s in steps), label + ": a higher AST threshold never flags less")
    check(ast["threshold"] == expected_threshold(result, tolerance),
          "%s: AST threshold %s follows choose_ast_threshold" % (label, ast["threshold"]))


def check_ast_removal(layout, result, rows, rule_file):
    """Scans CSV rows with their package physically removed and -a at a few thresholds, and compares."""
    jobs = []
    for row in rows:
        refs, benign, package = held_out(layout, row)
        for t in (0.10, 0.30, 0.50, 0.65):
            jobs.append((row, t, refs, benign, package))
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        reports = list(pool.map(lambda j: scan(j[2], j[3], j[4], rule_file, ["-a", "%.2f" % j[1]])[0], jobs))
    wrong = ["%s %s %s at %.2f" % (j[0]["sample"], j[0]["held_out"], j[0]["package"], j[1])
             for j, got in zip(jobs, reports) if int(j[0]["ast_%.2f" % j[1]]) != int(got["flagged"])]
    for line in wrong[:20]:
        print("  differs: " + line)
    check(not wrong, "%s layout: %d leave-one-out scans with -a under rule %s equal the ast_ columns, %d differ"
          % (layout, len(jobs), result["rule"], len(wrong)))
    check(all(r["ast_threshold"] == j[1] for j, r in zip(jobs, reports)), layout + " layout: the view was on")


def without_ast(result, rows):
    """Returns a calibration with its AST view measurements and the run time taken out."""
    plain = {k: v for k, v in without_seconds(result).items() if k != "ast"}
    return plain, [{k: v for k, v in r.items() if k not in AST_COLUMNS} for r in rows]


def check_ast():
    """Runs calibrate with --ast 1 on the three reference layouts and everything that must agree with it."""
    for layout, refs, benign, name in (("flat", REFS, BENIGN, "calibration"), ("shape", SHAPED, BENIGN, "shapes"),
                                       ("rewritten", REWRITTEN, REWRITTEN_BENIGN, "rewritten")):
        plain, plain_rows = calibrate(name + "_plain", refs=refs, benign=benign,
                                      extra=["--sample", "1000", "--ast", "0"])
        result, rows = calibrate(name + "_ast", refs=refs, benign=benign, extra=["--sample", "1000", "--ast", "1"])
        check("ast" not in plain and not any(k.startswith("ast_") for k in plain_rows[0]),
              layout + " layout: without --ast 1 there is no ast object and no ast column")
        check(without_ast(result, rows) == (without_seconds(plain), plain_rows),
              layout + " layout: --ast 1 changes nothing else")
        check_ast_totals(layout, result, rows)
        check_ast_removal(layout, result, rows, rule_files(name + "_ast_rules", plain)[plain["rule"]])
        report, stderr = scan(refs, benign, os.path.join(REFS, "a1@1.0.0"), out(name + "_ast.json"))
        check(report.get("ast_threshold") == result["ast"]["threshold"] and "warning" not in stderr,
              layout + " layout: scan -C takes the file's AST threshold and gives no warning")

    one, one_rows = calibrate("calibration_ast_j1", extra=["--sample", "1000", "--ast", "1", "-j", "1"])
    four, four_rows = calibrate("calibration_ast_j4", extra=["--sample", "1000", "--ast", "1", "-j", "4"])
    check(without_seconds(one) == without_seconds(four) and one_rows == four_rows
          and read_bytes("calibration_ast_j1.csv") == read_bytes("calibration_ast_j4.csv"),
          "--ast 1: -j 1 and -j 4 give the same result")
    wide, wide_rows = calibrate("calibration_ast_t100",
                                extra=["--sample", "1000", "--ast", "1", "--alarm-tolerance", "100"])
    check_ast_totals("alarm tolerance 100", wide, wide_rows, 100.0)
    alone, alone_rows = calibrate("no_benign_ast", benign=None, extra=["--sample", "1000", "--ast", "1"])
    check_ast_totals("without -B", alone, alone_rows)
    check(alone["ast"]["threshold"] is None, "without -B: the AST view stays off")


def check_names():
    """
    Checks calibrate with fixed and with hidden names: what the file says about
    them, that scan -C warns when it reads the other kind, and the verdicts with
    fixed names against physical removal.
    """
    package = os.path.join(REFS, "a1@1.0.0")
    hidden, _ = calibrate("names_hidden", extra=["--sample", "1000", "--fixed-names", "0"])
    fixed, rows = calibrate("names_fixed", extra=["--sample", "1000", "--fixed-names", "1", "--ast", "1"])
    check("names" not in hidden and fixed["names"] == "fixed", "calibrate writes names only when they are fixed")
    check(hidden["malware_references"] == fixed["malware_references"], "the fingerprint of the references does not depend on names")
    for name, own, other in (("names_hidden", "0", "1"), ("names_fixed", "1", "0")):
        file = out(name + ".json")
        check("warning" not in scan(REFS, BENIGN, package, file, ["--fixed-names", own])[1], name + ": no warning with the same names")
        warned = "was made with --fixed-names %s, this scan uses --fixed-names %s" % (own, other)
        check(warned in scan(REFS, BENIGN, package, file, ["--fixed-names", other])[1], name + ": the other kind of names warns")
    check_totals("fixed names", fixed, rows)
    plain = {k: v for k, v in fixed.items() if k != "ast"}
    leave_one_out("flat", rows, rule_files("names_fixed", plain), ["--fixed-names", "1"])


def check_arguments():
    """Checks the exit status of bad arguments and of corrupt calibration files."""
    target = out("unused.json")
    package = os.path.join(REFS, "a1@1.0.0")
    cases = [
        ("--sample 0", ["calibrate", "--sample", "0", "-o", target, REFS]),
        ("--sample abc", ["calibrate", "--sample", "abc", "-o", target, REFS]),
        ("--sample -1", ["calibrate", "--sample", "-1", "-o", target, REFS]),
        ("--recall-tolerance x", ["calibrate", "--recall-tolerance", "x", "-o", target, REFS]),
        ("--recall-tolerance 101", ["calibrate", "--recall-tolerance", "101", "-o", target, REFS]),
        ("--seed x", ["calibrate", "--seed", "x", "-o", target, REFS]),
        ("-j 0", ["calibrate", "-j", "0", "-o", target, REFS]),
        ("an unknown option", ["calibrate", "--nope", "1", REFS]),
        ("no references", ["calibrate"]),
        ("-B but no references", ["calibrate", "-B", BENIGN]),
        ("two reference folders", ["calibrate", "-o", target, REFS, BENIGN]),
        ("-C without --mode known or -t", ["-C", out("calibration.json"), REFS, package]),
    ]
    for label, args in cases:
        check(run(args).returncode == 2, "exit 2 for " + label)
    fit = ["scan", "--mode", "known", "-C", out("calibration.json"), "-B", BENIGN]
    check("warning" not in run(fit + [REFS, package]).stderr, "the calibrated scan itself gives no warning")
    for option, value in (("-t", "0.9"), ("-G", "0.2"), ("-M", "0"), ("-p", "99"), ("-q", "99")):
        check("made with other thresholds" in run(fit + [option, value, REFS, package]).stderr,
              "%s %s after --mode known warns" % (option, value))
    corrupt = out("corrupt.json")
    for label, text in (("text", "not json\n"), ("a cut file", '{\n  "rule": "R2",\n'), ("an empty file", "")):
        with open(corrupt, "w", newline="\n") as f:
            f.write(text)
        p = run(["scan", "--mode", "known", "-C", corrupt, REFS, package])
        check(p.returncode == 1 and "not a calibration file" in p.stderr and not p.stdout,
              "exit 1 for a -C file holding " + label)
    check(run(["scan", "--mode", "known", "-C", out("absent.json"), REFS, package]).returncode == 1,
          "exit 1 for a missing -C file")
    check(run(["calibrate", "-o", target, os.path.join(HERE, "absent")]).returncode == 1,
          "exit 1 for a missing reference folder")


def main():
    """Runs every check and returns 0 when all pass."""
    shutil.rmtree(OUT, ignore_errors=True)
    os.makedirs(OUT)
    files = check_flat()
    check_shapes()
    check_changed(files)
    check_ast()
    check_names()
    check_arguments()
    print("ALL PASS" if ok else "SOME FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
