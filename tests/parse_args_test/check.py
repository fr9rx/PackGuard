import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
KNOWN_GRAMMAR = False
KNOWN_TRACE = True
KNOWN_SCRIPT_MODEL = True
KNOWN_FIXED_NAMES = True
KNOWN_WORD_POINTS = False
ok = True


def check(cond, msg):
    """Prints PASS or FAIL for one condition and records a failure."""
    global ok
    print(("PASS " if cond else "FAIL ") + msg)
    ok &= bool(cond)


def load(folder):
    """Returns the report of the short_norm test package in folder."""
    with open(os.path.join(HERE, folder, "short_norm@1.0.0.json"), encoding="utf-8") as f:
        return json.load(f)


def check_ast(r):
    """Checks how packguard parses -a, --ast and --alarm-tolerance and when a calibration file turns the view on."""
    on = {"good": 0.35, "zero": 0.0, "before_mode": 0.3, "with_n_and_t": 0.3, "file": 0.45, "a_before_file": 0.45,
          "a_after_file": 0.2, "a_before_v12": 0.2, "a_before_off": 0.2}
    for name, threshold in on.items():
        got = r["ast_" + name]
        check(got["code"] == 0 and got["ast"].get("ast_threshold") == threshold and got["ast_chunks"] == 1
              and "score_ast" in got["ast"] and "ast_flagged" in got["ast"],
              "%s: AST view on at %s" % (name.replace("_", " "), threshold))
    good = r["ast_good"]["ast"]
    check(good["ignored_small_ast_chunks"] == 1 and good["score_ast"] is None and good["ast_flagged"] is False,
          "a short AST chunk is left out as a normalised one is")
    for name in ("negative", "not_a_number", "nan", "empty", "trailing"):
        got = r["ast_" + name]
        check(got["code"] == 2 and got["error"] == "packguard: -a needs a number of 0 or more",
              "-a rejects %s" % name.replace("_", " "))
    for name in ("alone", "without_n", "without_t", "mode_new", "n_off_again"):
        got = r["ast_" + name]
        check(got["code"] == 2 and got["error"] == "packguard: -a needs --mode known or -n 1 -t",
              "-a without a normalised view and -t is a usage error: %s" % name.replace("_", " "))
    for name in ("v12_file", "off_file"):
        got = r["ast_" + name]
        check(got["code"] == 0 and got["ast"] == {} and got["ast_chunks"] is None,
              "%s leaves the AST view off" % name.replace("_", " "))
    got = r["ast_file_without_normalised"]
    check(got["code"] == 0 and got["ast"] == {} and any("AST threshold" in w for w in got["warnings"]),
          "a file's AST threshold without a normalised view warns and stays off")
    for name in ("two", "word", "negative"):
        got = r["calibrate_ast_" + name]
        check(got["code"] == 2 and got["error"] == "packguard: --ast needs a whole number from 0 to 1",
              "--ast rejects %s" % name)
    for name in ("word", "negative", "large", "nan", "empty"):
        got = r["calibrate_alarm_" + name]
        check(got["code"] == 2 and got["error"] == "packguard: --alarm-tolerance needs a number from 0 to 100",
              "--alarm-tolerance rejects %s" % name)


def check_clean(r):
    """Checks how scan and calibrate parse --clean."""
    accepted = {"only": "only", "both": "both", "off": None, "only_equals": "only", "both_equals": "both",
                "off_equals": None, "last_off": None, "last_both": "both", "before_mode": "only",
                "after_mode": "both", "scan_word": "only"}
    for name, mode in accepted.items():
        got = r["clean_" + name]
        check(got["code"] == 0 and got["mode"] == mode,
              "--clean %s: cleaning mode %s" % (name.replace("_", " "), mode or "off"))
    for name in ("word", "word_equals", "upper", "empty", "empty_equals", "trailing", "joined"):
        got = r["clean_" + name]
        check(got["code"] == 2 and "--clean" in got["error"], "--clean rejects %s" % name.replace("_", " "))
    check(r["clean_no_value"]["code"] == 2, "--clean without a value is a usage error")
    for name in ("word", "word_equals", "empty_equals"):
        got = r["calibrate_clean_" + name]
        check(got["code"] == 2 and "--clean" in got["error"], "calibrate --clean rejects %s" % name.replace("_", " "))
    check(r["calibrate_clean_no_value"]["code"] == 2, "calibrate --clean without a value is a usage error")


def check_switch(r, flag, key, known, needs_threshold=True):
    """
    Checks how a scan parses flag, whose results start with key and which known
    mode turns on or off, and that it is refused without a threshold if it needs one.
    """
    for name in ("on", "on_equals", "with_t"):
        check(r[key + name]["code"] == 0 and r[key + name]["on"], "%s %s: on" % (flag, name.replace("_", " ")))
    for name in ("known_default", "before_mode", "off_before_mode"):
        check(r[key + name]["code"] == 0 and r[key + name]["on"] == known,
              "%s %s: the default of known mode" % (flag, name.replace("_", " ")))
    for name in ("off", "off_equals", "last_off", "off_without_t", "t_default"):
        check(r[key + name]["code"] == 0 and not r[key + name]["on"], "%s %s: off" % (flag, name.replace("_", " ")))
    for name in ("two", "word", "empty", "empty_equals", "trailing", "no_value"):
        got = r[key + name]
        check(got["code"] == 2 and got["error"] == "packguard: %s needs 0 or 1" % flag,
              "%s rejects %s" % (flag, name.replace("_", " ")))
    check(r[key + "joined"]["code"] == 2, "%s1 is a bad option" % flag)
    got = r[key + "without_t"]
    if not needs_threshold:
        check(got["code"] == 0 and got["on"], "%s 1 works without a threshold" % flag)
        return
    check(got["code"] == 2 and got["error"] == "packguard: %s 1 needs --mode known or -t" % flag,
          "%s 1 without a threshold is a usage error" % flag)


def check_grammar(r):
    """Checks how a scan parses --grammar and that it never runs without the count model."""
    for name in ("on", "on_equals", "new_with_model", "with_t"):
        got = r["grammar_" + name]
        check(got["code"] == 0 and got["on"], "--grammar %s: on" % name.replace("_", " "))
    for name in ("off", "off_equals", "last_off", "known_model_off", "both_off", "before_mode_model_off"):
        got = r["grammar_" + name]
        check(got["code"] == 0 and not got["on"], "--grammar %s: off" % name.replace("_", " "))
    for name in ("known_default", "before_mode", "off_before_mode"):
        got = r["grammar_" + name]
        check(got["code"] == 0 and got["on"] == KNOWN_GRAMMAR, "--grammar %s: the default of known mode"
              % name.replace("_", " "))
    for name in ("model_off", "model_off_after", "new_alone", "alone"):
        got = r["grammar_" + name]
        check(got["code"] == 2 and got["error"] == "packguard: --grammar 1 needs --count-model 1",
              "--grammar 1 without the count model is a usage error: %s" % name.replace("_", " "))
    got = r["grammar_without_t"]
    check(got["code"] == 2 and got["error"] == "packguard: --count-model 1 needs --mode known or -t",
          "--grammar 1 without a threshold is a usage error")
    for name in ("two", "word", "empty", "empty_equals", "trailing", "no_value"):
        got = r["grammar_" + name]
        check(got["code"] == 2 and got["error"] == "packguard: --grammar needs 0 or 1",
              "--grammar rejects %s" % name.replace("_", " "))
    check(r["grammar_joined"]["code"] == 2, "--grammar1 is a bad option")


def main():
    """Checks how packguard parses -M and how --mode known sets it."""
    with open(os.path.join(HERE, "results.json"), encoding="utf-8") as f:
        r = json.load(f)

    for name in ("too_large", "negative", "not_a_number"):
        check(r[name]["code"] != 0 and "-M needs 0 to 16384" in r[name]["stderr"],
              "-M rejects %s" % name.replace("_", " "))
    check(r["largest"]["code"] == 0, "-M accepts the largest value, 16384")

    for name in ("known", "known_m0", "m0_then_known"):
        check(r[name]["code"] == 0, "%s run succeeded" % name)

    known = load("reports_known")
    cfg = next(c for c in known["normalized_chunks"] if c["file"] == "cfg.js")
    check(cfg["length"] < 256, "the test chunk is under 256 bytes")
    check(cfg.get("ignored") is True and known["ignored_small_norm_chunks"] == 1,
          "--mode known leaves normalised chunks under 256 bytes out")

    known_m0 = load("reports_known_m0")
    cfg0 = next(c for c in known_m0["normalized_chunks"] if c["file"] == "cfg.js")
    check("ignored" not in cfg0 and "ignored_small_norm_chunks" not in known_m0,
          "-M 0 after --mode known keeps every normalised chunk")

    before = load("reports_m0_then_known")
    cfgb = next(c for c in before["normalized_chunks"] if c["file"] == "cfg.js")
    check(cfgb.get("ignored") is True, "--mode known overrides an earlier -M")

    check_ast(r)
    check_clean(r)
    check_switch(r, "--script-rule", "rule_", True)
    check_switch(r, "--count-model", "count_", True)
    check_switch(r, "--trace", "trace_", KNOWN_TRACE)
    check_switch(r, "--script-model", "script_model_", KNOWN_SCRIPT_MODEL)
    check_switch(r, "--word-points", "words_", KNOWN_WORD_POINTS)
    check_switch(r, "--fixed-names", "names_", KNOWN_FIXED_NAMES, needs_threshold=False)
    for name in ("two", "word", "negative", "empty"):
        got = r["calibrate_names_" + name]
        check(got["code"] == 2 and got["error"] == "packguard: --fixed-names needs a whole number from 0 to 1",
              "calibrate --fixed-names rejects %s" % name)
    check_grammar(r)
    print("ALL PASS" if ok else "SOME FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
