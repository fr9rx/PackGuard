import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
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

    print("ALL PASS" if ok else "SOME FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
