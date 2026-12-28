import json
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
ok = True


def check(cond, msg):
    global ok
    print(("PASS " if cond else "FAIL ") + msg)
    ok &= bool(cond)


def load(folder, package):
    with open(os.path.join(HERE, folder, package + ".json"), encoding="utf-8") as f:
        return json.load(f)


def chunks(report):
    return {c["file"]: c for c in report["chunks"]}


def main():
    check(os.path.exists(os.path.join(HERE, "refs", "groupA", "evil@1.0.0", "index.js")),
          "test inputs were generated")

    mixed = load("reports", "mixed@1.0.0")
    c = chunks(mixed)
    check(c["tiny_stub.js"]["kind"] == "js", "tiny JavaScript chunk tagged js")
    check(c["tiny_stub.js"]["ignored"] is True, "tiny JavaScript chunk ignored")
    check(c["big.js"]["kind"] == "js" and "ignored" not in c["big.js"],
          "large JavaScript chunk kept")
    check(c["package.json"]["kind"] == "install_script", "package.json tagged install_script")
    check("ignored" not in c["package.json"], "short install script never ignored")
    check(c["package.json"]["threshold"] == 0.45, "install script uses the script threshold")
    check(c["big.js"]["threshold"] == 0.19, "JavaScript uses the JavaScript threshold")
    check(mixed["flagged"] is False, "mixed package is not flagged")
    check(mixed["score"] == c["big.js"]["ncd"], "package score comes from the kept chunk")
    check(mixed["ignored_small_chunks"] == 1, "one ignored small chunk counted")
    check("low_confidence" not in mixed, "mixed package is not low confidence")

    all_tiny = load("reports", "all_tiny@1.0.0")
    t = chunks(all_tiny)
    check(all_tiny.get("low_confidence") is True, "all-tiny package marked low confidence")
    check(all_tiny["ignored_small_chunks"] == 1, "all-tiny counts the smaller chunk as ignored")
    check("ignored" not in t["largest.js"],
          "largest chunk sets the fallback score")
    check(t["smaller.js"]["ignored"] is True, "smaller chunk stays ignored")
    check(all_tiny["score"] == t["largest.js"]["ncd"], "fallback score is the largest chunk")

    boundary = load("reports", "boundary@1.0.0")
    b = chunks(boundary)
    check("ignored" not in b["exact.js"], "a 256-byte chunk is kept")
    check("low_confidence" not in boundary, "boundary package is not low confidence")

    off = load("reports_m0", "all_tiny@1.0.0")
    o = chunks(off)
    check("ignored" not in o["smaller.js"], "-m 0 keeps every chunk")
    check("ignored_small_chunks" not in off, "-m 0 writes no ignored count")
    check(off["score"] == min(x["ncd"] for x in off["chunks"]), "-m 0 scores every chunk")

    with open(os.path.join(HERE, "short_norm_length.txt"), encoding="utf-8") as f:
        short_len = int(f.read())
    check(0 < short_len < 256, "short normalised chunk is under 256 bytes")

    def norm(report):
        return {c["file"]: c for c in report["normalized_chunks"]}

    m0 = load("reports_norm_m0", "short_norm@1.0.0")
    n0 = norm(m0)
    check(n0["cfg.js"]["flagged"] is True and "ignored" not in n0["cfg.js"],
          "-M 0: short normalised chunk is kept and flagged")
    check(m0["flagged"] is True, "-M 0: package flagged by the short normalised chunk alone")
    check(not any(c.get("flagged") and not c.get("ignored") for c in m0["chunks"]),
          "-M 0: no raw chunk sets the flag")
    check("ignored_small_norm_chunks" not in m0, "-M 0: no normalised ignored count")

    meq = load("reports_norm_meq", "short_norm@1.0.0")
    check("ignored" not in norm(meq)["cfg.js"] and meq["flagged"] is True,
          "-M equal to the chunk length keeps the chunk")

    above = load("reports_norm_mabove", "short_norm@1.0.0")
    na = norm(above)
    check(na["cfg.js"]["ignored"] is True, "-M one above the length marks the chunk ignored")
    check(na["cfg.js"]["flagged"] is True, "ignored chunk keeps its own flagged result")
    check("ignored" not in na["body.js"], "longer normalised chunk is kept")
    check(above["flagged"] is False, "package not flagged once the short chunk is ignored")
    check(above["ignored_small_norm_chunks"] == 1, "one normalised chunk counted as ignored")
    check(above["score_normalized"] == na["body.js"]["ncd"],
          "normalised score comes from the kept chunk only")
    check(above["normalized_match"]["file"] == na["body.js"]["match"],
          "normalised match comes from the kept chunk only")

    b0 = load("reports_norm_b_m0", "short_norm@1.0.0")
    babove = load("reports_norm_b_mabove", "short_norm@1.0.0")
    check(norm(b0)["cfg.js"]["flagged"] is False and b0["benign_vetoed"] == 1,
          "-B -M 0: the short chunk is vetoed and counted")
    check(babove["benign_vetoed"] == 0, "-B: an ignored normalised chunk is not counted as vetoed")

    names = ("script_only", "host_js", "host_js_native", "download")
    off, on, new, new_on = ({n: load(folder, n + "@1.0.0") for n in names} for folder in
                            ("reports_rule_off", "reports_rule_on", "reports_rule_new", "reports_rule_new_on"))
    check(not any(r["flagged"] for r in off.values()), "known mode without the script rule flags none of the four")
    check(not any(k.startswith("primitive") for r in off.values() for k in r),
          "without the script rule the report has no primitive fields")
    hit = on["script_only"]
    check(hit["flagged"] is True and hit["primitive_flagged"] is True and hit["primitive_hits"] == "net exec",
          "--script-rule 1 flags a package whose install script runs what it downloads")
    check(not any(c["flagged"] for c in hit["chunks"]), "that package is flagged by the rule alone")
    for n in ("host_js", "host_js_native"):
        check(on[n]["flagged"] is False and on[n]["primitive_flagged"] is False and on[n]["primitive_score"] == 0
              and on[n]["primitive_hits"] == "", "--script-rule 1 does not read the JavaScript of %s" % n)
        check(new[n]["primitive_flagged"] is True, "--mode new does flag the JavaScript of %s" % n)
    check(on["download"]["flagged"] is False and on["download"]["primitive_hits"] == "net",
          "an install script that only names an address is not flagged")

    def plain(report):
        return {k: v for k, v in report.items() if k != "seconds"}

    check(all(plain(new[n]) == plain(new_on[n]) for n in names), "--script-rule 1 changes nothing in --mode new")
    extra = {"primitive_score", "primitive_flagged", "primitive_hits", "flagged"}
    check(all({k: v for k, v in plain(on[n]).items() if k not in extra} ==
              {k: v for k, v in plain(off[n]).items() if k != "flagged"} for n in names),
          "apart from the rule's own fields and the verdict, the report stays the same")

    names = ("lookups", "plain", "no_js")
    off, on, new, new_on = ({n: load(folder, n + "@1.0.0") for n in names} for folder in
                            ("reports_count_off", "reports_count_on", "reports_count_new", "reports_count_new_on"))
    check(not any(k.startswith("count") for r in (off, new) for p in r.values() for k in p),
          "without the count model, and in --mode new, the report has no fields of it")
    hit = on["lookups"]
    check(hit["flagged"] is True and hit["count_flagged"] is True and hit["count_score"] > hit["count_threshold"],
          "--mode known flags a package the count model scores above its threshold")
    check(hit["count_match"]["file"] == "lib/table.js" and hit["count_match"]["tokens"] == 1024,
          "the report names the file and the window")
    check(off["lookups"]["flagged"] is False, "that package is flagged by the count model alone")
    check(on["plain"]["flagged"] is False and on["plain"]["count_flagged"] is False
          and on["plain"]["count_score"] < on["plain"]["count_threshold"], "plain code is not flagged")
    check(on["no_js"]["count_score"] is None and on["no_js"]["count_flagged"] is False
          and "count_match" not in on["no_js"], "a package without JavaScript has no count score")
    check(all(new_on[n].get("count_score") == on[n]["count_score"] for n in names),
          "--mode new --count-model 1 gives the same scores")
    fixed = {n: load("reports_count_fixed", n + "@1.0.0") for n in names}
    hit = fixed["lookups"]
    check(hit["count_flagged"] is True and hit["count_match"]["file"] == "lib/table.js" and hit["count_match"]["tokens"] == 256
          and hit["count_threshold"] != on["lookups"]["count_threshold"] and hit["names"] == "fixed",
          "with fixed names their own count model judges, with its own window and limit")
    check(fixed["plain"]["count_flagged"] is False and fixed["no_js"]["count_score"] is None,
          "that model does not flag plain code either and has no score without JavaScript")
    extra = {"count_score", "count_threshold", "count_flagged", "count_match", "flagged"}
    check(all({k: v for k, v in plain(on[n]).items() if k not in extra} ==
              {k: v for k, v in plain(off[n]).items() if k != "flagged"} for n in names),
          "apart from the model's own fields and the verdict, the report stays the same")

    goff, gon, gone = ({n: load(folder, n + "@1.0.0") for n in names} for folder in
                       ("reports_grammar_off", "reports_grammar_on", "reports_grammar_j1"))
    fields = {"count_grammar", "count_shapes"}
    check(not any(fields & set(p) for r in (off, goff) for p in r.values()),
          "without the grammar the report has no fields of it")
    check(all(p["count_grammar"] is True for p in gon.values()), "with it the report says that it was on")
    check(all(("count_shapes" in p) == p["count_flagged"] for p in gon.values()),
          "shapes are named for the packages the count model flags, and only for those")
    check(any(p["count_flagged"] for p in gon.values()), "one of the packages is flagged with the grammar")
    for n, p in gon.items():
        shapes = p.get("count_shapes", [])
        check(len(shapes) <= 5 and all(set(s) == {"shape", "bits", "times"} and s["shape"] and s["times"] >= 1
                                       and s["bits"] >= 0 for s in shapes)
              and [s["bits"] for s in shapes] == sorted((s["bits"] for s in shapes), reverse=True),
              "%s: at most 5 shapes, the heaviest first" % n)
    check(gon["no_js"]["count_score"] is None and gon["no_js"]["count_flagged"] is False,
          "a package without JavaScript has no count score with the grammar either")
    check(all(plain(gon[n]) == plain(gone[n]) for n in names), "1 and 3 threads give the same reports")
    extra |= fields
    check(all({k: v for k, v in plain(gon[n]).items() if k not in extra} ==
              {k: v for k, v in plain(goff[n]).items() if k not in extra} for n in names),
          "apart from the count model's fields and the verdict, the grammar changes nothing")

    names = ("lookup", "download", "message", "starter", "bytes", "no_script")
    off, on, bare, new, one = ({n: load(folder, n + "@1.0.0") for n in names} for folder in
                               ("reports_scripts_off", "reports_scripts_on", "reports_scripts_no_rule",
                                "reports_scripts_new", "reports_scripts_j1"))
    check(not any("script_model" in r for r in off.values()), "without the model of install scripts no field of it")
    answers = {n: r["script_model"] for n, r in on.items()}
    hit = answers["lookup"]
    check(hit["flagged"] is True and hit["score"] > hit["threshold"] and on["lookup"]["flagged"] is True,
          "a command that sends the user's name away is flagged by the model")
    hit = answers["download"]
    check(hit["flagged"] is False and hit["keywords"] is True and on["download"]["primitive_hits"] == "net exec"
          and on["download"]["primitive_flagged"] is True and on["download"]["flagged"] is False,
          "the keywords only explain, they have no vote")
    check(off["download"]["primitive_flagged"] is True and off["download"]["flagged"] is True,
          "without the model the keywords vote")
    check(not answers["message"]["flagged"] and answers["message"]["score"] < answers["message"]["threshold"]
          and on["message"]["flagged"] is False, "a message is not flagged")
    for n in ("starter", "no_script"):
        check(answers[n]["score"] is None and answers[n]["flagged"] is False and "text" not in answers[n],
              n + ": no commands to judge, no score")
    check('" \\ ' in answers["bytes"]["text"] and answers["bytes"]["text"].isprintable() is False
          and "\ufffd" in answers["bytes"]["text"], "quotes, control characters and bytes that are no UTF-8 are written safely")
    check(all(bare[n]["script_model"]["score"] == answers[n]["score"] and new[n]["script_model"]["score"] == answers[n]["score"]
              for n in names), "the score does not depend on the mode or on --script-rule")
    check(bare["lookup"]["flagged"] is True and "primitive_score" not in bare["lookup"],
          "the model works without --script-rule")
    check(all(plain(on[n]) == plain(one[n]) for n in names), "1 and 2 threads give the same reports")
    extra = {"script_model", "flagged"}
    check(all({k: v for k, v in plain(on[n]).items() if k not in extra} ==
              {k: v for k, v in plain(off[n]).items() if k not in extra} for n in names),
          "apart from its own field and the verdict, the report stays the same")

    names = ("words", "one_word", "variables", "no_js", "empty", "names")
    off, on, one, bare, both = ({n: load(folder, n + "@1.0.0") for n in names} for folder in
                                ("reports_words_off", "reports_words_on", "reports_words_j1", "reports_words_no_model",
                                 "reports_words_names"))
    check(not any("word_points" in r or "names" in r for r in off.values()), "without the points and fixed names no field of them")
    answers = {n: r["word_points"] for n, r in on.items()}
    found = {w["word"]: w["kind"] for w in answers["words"]["words"]}
    check(found == {"userInfo": "name", "dns": "module", "execSync": "name"},
          "names and modules are found in all files and told apart")
    check(answers["words"]["flagged"] and on["words"]["flagged"] and not off["words"]["flagged"],
          "a package is flagged by its telling words alone")
    check([w["word"] for w in answers["one_word"]["words"]] == ["execSync"] and not answers["one_word"]["flagged"]
          and not on["one_word"]["flagged"], "running a command alone is not enough")
    for n, a in answers.items():
        points = [w["points"] for w in a["words"]]
        check(points == sorted(points, reverse=True) and all(p > 0 for p in points) and abs(sum(points) - (a["score"] or 0)) < 0.01
              and len({(w["word"], w["kind"]) for w in a["words"]}) == len(points)
              and a["flagged"] == ((a["score"] or 0) > a["threshold"]), n + ": each word once, heaviest first, adding up to the score")
        check(not a["flagged"] or on[n]["flagged"], n + ": enough points flag the package")
    check("execSync" not in {w["word"] for w in answers["variables"]["words"]}, "a variable called execSync is no telling word")
    check(all(answers[n]["score"] is None and answers[n]["words"] == [] for n in ("no_js", "empty")),
          "without JavaScript there is no score")
    check(all(plain(on[n]) == plain(one[n]) for n in names), "1 and 2 threads give the same reports with points")
    check(all(bare[n]["word_points"] == answers[n] == both[n]["word_points"] for n in names),
          "the points depend neither on the count model nor on --fixed-names")
    extra = {"word_points", "flagged"}
    check(all({k: v for k, v in plain(on[n]).items() if k not in extra} ==
              {k: v for k, v in plain(off[n]).items() if k not in extra} for n in names),
          "apart from their own field and the verdict, the points change nothing, not even the count model's score")

    off, on, above, new = ({n: load(folder, n + "@1.0.0") for n in names} for folder in
                           ("reports_names_off", "reports_names_on", "reports_names_above", "reports_names_new"))
    check(all("names" not in r for r in off.values()) and all(r["names"] == "fixed" for r in on.values()),
          "the report says when names were fixed")
    a, b = off["names"]["normalized_chunks"][0], on["names"]["normalized_chunks"][0]
    check(a["ncd"] == b["ncd"] and b["match"].endswith("same@1.0.0/cfg.js"),
          "with fixed names the code that uses the same functions is the closest")
    check(b["length"] > 40 > a["length"] > 0 and above["names"]["normalized_chunks"][0].get("ignored") is True,
          "-M compares the length that the code has with hidden names")
    check(all("normalized_chunks" not in r and "names" not in r for r in new.values()),
          "--mode new has no normalised view with fixed names either, and the report does not say it had")
    print("ALL PASS" if ok else "SOME FAILED")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
