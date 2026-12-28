import json, sys
d = sys.argv[1]
ok = True
def check(cond, msg):
    global ok
    print(("PASS " if cond else "FAIL ") + msg)
    ok &= bool(cond)

def load(name):
    raw = open(f"{d}/{name}", "rb").read()
    return json.loads(raw.decode("utf-8", errors="strict"))

a = load("all_chunks.json")
src = {n: open(f"{d}/{n}", "rb").read() for n in ["escapes.txt", "utf8_valid.txt", "utf8_cut_end.txt", "utf8_invalid.txt"]}
check(a["package"] == '@scope/pkg"q' and a["version"] == "1.0.0", "package/version escaped")
check(a["score"] == 0.0 and a["ignored_small_chunks"] == 2 and a["low_confidence"] is True,
      "score, ignored count, low confidence")
check(a["threshold"] == 0.5 and a["flagged"] is True, "threshold, flagged")
check(a["seconds"] == 1.5, "seconds written")
check(len(a["chunks"]) == 4, "four chunks")
c = {x["file"]: x for x in a["chunks"]}
check(c["escapes.txt"]["text"] == src["escapes.txt"].decode(), "escapes round-trip exactly")
check(c["utf8_valid.txt"]["text"] == src["utf8_valid.txt"].decode(), "valid UTF-8 round-trips exactly")
check(c["utf8_cut_end.txt"]["text"] == "ends mid emoji ��", "cut sequence -> two U+FFFD")
check(c["utf8_invalid.txt"]["text"] == "ff:� overlong:�� surrogate:��� above:���� lone_cont:� ok",
      "invalid bytes -> one U+FFFD each")
check(c["utf8_invalid.txt"]["match"] == {"file": 'ref"dir\\x.js', "start": 8192}, "match object without package")
check(c["escapes.txt"]["match"] == {"file": 'ref"dir\\x.js', "package": "pkg@1.0.0", "start": 8192}, "match object with package")
check(a["matched_packages"] == [{"package": "boby_parser@2.2.0", "group": "be8164d46ffb", "ncd": 0.3187, "chunks": 7},
                                {"package": 'x"y', "group": "g", "ncd": None, "chunks": 1}], "matched_packages list")
check([x["start"] for x in a["chunks"]] == [0, 4096, 8192, 12288], "chunk starts")
check([x["ncd"] for x in a["chunks"]] == [0.0, 0.25, 0.5, 0.75], "chunk ncd values")
check([x["kind"] for x in a["chunks"]] == ["install_script", "js", "js", "js"], "chunk kinds")
check([x.get("ignored", False) for x in a["chunks"]] == [False, False, False, True], "chunk ignored flags")
check([x["threshold"] for x in a["chunks"]] == [0.45, 0.5, 0.5, 0.5], "per-chunk thresholds")
check([x["flagged"] for x in a["chunks"]] == [True, False, False, False], "per-chunk flags")

e = load("no_chunks.json")
check(e["score"] is None and e["flagged"] is False and e["chunks"] == [], "no chunks: null score, not flagged")
n = load("non_finite.json")
check(n["score"] is None and n["chunks"][0]["ncd"] is None and "threshold" not in n and n["chunks"][0]["text"] == "", "non-finite -> null, no threshold keys")
check(n["seconds"] is None, "non-finite seconds -> null")
u = load("not_flagged.json")
check(u["flagged"] is False and u["score"] == 0.9, "score above threshold not flagged")
check("seconds" not in u and "seconds" not in e, "seconds omitted when not set")
check(e["matched_packages"] == [] and "matched_packages" not in u, "matched_packages empty or omitted")
m = load("norm_ignored.json")
nc = {x["file"]: x for x in m["normalized_chunks"]}
check(m["ignored_small_norm_chunks"] == 1 and "ignored_small_chunks" not in m,
      "normalised ignored count written apart from the raw count")
check(nc["short.js"]["ignored"] is True and nc["short.js"]["flagged"] is True,
      "ignored normalised chunk keeps its own flagged result")
check("ignored" not in nc["long.js"], "kept normalised chunk has no ignored key")
check("ignored_small_norm_chunks" not in a and "ignored_small_norm_chunks" not in u,
      "normalised ignored count omitted when zero")
q = load("rules.json")
qc = {x["file"]: x for x in q["chunks"]}
qn = {x["file"]: x for x in q["normalized_chunks"]}
check(q["rule"] == "M2", "rule written")
check(qc["judged.js"]["rule_ncd"] == 0.5 and qc["judged.js"]["ncd"] == 0.125, "rule_ncd number beside ncd")
check("rule_ncd" in qc["few.js"] and qc["few.js"]["rule_ncd"] is None, "rule_ncd of DBL_MAX -> null")
check(qn["judged.js"]["rule_ncd"] == 0.3125, "normalised rule_ncd number")
check("rule_ncd" in qn["few.js"] and qn["few.js"]["rule_ncd"] is None, "normalised rule_ncd of DBL_MAX -> null")
check(qc["judged.js"]["near"] == [{"group": 'group"a', "ncd": 0.125}, {"group": "groupb", "ncd": 0.5}],
      "near list on a raw chunk")
check(qn["judged.js"]["near"] == [{"group": 'group"a', "ncd": 0.125}], "near list on a normalised chunk")
check("near" not in qc["few.js"] and "near" not in qn["few.js"], "no near key without near groups")
unset = [a, e, n, u, m]
check(all("rule" not in r for r in unset), "no rule key when unset")
view = [x for r in unset for x in r["chunks"] + r.get("normalized_chunks", [])]
check(len(view) > 0 and all("rule_ncd" not in x and "near" not in x for x in view),
      "no rule_ncd or near keys when unset")
t = load("ast_chunks.json")
keys = list(t)
check(keys == ["package", "version", "score", "score_normalized", "score_ast", "score_view", "normalized_match",
               "ast_match", "ignored_small_norm_chunks", "ignored_small_ast_chunks", "threshold", "flagged",
               "ast_threshold", "ast_flagged", "rule", "chunks", "normalized_chunks", "ast_chunks"],
      "AST view on: field names and order")
check(t["score_ast"] == 0.125 and t["ast_threshold"] == 0.35 and t["ast_flagged"] is True
      and t["ignored_small_ast_chunks"] == 1, "AST view on: score, threshold, flagged, ignored count")
check(t["ast_match"] == {"file": 'am"q.js', "package": "evil@1.0.0", "start": 4096, "ncd": 0.125}, "ast_match")
check(t["ast_chunks"] == [
    {"file": "a.js", "start": 0, "length": 300, "ncd": 0.125, "rule_ncd": 0.25, "match": "m.js", "benign_ncd": 0.75,
     "benign_match": "b.js", "threshold": 0.35, "flagged": True, "near": [{"group": "groupa", "ncd": 0.125}]},
    {"file": "s.js", "start": 0, "length": 24, "ncd": 0.0, "match": "m.js", "threshold": 0.35, "flagged": False,
     "ignored": True}], "ast_chunks entries")
z = load("ast_none.json")
check(z["score_ast"] is None and z["ast_threshold"] == 0.4 and z["ast_flagged"] is False and z["ast_chunks"] == [],
      "AST view on, nothing counted: null score, not flagged, empty list")
check("ast_match" not in z and "ignored_small_ast_chunks" not in z and "normalized_chunks" not in z,
      "AST view on, nothing counted: no match, ignored count or normalised list")
off = load("ast_off.json")
check(not any("ast" in k for k in off) and list(off) == [k for k in keys if "ast" not in k],
      "AST view off: no AST field, the rest unchanged")
check(all(not any("ast" in k for k in r) for r in [a, e, n, u, m, q]), "no AST key in the other reports")
w = load("words.json")
check(w["word_points"] == {"score": 4.75, "threshold": 4.5, "flagged": True, "words": [
    {"word": "child_process", "kind": "module", "points": 3.25}, {"word": "web address", "kind": "string", "points": 1.5}]},
      "word_points with its words in the given order")
check(w["names"] == "fixed" and list(w).index("names") < list(w).index("word_points"), "names says that they were fixed")
w = load("words_none.json")
check(w["word_points"] == {"score": None, "threshold": 4.5, "flagged": False, "words": []} and "names" not in w,
      "word_points without JavaScript: null score, no words")
check(all("word_points" not in r and "names" not in r for r in [a, e, n, u, m, q, t]), "neither key in the other reports")
print("ALL PASS" if ok else "SOME FAILED")
sys.exit(0 if ok else 1)
