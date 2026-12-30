import json
import random
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
MADE = HERE / "made"
RULE = "rule a { %s condition: %s }"
WRONG = [
    ("rool a { condition: xor }", 1, 1, "has to start with"),
    ("rule { condition: xor }", 1, 6, "name of the rule"),
    ("rule 1a { condition: xor }", 1, 6, "name of the rule"),
    ("rule a.b { condition: xor }", 1, 6, "name of the rule"),
    ("rule a condition: xor }", 1, 8, "a { is missing"),
    ("rule a { }", 1, 10, "condition"),
    ("rule a { condition: }", 1, 21, "name of an action"),
    ("rule a { condition: xor", 1, 24, "end of the rule"),
    ("rule a { condition: xor xor }", 1, 25, "end of the rule"),
    ("rule a { condition: fly.away }", 1, 21, "no action of this name"),
    ("rule a { condition: xor -> }", 1, 28, "name of an action is missing"),
    ("rule a { condition: xor at }", 1, 28, "load"),
    ("rule a { condition: (xor }", 1, 26, "a ) is missing"),
    ("rule a { condition: $a }", 1, 21, "no text of this name"),
    ("rule a { condition: any of them }", 1, 21, "not that many"),
    ("rule a { condition: not }", 1, 25, "name of an action"),
    ("rule a { condition: actions }", 1, 29, "a < is missing"),
    ("rule a { condition: actions < }", 1, 31, "a number from 1 to 64"),
    ("rule a { condition: actions < 0 }", 1, 31, "a number from 1 to 64"),
    ("rule a { condition: actions < 65 }", 1, 31, "a number from 1 to 64"),
    ("rule a { condition: actions < 1x }", 1, 31, "a number from 1 to 64"),
    ("rule a { condition: actions < 99999999999 }", 1, 31, "a number from 1 to 64"),
    (RULE % ('strings: $a = "abc"', "2 of them"), None, None, "not that many"),
    (RULE % ('strings: $a = "abc"', "0 of them"), None, None, "not that many"),
    (RULE % ('strings: $a = "abc"', "1 of ($b*)"), None, None, "no text of this name"),
    (RULE % ('strings: $a = "abc"', "1 of $a"), None, None, "in brackets"),
    (RULE % ('strings: $a = "ab"', "$a"), 1, 24, "3 to 1,024"),
    (RULE % ('strings: $a = ""', "$a"), 1, 24, "3 to 1,024"),
    (RULE % ('strings: $a = "%s"' % ("x" * 1025), "$a"), 1, 24, "3 to 1,024"),
    (RULE % ('strings: $a = "abc', "$a"), 1, 24, "second"),
    (RULE % ('strings: $a = "ab\\qc"', "$a"), 1, 28, "mean something"),
    (RULE % ('strings: $a = "ab\\x4"', "$a"), 1, 28, "mean something"),
    (RULE % ('strings: $a = /abc', "$a"), 1, 24, "second /"),
    (RULE % ('strings: $a = /ab(c/', "$a"), 1, 29, "without its )"),
    (RULE % ('strings: $a = /a*/', "$a"), None, None, "empty text"),
    (RULE % ('strings: $a = "abc" in space', "$a"), 1, 33, "code, original, commands, names or manifest"),
    (RULE % ('strings: $a = "abc" $a = "abd"', "$a"), 1, 30, "already"),
    (RULE % ('strings: $ = "abc"', "$a"), 1, 19, "such as $a"),
    (RULE % ('strings: $a = "abc" in names', "$a -> web.send"), 1, 50,"only a text in the code"),
    (RULE % ('meta: colour = "red"', "xor"), 1, 16, "only group"),
    (RULE % ('meta: points = 10', "xor"), 1, 25, "1 to 9"),
    (RULE % ('meta: points = 0', "xor"), 1, 25, "1 to 9"),
    (RULE % ('meta: strength = "weak"', "xor"), 1, 27, "points instead"),
    (RULE % ('meta: group = ""', "xor"), 1, 24, "1 to 400"),
    (RULE % ('meta: about = "a\\nb"', "xor"), 1, 24, "line breaks"),
    ("rule a { condition: xor }\nrule b { condition: xor }\n\n  rule a { condition: xor }", 4, 8, "already"),
    ("rule a { condition: xor } /* open", 1, 27, "*/"),
    ("rule a { condition: " + "(" * 40 + "xor" + ")" * 40 + " }", None, None, "too many brackets"),
    ("rule a { condition: " + "not " * 40 + "xor }", None, None, "too many brackets"),
    ("rule a { condition: " + " or ".join(["xor"] * 200) + " }", None, None, "too long"),
    ("rule a { condition: " + "x" * 80 + " }", 1, 21, "64 characters"),
    ("rule a { condition: xor } \u00e9", 1, 27, "has to start with"),
]
failures = []


# Prints PASS or FAIL with what was checked.
def check(ok, what):
    print("PASS" if ok else "FAIL", what)
    if not ok:
        failures.append(what)


# Checks source with the program and returns its exit status, its JSON answer and its message.
def ask(program, source, name="case.txt"):
    path = MADE / name
    path.write_bytes(source if isinstance(source, bytes) else source.encode())
    done = subprocess.run([program, "rules", "--check", str(path), "--json"], capture_output=True)
    return done.returncode, json.loads(done.stdout) if done.stdout else None, done.stderr.decode()


# Returns the answers for several sources, one after another through the same file.
def ask_all(program, sources, name):
    return [ask(program, source, name) for source in sources]


# Checks that every part of the language arrives as it was written.
def check_good(program):
    source = (HERE / "good.txt").read_bytes()
    status, answer, message = ask(program, source, "good.txt")
    check(status == 0 and answer["problem"] is None, "a file with every part of the language is right " + message.strip())
    rules = {r["name"]: r for r in answer["rules"]}
    every = rules["everything"]
    check(answer["source"].encode() == source, "the source comes back unchanged")
    check(len(answer["actions"]) == 64 and "web.send" in answer["actions"], "all 64 actions are named")
    check((every["group"], every["about"]) == ("test group", 'Uses every part, also "quotes" and a \\ sign'), "group and about")
    check((every["strong"], every["points"], every["off"], every["line"]) == (False, 9, False, 2), "points, off and line")
    check(source[every["start"]:every["end"]].startswith(b"rule everything") and source[every["end"] - 1:every["end"]] == b"}",
          "start and end hold the rule")
    check(every["condition"].startswith("web.send at load or") and every["condition"].endswith("7 of them"), "the condition")
    texts = [(t["name"], t["value"], t["pattern"], t["nocase"], t["place"]) for t in every["texts"]]
    check(texts == [("$plain", "example.com/a", False, False, "code"), ("$both_cases", "ExAmPlE", False, True, "code"),
                    ("$escaped", 'a\\"b\\\\c\\n\\r\\t\\x41\\xff', False, False, "code"),
                    ("$pattern", "curl\\s+-[a-z]{1,3}\\/x", True, True, "commands"),
                    ("$slash_in_set", "[/]etc[/]pass[a-z]+", True, False, "code"),
                    ("$name", "setup", False, True, "names"), ("$key", '\\"preinstall\\"', False, False, "manifest")], "all texts")
    small, off = rules["only_a_condition"], rules["switched_off"]
    check((small["group"], small["about"], small["strong"], small["points"]) == ("other", "", True, 0), "a rule without meta is strong")
    check(off["off"] and source[off["start"]:off["start"] + 8] == b"off rule", "a rule that is off")
    status, answer, _ = ask(program, "")
    check(status == 0 and answer["rules"] == [], "an empty file has no rules")


# Checks that every mistake is refused and found where it is.
def check_wrong(program):
    for i, (source, line, column, said) in enumerate(WRONG):
        status, answer, message = ask(program, source)
        problem = answer["problem"] if answer else None
        ok = status == 1 and problem and said in problem["what"] and answer["rules"] == [] and "case.txt, line" in message
        ok = ok and (line is None or (problem["line"], problem["column"]) == (line, column))
        if not ok:
            check(False, "case %d %r: %s" % (i, source[:60], problem))
    check(True, "%d mistakes were tried" % len(WRONG))


# Checks files made to take long or to break the reader.
def check_hostile(program):
    draw = random.Random(3)
    many = "\n".join('rule r%d { strings: $a = "text%d" $b = "aaa%d" condition: $a or $b }' % (i, i, i) for i in range(4096))
    status, answer, _ = ask(program, many, "many.txt")
    check(status == 0 and len(answer["rules"]) == 4096, "4,096 rules are read")
    status, answer, _ = ask(program, many + "\nrule one_more { condition: xor }", "many.txt")
    check(status == 1 and "too many rules" in answer["problem"]["what"], "4,097 are too many")
    texts = ["$a%d = /a%d+/" % (i, i) for i in range(2049)]
    for count, wanted in ((2048, 0), (2049, 1)):
        parts = [" ".join(texts[at:min(at + 200, count)]) for at in range(0, count, 200)]
        source = "\n".join("rule r%d { strings: %s condition: any of them }" % (i, part) for i, part in enumerate(parts))
        status, answer, _ = ask(program, source, "many.txt")
        check(status == wanted and (not wanted or "too many patterns" in answer["problem"]["what"]), "%d patterns" % count)
    begin = time.time()
    status, answer, _ = ask(program, "/*" + "x\n" * 1900000 + "*/" + "\n".join("rule r%d{condition:xor}" % i for i in range(4096)),
                            "large.txt")
    check(status == 0 and answer["rules"][-1]["line"] == 1900000 + 4096, "4,096 rules behind 1.9 million lines have the right lines")
    for name, text in (("choices", "((%s){255}){70}a" % ("|" * 1000000)), ("ranges", "([%s]){255}" % ("a-z" * 300000))):
        status, answer, _ = ask(program, RULE % ("strings: $a = /%s/" % text, "$a"), "large.txt")
        check(status == 1 and answer["problem"] is not None, "a pattern of 1 MB of %s is refused" % name)
    for size, source in (("4 MiB of brackets", "rule a { condition: " + "(" * (4 << 20)), ("4 MiB of slashes", "/" * (4 << 20)),
                         ("4 MiB of a comment", "/*" + "*" * ((4 << 20) - 2)), ("too much", " " * ((4 << 20) + 1)),
                         ("a zero byte", "rule a\0 { condition: xor }")):
        status, answer, _ = ask(program, source, "large.txt")
        check(status == (0 if size == "4 MiB of slashes" else 1) and answer is not None, size)
    check(time.time() - begin < 10, "large files are answered soon")
    source = (HERE / "good.txt").read_bytes()
    damaged = []
    for _ in range(400):
        broken = bytearray(source)
        for _ in range(draw.randint(1, 6)):
            at = draw.randrange(len(broken))
            what = draw.random()
            if what < 0.4:
                broken[at] = draw.randrange(1, 256)
            elif what < 0.7:
                del broken[at:at + draw.randint(1, 30)]
            else:
                broken[at:at] = source[draw.randrange(len(source)):][:draw.randint(1, 30)]
        damaged.append(bytes(broken))
    with ThreadPoolExecutor(8) as pool:
        answers = list(pool.map(lambda i: ask_all(program, damaged[i::8], "broken-%d.txt" % i), range(8)))
    bad = sum(status not in (0, 1) or answer is None or (status == 1) != (answer["problem"] is not None)
              for part in answers for status, answer, _ in part)
    check(bad == 0 and sum(map(len, answers)) == 400, "400 files with random damage get an answer")


# Runs all checks with the packguard program given as the only argument.
def main():
    program = str(Path(sys.argv[1]).resolve())
    MADE.mkdir(exist_ok=True)
    check_good(program)
    check_wrong(program)
    check_hostile(program)
    print("ALL PASS" if not failures else "%d FAILED" % len(failures))
    sys.exit(bool(failures))


main()
