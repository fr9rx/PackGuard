import random
import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
MADE = HERE / "made"
SETS = ["[abc]", "[^a]", "[a-c]", "[^b-d\\n]", "[\\w-]", "[]]" , "\\d", "\\w", "\\s", "\\D", "\\W", "\\S", "."]
LETTERS = "abcAB1 _-\n"
ESCAPED = {"\n": "\\n", " ": " ", "-": "\\-", "_": "_"}


# Returns a random pattern of some depth in the language that both engines share.
def make_pattern(rng, depth):
    parts = []
    for _ in range(rng.randint(1, 4)):
        kind = rng.random()
        if kind < 0.55 or depth == 0:
            letter = rng.choice(LETTERS)
            part = ESCAPED.get(letter, letter)
        elif kind < 0.75:
            part = rng.choice(SETS)
            part = "[\\]]" if part == "[]]" else part
        else:
            options = [make_pattern(rng, depth - 1) for _ in range(rng.randint(1, 3))]
            part = "(" + "|".join(options) + ")"
        repeat = rng.random()
        if repeat < 0.3:
            part += rng.choice(["*", "+", "?", "{2}", "{1,3}", "{2,}", "{0,2}"])
        parts.append(part)
    return "".join(parts)


# Returns a random text that often holds a piece the pattern may match.
def make_text(rng):
    return "".join(rng.choice(LETTERS) for _ in range(rng.randint(0, 14)))


# Compares pattern_search() with Python's re on count random patterns and texts.
def main():
    program, count = Path(sys.argv[1]), int(sys.argv[2]) if len(sys.argv) > 2 else 40000
    rng = random.Random(7)
    MADE.mkdir(exist_ok=True)
    cases = []
    while len(cases) < count:
        body = make_pattern(rng, 2)
        start, end = rng.random() < 0.15, rng.random() < 0.15
        text = ("^" if start else "") + ("(" + body + ")" if start or end else body) + ("$" if end else "")
        cases.append((rng.random() < 0.2, text, make_text(rng)))
    listing = "".join(f"{int(n)} x{p.encode().hex()} x{t.encode().hex()}\n" for n, p, t in cases)
    path = MADE / "cases.txt"
    path.write_bytes(listing.encode())
    lines = subprocess.run([str(program), str(path)], capture_output=True, text=True, check=True).stdout.splitlines()
    if len(lines) != len(cases):
        sys.exit(f"FAIL {len(lines)} answers for {len(cases)} cases")
    wrong, refused, matches = 0, 0, 0
    for (nocase, pattern, text), answer in zip(cases, lines):
        flags = re.MULTILINE | (re.IGNORECASE if nocase else 0)
        known = re.compile(pattern.encode(), flags)
        if answer.startswith("wrong"):
            refused += 1
            is_empty = known.search(b"") is not None or known.search(b"\n") is not None or "empty" in answer
            if not is_empty and "long" not in answer and "255" not in answer:
                wrong += 1
                print("refused:", repr(pattern), answer)
            continue
        expected = int(known.search(text.encode()) is not None)
        matches += expected
        if expected != int(answer):
            wrong += 1
            if wrong < 20:
                print("different:", repr(pattern), repr(text), "expected", expected, "got", answer)
    print(f"{len(cases)} cases, {refused} refused, {matches} matches, {wrong} wrong")
    print("PASS" if wrong == 0 else "FAIL")
    sys.exit(wrong != 0)


main()
