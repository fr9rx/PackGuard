"""Writes the harmless JavaScript references and targets used by score_chunk_check.c."""
import os
import random
import shutil
import string

HERE = os.path.dirname(os.path.abspath(__file__))

TEMPLATES = [
    "const {a} = require('{s}');\n",
    "function {a}({b}, {c}) {{\n  return {b}.{d}({c} + {n});\n}}\n",
    "if ({a}.{b} > {n}) {{ {c}.push('{s}'); }}\n",
    "for (let {a} = 0; {a} < {n}; {a}++) {{ {b}[{a}] = {c}({a}); }}\n",
    "{a}.on('{s}', async ({b}) => {{ await {c}({b}); }});\n",
    "module.exports.{a} = {{ {b}: {n}, {c}: '{s}' }};\n",
    "try {{ {a} = JSON.parse({b}); }} catch ({c}) {{ {d} = null; }}\n",
    "let {a} = [{n}, {n}].map(({b}) => {b} * {n});\n",
    "while ({a} && !{b}) {{ {a} = {a}.{c}; }}\n",
    "class {a} extends {b} {{ {c}() {{ return this.{d}; }} }}\n",
    "switch ({a}) {{ case '{s}': {b}(); break; default: {c} = {n}; }}\n",
]


def word(rng):
    """Returns a random lower-case identifier."""
    return "".join(rng.choice(string.ascii_lowercase) for _ in range(rng.randint(3, 9)))


def lines(seed, size):
    """Returns made-up JavaScript statements of at least size characters for seed."""
    rng = random.Random(seed)
    out = []
    while sum(map(len, out)) < size:
        t = rng.choice(TEMPLATES)
        parts = {k: word(rng) for k in "abcds"}
        out.append(t.format(n=rng.randint(2, 9999), **parts))
    return out


def write(path, data):
    """Writes text to path with LF line endings, creating its folders."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", newline="\n") as f:
        f.write(data)


def main():
    """Writes refs/ with groups A, B, C and ten filler groups, and targets/."""
    refs = os.path.join(HERE, "refs")
    targets = os.path.join(HERE, "targets")
    for path in (refs, targets):
        shutil.rmtree(path, ignore_errors=True)
    base = lines("target", 1500)
    close = list(base)
    close[2:4] = lines("edit", 120)
    far = base[:3] + lines("unrelated-c", 1200)
    write(os.path.join(refs, "groupA", "pkga@1.0.0", "x.js"), "".join(base))
    write(os.path.join(refs, "groupB", "pkgb@1.0.0", "x.js"), "".join(close))
    write(os.path.join(refs, "groupC", "pkgc@1.0.0", "c.js"), "".join(far))
    for i in range(10):
        write(os.path.join(refs, "groupD%d" % i, "filler%d@1.0.0" % i, "f.js"),
              "".join(lines("filler%d" % i, 900)))
    write(os.path.join(targets, "target.js"), "".join(base))


if __name__ == "__main__":
    main()
