"""Writes the reference folders, their reduced copies and the queries of score_chunks_without_check.c."""
import os
import random
import shutil
import string

HERE = os.path.dirname(os.path.abspath(__file__))

TEMPLATES = [
    "const {a} = require('{s}');\n",
    "function {a}({b}, {c}) {{ return {b}.{d}({c} + {n}); }}\n",
    "if ({a}.{b} > {n}) {{ {c}.push('{s}'); }}\n",
    "for (let {a} = 0; {a} < {n}; {a}++) {{ {b}[{a}] = {c}({a}); }}\n",
    "{a}.on('{s}', async ({b}) => {{ await {c}({b}); }});\n",
    "module.exports.{a} = {{ {b}: {n}, {c}: '{s}' }};\n",
    "try {{ {a} = JSON.parse({b}); }} catch ({c}) {{ {d} = null; }}\n",
    "while ({a} && !{b}) {{ {a} = {a}.{c}; }}\n",
]


def word(rng):
    """Returns a random lower-case identifier."""
    return "".join(rng.choice(string.ascii_lowercase) for _ in range(rng.randint(3, 9)))


def code(seed, size):
    """Returns made-up JavaScript of at least size characters for seed."""
    rng = random.Random(seed)
    out = ""
    while len(out) < size:
        parts = {k: word(rng) for k in "abcds"}
        out += rng.choice(TEMPLATES).format(n=rng.randint(2, 9999), **parts)
    return out


def write(path, data):
    """Writes text to path with LF line endings, creating its folders."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", newline="\n") as f:
        f.write(data)


def write_set(root, files, keep, originals=None):
    """Writes every file of files that keep() accepts below root; large ones are hard links into originals."""
    for path, data in files.items():
        if not keep(path):
            continue
        target = os.path.join(root, *path.split("/"))
        if originals and len(data) > 8192:
            os.makedirs(os.path.dirname(target), exist_ok=True)
            os.link(os.path.join(originals, *path.split("/")), target)
        else:
            write(target, data)


def name_of(path, layout):
    """Returns the normalised package name of a reference file path in the given layout."""
    part = path.split("/")[0 if layout == "flat" else 1]
    at = part.rfind("@")
    if at > 0 and "/" in path:
        part = part[:at].lstrip("@").lower().replace("@", "/").replace("_", "/")
    return part


def flat_files():
    """Returns the flat reference set as a map of relative path to text."""
    family = code("family", 380)
    common = code("common", 420)
    return {
        "alpha@1.0.0/index.js": family + code("alpha1", 60),
        "alpha@2.0.0/index.js": family + code("alpha2", 60),
        "@scope@tool@1.0.0/index.js": code("tool", 380),
        "@scope_tool@1.1.0/index.js": code("tool", 380) + code("tool11", 60),
        "shared-a@1.0.0/common.js": common,
        "shared-a@1.0.0/own.js": code("own-a", 300),
        "shared-b@1.0.0/common.js": common,
        "multi@1.0.0/big.js": code("multi", 16500),
        "beta@1.0.0/index.js": family + code("beta", 80),
        "gamma@1.0.0/index.js": family + code("gamma", 200),
        "delta@0.1.0/index.js": code("delta", 400),
        "Upper@1.0.0/index.js": code("upper", 400),
        "plainfolder/index.js": code("plain", 400),
        "loose.js": code("loose", 400),
    }


def shape_files():
    """Returns the <shape>/<name>@<version> reference set as a map of relative path to text."""
    family = code("family", 380)
    common = code("common", 420)
    return {
        "s1/a@1.0.0/index.js": family + code("a1", 60),
        "s1/b@1.0.0/index.js": code("b", 400),
        "s1/b@1.0.0/common.js": common,
        "s2/a@2.0.0/index.js": family + code("a2", 60),
        "s2/c@1.0.0/index.js": family + code("c", 120),
        "s2/c@1.0.0/common.js": common,
        "s3/d@1.0.0/index.js": code("d", 400),
    }


def queries():
    """Returns the target files: copies, near copies and code no reference holds."""
    flat = flat_files()
    shape = shape_files()
    out = {}
    texts = list(flat.values()) + [v for k, v in shape.items() if v not in flat.values()]
    for i, text in enumerate(texts):
        if len(text) < 2000:
            out["exact%02d.js" % i] = text
    for i, text in enumerate(texts[::3]):
        out["near%02d.js" % i] = text[: len(text) // 2 % 900] + code("near%d" % i, 90)
    out["part.js"] = flat["multi@1.0.0/big.js"][4096:5600]
    out["far.js"] = code("nothing-like-it", 500)
    return out


def main():
    """Writes the reference sets, one copy per hidden name or group, and the queries."""
    folders = ["flat", "flat_without", "shape", "without_group", "without_name", "without_both", "single", "queries"]
    for folder in folders:
        shutil.rmtree(os.path.join(HERE, folder), ignore_errors=True)
    flat = flat_files()
    write_set(os.path.join(HERE, "flat"), flat, lambda p: True)
    for name in sorted({name_of(p, "flat") for p in flat}):
        write_set(os.path.join(HERE, "flat_without", name.replace("/", "+")), flat,
                  lambda p: name_of(p, "flat") != name, os.path.join(HERE, "flat"))
    shape = shape_files()
    write_set(os.path.join(HERE, "shape"), shape, lambda p: True)
    groups = sorted({p.split("/")[0] for p in shape})
    names = sorted({name_of(p, "shape") for p in shape})
    for group in groups:
        write_set(os.path.join(HERE, "without_group", group), shape, lambda p: p.split("/")[0] != group)
    for name in names:
        write_set(os.path.join(HERE, "without_name", name), shape, lambda p: name_of(p, "shape") != name)
    for group, name in sorted({(p.split("/")[0], name_of(p, "shape")) for p in shape}):
        write_set(os.path.join(HERE, "without_both", group + "+" + name), shape,
                  lambda p: p.split("/")[0] != group and name_of(p, "shape") != name)
    for path in ("alpha@1.0.0/index.js", "alpha@2.0.0/index.js"):
        write(os.path.join(HERE, "single", *path.split("/")), flat[path])
    for path, text in queries().items():
        write(os.path.join(HERE, "queries", path), text)


if __name__ == "__main__":
    main()
