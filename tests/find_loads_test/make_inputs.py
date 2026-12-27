import os

HERE = os.path.dirname(os.path.abspath(__file__))
FOLDER = os.path.join(HERE, "inputs")

CASES = [
    ("require", "const a = require('./a'); module.require(\"../b.js\"); require(`./c`); require?.('./d');",
     ["file ./a", "file ../b.js", "file ./c", "file ./d"]),
    ("other_packages", "require('fs'); require('lodash/get'); import x from 'y'; require(name); require();", []),
    ("import", "import a from './a.mjs';\nimport './b';\nexport * from './c';\nexport { d } from './d';\n"
               "export const e = './no';\nimport('./f').then(run);",
     ["file ./a.mjs", "file ./b", "file ./c", "file ./d", "file ./f"]),
    ("dirname", "require(__dirname + '/a'); require(path.join(__dirname, 'lib', 'b.js'));\n"
                "require(path.resolve(__dirname, '..', 'c')); require(`${__dirname}/d`); require(__dirname);",
     ["file ./a", "file ./lib/b.js", "file ./../c", "file ./d", "file ."]),
    ("programs", "cp.fork('worker.js'); fork(path.join(__dirname, 'w2.js')); new Worker('./w3.js'); spoon('x.js');",
     ["cwd worker.js", "file ./w2.js", "cwd ./w3.js"]),
    ("resolve", "require(require.resolve('./a'));", ["file ./a"]),
    ("own_url", "new Worker(new URL('./a.mjs', import.meta.url)); fork(fileURLToPath(new URL('b.mjs', import.meta.url)));\n"
                "new Worker(new URL('./c', base)); new Worker(new URL('https://x.invalid/'));",
     ["file ././a.mjs", "file ./b.mjs"]),
    ("escapes", "require('\\x2e/\\u0061\\u{62}'); require('./\\\nc');", ["file ./ab", "file ./c"]),
    ("only_looks_like_it", "// require('./a')\n/* import './b' */\nlet s = \"require('./c')\"; let r = /require('.\\/d')/;", []),
    ("after_a_regex", "if (x) /'/.test(y); require('./a');", ["file ./a"]),
    ("broken_code", "function ( { \n;\nrequire('./a');\nlet = = 3;\nrequire('./b');", None),
    ("not_known", "require('./' + name); require('./a' + `/${b}`); require(cond ? './c' : './d');", []),
    ("empty", "", []),
]


def main():
    """Writes every case as <name>.txt with the loads that are right for it as <name>.out."""
    os.makedirs(FOLDER, exist_ok=True)
    for name, code, loads in CASES:
        with open(os.path.join(FOLDER, name + ".txt"), "wb") as f:
            f.write(code.encode())
        if loads is not None:
            with open(os.path.join(FOLDER, name + ".out"), "wb") as f:
                f.write("".join(line + "\n" for line in loads).encode())
    with open(os.path.join(FOLDER, "too_many.txt"), "wb") as f:
        f.write(b"require('./a');" * 5000)
    with open(os.path.join(FOLDER, "too_many.out"), "wb") as f:
        f.write(b"file ./a\n" * 4096 + b"too many\n")
    print("wrote", len(CASES) + 1, "cases")


if __name__ == "__main__":
    main()
