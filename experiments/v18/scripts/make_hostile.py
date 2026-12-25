import os
import random
import sys

SIZE = 1 << 20


def fill(piece):
    """Returns piece repeated to about 1 MiB."""
    return piece * (SIZE // len(piece))


def main():
    """Writes harmless files of 1 MiB each that are made to keep the grammar busy into the folder given."""
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)
    rng = random.Random(1)
    odd = ["debugger;", "a>>>=~b;", "new.target;", "a??=-b;", "a**=+b;", "with(a);", "do;while(a);", "a|=void b;",
           "a^=!b;", "a%=typeof b;", "delete a;", "a<<=b--;"]
    files = {
        "one_token.js": "[" + "," * (SIZE - 2) + "]",
        "one_token_nested.js": "!" * (SIZE - 1) + "a",
        "names.js": fill("a;"),
        "every_level.js": fill("a.b('c');"),
        "every_level_calls.js": fill("a(b(c.d,1),'e');"),
        "every_level_lookups.js": fill("_0x1a2b(0x1)+_0x1a2b(0x2)+") + "a",
        "no_pair.js": "".join(rng.choice(odd) for _ in range(SIZE // 9)),
        "mixed.js": "".join(rng.choice(["a.b(c);", "[,,]", "if(a)b=1;", "a+b*c;", "'x';", "`a${b}`;", "f=>g;"])
                            for _ in range(SIZE // 6)),
        "nested_calls.js": "a(" * (SIZE // 3) + ")" * (SIZE // 3),
    }
    for name, text in files.items():
        with open(os.path.join(out, name), "w", newline="\n") as f:
            f.write(text)


if __name__ == "__main__":
    main()
