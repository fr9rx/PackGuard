import ast
import json
import re
import struct
import sys


def built_in(path):
    """Returns the words, the table bytes, the runs and the settings of a count model written as C, such as src/fixed_model_data.c."""
    with open(path, encoding="utf-8") as f:
        text = f.read()
    words_part, rest = text.split("static const uint64_t table[]", 1)
    table_part, settings = rest.split("};", 1)
    words = [ast.literal_eval(re.sub(r"\\(.)", lambda m: "?" if m[1] == "?" else m[0], w))
             for w in re.findall(r'"(?:[^"\\]|\\.)*"', words_part.split("words[]", 1)[1])]
    fields = dict(re.findall(r"\.(\w+) = ([\w.]+)", settings))
    table = b"".join(struct.pack("<Q", int(x, 16)) for x in re.findall(r"0x[0-9a-fA-F]+", table_part))
    return words, table[:int(fields["table_bytes"])], int(fields["runs"]), int(fields["order"])


class Reader:
    """Takes a model file apart from front to back."""

    def __init__(self, data):
        self.data = data
        self.at = 0

    def take(self, form):
        """Returns the next value in struct notation, lowest byte first."""
        value = struct.unpack_from("<" + form, self.data, self.at)[0]
        self.at += struct.calcsize("<" + form)
        return value

    def bytes(self, n):
        """Returns the next n bytes."""
        self.at += n
        return self.data[self.at - n:self.at]

    def number(self):
        """Returns the next number, which is stored in groups of 7 bits."""
        x = shift = 0
        while True:
            byte = self.take("B")
            x |= (byte & 127) << shift
            shift += 7
            if byte < 128:
                return x


def model_file(path):
    """Returns the words, the table bytes, the runs, the order and the description of the code part of a model file."""
    with open(path, "rb") as f:
        r = Reader(f.read())
    assert r.bytes(8) == b"PGLIGHT1"
    r.bytes(16 + 5)
    about = json.loads(r.bytes(r.take("I")))
    assert r.take("B") & 1, "the file has no counts of code"
    order, has_words = r.take("B"), r.take("B")
    r.take("I"), r.take("d"), r.take("d")
    count = r.take("I")
    words = [r.bytes(r.take("B")).decode() for _ in range(count)] if has_words else []
    runs, size = r.take("Q"), r.take("Q")
    return words, r.bytes(size), runs, order, about


def side_counts(r):
    """Returns the words, the table bytes, the runs and the order of the counts that come next in r."""
    order, has_words = r.take("B"), r.take("B")
    r.take("I")
    count = r.take("I")
    words = [r.bytes(r.take("B")).decode() for _ in range(count)] if has_words else []
    runs, size = r.take("Q"), r.take("Q")
    return {"words": words, "table": r.bytes(size), "runs": runs, "order": order}


def side_maps(r):
    """Returns the maps that come next in r, each as the actions, those at load, {action: what its result goes into} and the facts."""
    maps = []
    for _ in range(r.take("I")):
        actions, at_load, facts = r.take("Q"), r.take("Q"), r.take("Q")
        maps.append((actions, at_load, {a: r.number() for a in range(64) if actions >> a & 1}, facts))
    return maps


def side_file(path):
    """Returns the side, the counts of code, the limits, the maps and the description of a file of one side."""
    with open(path, "rb") as f:
        r = Reader(f.read())
    assert r.bytes(8) == b"PGLIGHT6"
    r.bytes(16)
    side = ("malware", "harmless")[r.take("B")]
    r.bytes(5)
    about = json.loads(r.bytes(r.take("I")))
    partner, count, usual = r.take("Q"), r.take("B"), r.take("B")
    fields = ("alarms", "code", "code_growth", "commands", "commands_growth", "points", "points_growth", "least_points",
              "started", "started_growth", "map", "map_growth")
    limits = [dict([(name, r.take("d")) for name in fields] + [(name, r.take("I")) for name in ("malware", "caught", "harmless", "flagged")])
              for _ in range(count)]
    parts = r.take("B")
    assert parts & 1, "the file has no counts of code"
    code = side_counts(r)
    if parts & 2:
        side_counts(r)
    if parts & 4:
        r.take("Q")
        words = [r.bytes(r.take("B")) for _ in range(r.take("I"))]
        r.bytes(4 * len(words))
    maps = side_maps(r) if parts & 8 else []
    assert r.at == len(r.data), "the file ends where its last part ends"
    return {"side": side, **code, "limits": limits, "maps": maps, "usual": usual, "partner": partner, "about": about}


def unpack(table, words, sides=2):
    """Returns {run as a tuple of words: (malware, harmless)} of a packed table, or {run: (count,)} of a table of one side."""
    bits = 16 if len(words) > 253 else 8
    out, at, run = {}, 0, 0

    def number():
        """Returns the next number, which is stored in groups of 7 bits."""
        nonlocal at
        x = shift = 0
        while True:
            byte = table[at]
            at += 1
            x |= (byte & 127) << shift
            shift += 7
            if byte < 128:
                return x

    while at < len(table):
        run += number()
        counts = tuple(number() for _ in range(sides))
        parts, rest = [], run
        while rest:
            parts.append(words[(rest & ((1 << bits) - 1)) - 1])
            rest >>= bits
        out[tuple(parts)] = counts
    return out


def main():
    """
    same_table.py <a count model as C> <a model file>: compares the counts of
    code. Both must come from the same packages with the same settings.
    """
    words, table, runs, order = built_in(sys.argv[1])
    new_words, new_table, new_runs, new_order, about = model_file(sys.argv[2])
    print(json.dumps(about))
    print("built in: %d words, %d runs, %d bytes, order %d" % (len(words), runs, len(table), order))
    print("file:     %d words, %d runs, %d bytes, order %d" % (len(new_words), new_runs, len(new_table), new_order))
    if words == new_words and table == new_table:
        print("PASS the tables are the same byte for byte")
        return
    print("only built in:", sorted(set(words) - set(new_words))[:20], "only in the file:", sorted(set(new_words) - set(words))[:20])
    a, b = unpack(table, words), unpack(new_table, new_words)
    shared = [k for k in a if k in b]
    print("runs only built in %d, only in the file %d, on both %d, of those the same counts %d"
          % (len(a) - len(shared), len(b) - len(shared), len(shared), sum(a[k] == b[k] for k in shared)))
    for side, name in enumerate(("malware", "harmless")):
        ones = [k for k in a if len(k) == 1]
        print("%s symbols: built in %d, file %d" % (name, sum(a[k][side] for k in ones),
                                                    sum(v[side] for k, v in b.items() if len(k) == 1)))
    print("FAIL the tables differ")
    raise SystemExit(1)


if __name__ == "__main__":
    main()
