import collections
import os
import random
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
HEADER = 24


def checksum(data):
    """Returns the 64-bit FNV-1a checksum that a model file holds of everything after its header."""
    h = 0xcbf29ce484222325
    for byte in data:
        h = ((h ^ byte) * 0x100000001b3) & (2 ** 64 - 1)
    return h


def damaged(model, number):
    """
    Returns a kind and a damaged copy of model: cut off somewhere, with changed
    bytes, or with changed bytes and a checksum that fits them, which only the
    checks of the content itself can refuse.
    """
    draw = random.Random(number)
    kind = ("cut", "changed", "changed with a fitting checksum")[number % 3]
    if kind == "cut":
        return kind, model[:draw.randrange(len(model))]
    out = bytearray(model)
    for _ in range(draw.randrange(1, 4)):
        out[draw.randrange(HEADER if number % 3 == 2 else 0, len(out))] = draw.randrange(256)
    if number % 3 == 2:
        out[16:24] = checksum(out[HEADER:]).to_bytes(8, "little")
    return kind, bytes(out)


def main():
    """
    damage_check.py <packguard> <a model file> <a package> [how many]: scans the
    package with many damaged copies of the model file. A copy that is cut or
    does not fit its checksum must be refused with exit status 1. One that fits
    may be used or refused, but the scanner must never end in another way.
    """
    program, model_path, package = (os.path.abspath(p) for p in sys.argv[1:4])
    count = int(sys.argv[4]) if len(sys.argv) > 4 else 300
    with open(model_path, "rb") as f:
        model = f.read()

    def run(number):
        """Scans with damaged copy number and returns its kind and how the scanner ended."""
        kind, data = damaged(model, number)
        path = os.path.join(HERE, "damaged_%d.model" % (number % 32))
        path = path if number < 32 else path + ".%d" % number
        with open(path, "wb") as f:
            f.write(data)
        done = subprocess.run([program, "scan", "--mode", "light", "--model", path, "-j", "1", package], capture_output=True)
        if number >= 32:
            os.remove(path)
        return kind, data == model, done.returncode

    with ThreadPoolExecutor(os.cpu_count()) as pool:
        results = list(pool.map(run, range(count)))
    ends = collections.Counter((kind, code) for kind, _, code in results)
    bad = [r for r in results if r[2] not in (0, 1) or (r[2] == 0 and not r[1] and "fitting" not in r[0])]
    for (kind, code), n in sorted(ends.items()):
        print("%s: exit %d, %d times" % (kind, code, n))
    print("FAIL %s" % bad[:5] if bad else "PASS every damaged file was refused or used without a crash")
    raise SystemExit(bool(bad))


if __name__ == "__main__":
    main()
