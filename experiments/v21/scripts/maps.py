import sys


def bits(number):
    """Returns the places of the bits that are set in number."""
    found = []
    while number:
        low = number & -number
        found.append(low.bit_length() - 1)
        number ^= low
    return found


def read(path):
    """
    Reads an output of behaviour_trial. Returns the names of the actions and one (side, package, files) per package, where files
    is a set of (actions, actions at load, hidden, edges): sets of bits as numbers, and edges as pairs of an action and the
    others that its result goes into.
    """
    packages = []
    with open(path, encoding="utf-8") as f:
        names = f.readline().split()
        for line in f:
            side, package, *parts = line.rstrip("\n").split("\t")
            files = set()
            for part in parts:
                actions, load, hidden, edges = part.split(":")
                pairs = tuple((int(a), int(b, 16)) for a, b in (e.split(">") for e in edges.split(",") if e))
                files.add((int(actions, 16), int(load, 16), int(hidden), pairs))
            packages.append((side, package, files))
    return names, packages


def main():
    """maps.py <output of behaviour_trial> [<part of a package's name>]: prints the maps of the packages in words."""
    names, packages = read(sys.argv[1])
    for side, package, files in packages:
        if len(sys.argv) > 2 and sys.argv[2] not in package:
            continue
        print(side, package)
        for actions, load, hidden, edges in sorted(files):
            print("  %sat load: %s" % ("hidden code, " if hidden else "", " ".join(names[a] for a in bits(load))))
            print("    later: %s" % " ".join(names[a] for a in bits(actions & ~load)))
            for a, into in edges:
                print("    %s -> %s" % (names[a], " ".join(names[b] for b in bits(into))))


if __name__ == "__main__":
    main()
