import argparse
import json
import os
import re
import subprocess


def read_blocks(path):
    """Returns {name: text} of the rules in a file."""
    with open(path, encoding="utf-8") as f:
        return {re.search(r"rule (\w+)", b).group(1): b for b in re.findall(r"^rule \w+\n\{\n.*?^\}\n", f.read(), re.M | re.S)}


def answers(program, rules, paths, threads):
    """Yields what packguard rules --check says about each of the packages. Stops with an error if a package has no line, not if one cannot be read."""
    done = subprocess.Popen([program, "rules", "--check", rules, "-j", str(threads), "-"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
    done.stdin.writelines(p + "\n" for p in paths)
    done.stdin.close()
    count = 0
    for line in done.stdout:
        yield json.loads(line)
        count += 1
    if done.wait() not in (0, 1) or count != len(paths):
        raise SystemExit("%s rules --check ended with %d after %d of %d packages" % (program, done.returncode, count, len(paths)))


def main():
    """
    Brings the answers of packguard rules --check up to date with a changed file of rules: only the rules that are new or were
    changed are tried on the packages that have an answer, and all rules on the packages in --more. Writes one line per package
    with its number of actions and the rules it matches.
    """
    parser = argparse.ArgumentParser()
    parser.add_argument("program")
    parser.add_argument("before", help="the rules that the answers so far were made with")
    parser.add_argument("now", help="the rules as they are now")
    parser.add_argument("tried", help="answers so far")
    parser.add_argument("--more", help="paths of packages without an answer")
    parser.add_argument("--threads", type=int, default=3)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    before, now = read_blocks(args.before), read_blocks(args.now)
    changed = [name for name in now if now[name] != before.get(name)]
    kept = set(now) - set(changed)
    with open(args.tried, encoding="utf-8") as f:
        old = {x["package"]: x for x in map(json.loads, f) if "matched" in x}
    count = 0
    with open(args.out, "w", encoding="utf-8") as out:
        if changed:
            part = args.out + ".rules"
            with open(part, "w", encoding="utf-8", newline="\n") as f:
                f.write("\n".join(now[name] for name in changed))
            for x in answers(args.program, part, list(old), args.threads):
                if "matched" in x:
                    x["matched"] = [name for name in old[x["package"]]["matched"] if name in kept] + x["matched"]
                    out.write(json.dumps(x) + "\n")
                    count += 1
            os.remove(part)
        else:
            out.writelines(json.dumps({**x, "matched": [name for name in x["matched"] if name in kept]}) + "\n" for x in old.values())
            count = len(old)
        if args.more:
            with open(args.more, encoding="utf-8") as f:
                paths = [p for p in map(str.strip, f) if p and p not in old]
            for x in answers(args.program, args.now, paths, args.threads):
                out.write(json.dumps(x) + "\n")
                count += 1
    print("%d rules new or changed, %d packages" % (len(changed), count))


if __name__ == "__main__":
    main()
