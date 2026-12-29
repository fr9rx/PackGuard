import argparse
import json
import subprocess

WEB = {"web.get", "web.send", "dns", "socket", "chat.send"}


def main():
    """
    Tries changed rules again without trying them on every package: only on those that a changed rule matched before, and
    with --actions on those that do one of these and use the web. Holds when a changed rule can only match less than
    before. Writes the old answers with the new ones in their place.
    """
    parser = argparse.ArgumentParser()
    parser.add_argument("program")
    parser.add_argument("rules")
    parser.add_argument("tried", help="answers of packguard rules --check so far")
    parser.add_argument("--changed", nargs="*", default=[], help="names of the rules that were changed")
    parser.add_argument("--actions", nargs="*", default=[])
    parser.add_argument("--threads", type=int, default=3)
    parser.add_argument("--out", required=True)
    args = parser.parse_args()
    changed, wanted = set(args.changed), set(args.actions)
    with open(args.tried, encoding="utf-8") as f:
        answers = {x["package"]: x for x in map(json.loads, f)}
    again = [p for p, x in answers.items() if changed & set(x.get("matched", [])) or
             (wanted & set(x.get("actions", [])) and WEB & set(x["actions"]))]
    done = subprocess.run([args.program, "rules", "--check", args.rules, "-j", str(args.threads), "-"],
                          input="".join(p + "\n" for p in again), stdout=subprocess.PIPE, text=True)
    fresh = [json.loads(line) for line in done.stdout.splitlines()]
    answers.update((x["package"], x) for x in fresh)
    with open(args.out, "w", encoding="utf-8") as f:
        f.writelines(json.dumps(x) + "\n" for x in answers.values())
    print("%d of %d packages tried again" % (len(fresh), len(answers)))


if __name__ == "__main__":
    main()
