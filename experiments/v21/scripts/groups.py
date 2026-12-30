import argparse
import json

from scan_table import read_list, read_reports

WEB = {"web.get", "web.send", "dns", "socket", "chat.send"}
RUNS = {"program.start", "code.run", "module.load"}
FACTS = {"machine.name", "env.all", "text.own_address", "home.folder", "file.list"}


def group_of(actions):
    """Returns the group of attacks that a package belongs to by what it does, the more telling groups first."""
    has = set(actions)
    if "text.wallet_address" in has and has & {"hook", "clipboard"}:
        return "address swapping"
    if has & {"wallet", "text.wallet_files"}:
        return "wallets"
    if "text.cloud_keys" in has:
        return "cloud keys"
    if has & {"text.secret_files", "text.browser_files"}:
        return "tokens and files"
    if "socket" in has and "program.start" in has or has & {"keys", "clipboard", "spy.tool"}:
        return "remote control"
    if "text.autostart" in has:
        return "staying"
    if has & {"page.change", "page.redirect", "browser.storage"}:
        return "phishing"
    if has & {"web.get", "web.send"} and has & RUNS and not has & {"machine.name", "env.all"}:
        return "download and run"
    if has & WEB and has & FACTS:
        return "exfiltration"
    if has & {"code.run", "text.hidden", "text.long_code", "decrypt", "xor"}:
        return "hidden code"
    if has & WEB:
        return "other use of the web"
    if "program.start" in has:
        return "starts a program"
    return "nothing telling" if has else "no action at all"


def main():
    """
    Prints for every group of attacks how much malware a scan caught, with and without an install command. The groups come
    from what the code does, as packguard rules --check prints it, not from what was caught.
    """
    parser = argparse.ArgumentParser()
    parser.add_argument("tried", help="output of packguard rules --check for the same packages")
    parser.add_argument("list")
    parser.add_argument("scans", nargs="+", help="outputs of packguard scan --jobs, compared side by side")
    args = parser.parse_args()
    with open(args.tried, encoding="utf-8") as f:
        actions = {x["package"]: x.get("actions", []) for x in map(json.loads, f)}
    malware = [p for p, side in read_list(args.list).items() if side == "M" and p in actions]
    scans = [read_reports(path)[0] for path in args.scans]
    groups = {}
    for path in malware:
        if all(path in reports for reports in scans):
            script = (scans[0][path].get("script_model") or {}).get("score") is not None
            groups.setdefault(group_of(actions[path]), ([], []))[script].append(path)
    print("%-22s %s" % ("group", "   ".join("%-20s" % x for x in ("no install command", "install command"))))
    for group, sides in sorted(groups.items(), key=lambda x: -len(x[1][0] + x[1][1])) + \
            [("all", tuple(sum((g[side] for g in groups.values()), []) for side in (0, 1)))]:
        cells = []
        for paths in sides:
            caught = [sum(bool(reports[p].get("flagged")) for p in paths) for reports in scans]
            cells.append("%-20s" % ("%4d: %s" % (len(paths), ", ".join("%.0f%%" % (100 * c / len(paths)) for c in caught)) if paths else ""))
        print("%-22s %s" % (group, "   ".join(cells)))


if __name__ == "__main__":
    main()
