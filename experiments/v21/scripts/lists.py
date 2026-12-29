import json
import os
import random
import sys
import tarfile
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import light
import fetch_datadog_all as datadog
import fetch_providers as providers

OPENSSF = "https://codeload.github.com/ossf/malicious-packages/tar.gz/refs/heads/main"


def openssf_names():
    """Returns the npm names with a report in OpenSSF malicious-packages, reading only the paths of its archive."""
    names = set()
    request = urllib.request.Request(OPENSSF, headers=datadog.HEADERS)
    with urllib.request.urlopen(request, timeout=300) as reply, tarfile.open(fileobj=reply, mode="r|gz") as t:
        while True:
            member = t.next()
            if member is None:
                break
            t.members.clear()
            parts = member.name.split("/")
            if parts[1:4] == ["osv", "malicious", "npm"] and member.isfile():
                rest = parts[4:-1]
                if rest:
                    names.add("/".join(rest[:2]) if rest[0].startswith("@") else rest[0])
    return names


def write_order(path, names):
    """Writes names one per line, in their order, in one step."""
    with open(path + ".part", "w", encoding="utf-8", errors="surrogatepass") as f:
        for name in names:
            if "\n" not in name:
                f.write(name + "\n")
    os.replace(path + ".part", path)


def main():
    """Writes the names on every malware list and the random order in which the counted part draws names."""
    out = os.path.join(light.BASE, "lists")
    os.makedirs(out, exist_ok=True)
    path = os.path.join(out, "malware_names.json")
    if not os.path.exists(path):
        sources = {"datadog": set()}
        for kind in ("malicious_intent", "compromised_lib"):
            for entry in datadog.list_kind(os.path.join(light.BASE, "raw", "datadog"), kind, False):
                if entry["path"].endswith(".zip"):
                    sources["datadog"].add(datadog.parse_path(entry["path"])[0])
        for spec in (providers.NPMANALYSIS, providers.MALPKG):
            tree = providers.http_json("%s/repos/%s/%s/git/trees/main:%s?recursive=1"
                                       % (providers.API, spec["owner"], spec["repo"], spec["subtree"]))
            if tree.get("truncated"):
                raise SystemExit("tree listing truncated: " + spec["id"])
            sources[spec["id"]] = {providers.decode_name(e["path"].split("/")[0]) for e in tree["tree"]}
        sources["openssf"] = openssf_names()
        for label, names in sources.items():
            if not names:
                raise SystemExit("no names read from " + label)
            print(label, len(names), "names", flush=True)
        with open(path + ".part", "w") as f:
            json.dump(sorted(set().union(*sources.values())), f)
        os.replace(path + ".part", path)
        with open(os.path.join(out, "malware_names_counts.json"), "w") as f:
            json.dump({label: len(names) for label, names in sources.items()}, f)
    light.registry.high_impact_names(out)
    orders = {part: os.path.join(out, part + "_order.txt") for part in light.SEEDS}
    if not all(os.path.exists(path) for path in orders.values()):
        with open(light.ALL_NAMES) as f:
            names = json.load(f)
        for part in ("test", "check"):
            write_order(orders[part], random.Random(light.SEEDS[part]).sample(names, 24000))
        random.Random(light.SEEDS["count"]).shuffle(names)
        write_order(orders["count"], names)
    print("LISTS DONE", flush=True)


if __name__ == "__main__":
    main()
