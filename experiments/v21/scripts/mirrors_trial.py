import argparse
import collections
import concurrent.futures
import json
import os
import random
import tarfile
import urllib.error
import urllib.request

MIRRORS = {
    "npm": "https://registry.npmjs.org/{name}/-/{short}-{version}.tgz",
    "npmmirror": "https://registry.npmmirror.com/{name}/-/{short}-{version}.tgz",
    "npmmirror files": "https://cdn.npmmirror.com/packages/{name}/{version}/{short}-{version}.tgz",
    "tencent": "https://mirrors.cloud.tencent.com/npm/{name}/-/{short}-{version}.tgz",
    "huawei": "https://mirrors.huaweicloud.com/repository/npm/{name}/-/{short}-{version}.tgz",
}


def reports(path):
    """Yields (name, versions, sources, is about reward farming, date) of every npm report in the packed OpenSSF repository."""
    with tarfile.open(path, "r|gz") as t:
        for m in t:
            parts = m.name.split("/")
            if not m.isfile() or not m.name.endswith(".json") or parts[1:4] != ["osv", "malicious", "npm"]:
                continue
            r = json.load(t.extractfile(m))
            if r.get("withdrawn"):
                continue
            text = ((r.get("summary") or "") + " " + (r.get("details") or "")).lower()
            sources = {o.get("source", "") for o in (r.get("database_specific") or {}).get("malicious-packages-origins") or []}
            for a in r.get("affected") or []:
                versions = a.get("versions") or []
                yield a["package"]["name"], versions, sources, "tea.xyz" in text or "tea protocol" in text or "token farming" in text, r.get("published", "")


def answer(url):
    """Returns the size of the file behind url as its server tells it, or the reason why there is none."""
    try:
        ask = urllib.request.Request(url, method="HEAD", headers={"User-Agent": "Mozilla/5.0 (research)"})
        with urllib.request.urlopen(ask, timeout=20) as f:
            return int(f.headers.get("Content-Length") or 1)
    except urllib.error.HTTPError as e:
        return "HTTP %d" % e.code
    except Exception as e:
        return type(e).__name__


def main():
    """
    mirrors_trial.py <packed OpenSSF repository> [--sample n]: counts the reports by source and asks registry mirrors, for a
    random sample of reported versions that this project has no archive of, whether they still hold them. Asks for headers only.
    """
    parser = argparse.ArgumentParser()
    parser.add_argument("reports")
    parser.add_argument("--manifest", default=os.path.expanduser("~/pg-light/manifest/malware.jsonl"))
    parser.add_argument("--sample", type=int, default=120)
    given = parser.parse_args()
    with open(given.manifest) as f:
        held = {json.loads(line)["name"].lower() for line in f}
    held |= {n.replace("##", "/") for n in held}
    wanted, by_source, farming, with_versions, new = [], collections.Counter(), 0, 0, set()
    for name, versions, sources, is_farming, date in reports(given.reports):
        by_source.update(sources)
        farming += is_farming
        with_versions += bool(versions)
        if is_farming or name.lower() in held:
            continue
        new.add(name)
        wanted += [(name, v, sorted(sources), date[:4]) for v in versions]
    print("reports by source", by_source.most_common(12))
    print("about reward farming", farming, " with versions", with_versions, " new names", len(new), " new versions", len(wanted))
    print("new versions by year of the report", sorted(collections.Counter(w[3] for w in wanted).items()))
    drawn = random.Random(21).sample(wanted, min(given.sample, len(wanted)))
    with concurrent.futures.ThreadPoolExecutor(10) as pool:
        for mirror, form in MIRRORS.items():
            urls = [form.format(name=n, short=n.split("/")[-1], version=v) for n, v, _, _ in drawn]
            got = list(pool.map(answer, urls))
            there = [g for g in got if isinstance(g, int)]
            print("%-16s holds %d of %d, %.1f MB; else %s" % (mirror, len(there), len(got), sum(there) / 1e6, collections.Counter(
                g for g in got if not isinstance(g, int)).most_common(4)), flush=True)


if __name__ == "__main__":
    main()
