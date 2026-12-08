import argparse
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request

AGENT = "packguard-research-label-check"


def npm_name(pid):
    """Returns (npm package name, version) for a test folder id such as @scope_name@1.0.0."""
    name, version = pid.rsplit("@", 1)
    if name.startswith("@") and "_" in name:
        scope, rest = name[1:].split("_", 1)
        name = "@%s/%s" % (scope, rest)
    return name, version


def fetch_json(url, body=None):
    """Returns (HTTP status, parsed JSON or None) for a GET, or a POST when body is given."""
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, headers={"User-Agent": AGENT, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            return r.status, json.load(r)
    except urllib.error.HTTPError as e:
        return e.code, None
    except (urllib.error.URLError, TimeoutError, ValueError):
        return 0, None


def check(name, version):
    """Returns the registry, download and OSV facts used to judge whether a benign label may be wrong."""
    quoted = urllib.parse.quote(name, safe="@")
    status, doc = fetch_json("https://registry.npmjs.org/" + quoted.replace("/", "%2f"))
    versions = (doc or {}).get("versions", {})
    times = (doc or {}).get("time", {})
    latest = ((doc or {}).get("dist-tags") or {}).get("latest", "")
    meta = versions.get(version, {})
    repo = meta.get("repository") or (doc or {}).get("repository") or ""
    if isinstance(repo, dict):
        repo = repo.get("url", "")
    _, dl = fetch_json("https://api.npmjs.org/downloads/point/last-month/" + quoted)
    _, osv = fetch_json("https://api.osv.dev/v1/query", {"package": {"name": name, "ecosystem": "npm"}})
    vulns = (osv or {}).get("vulns", [])
    return {
        "registry_status": status,
        "version_on_npm": version in versions,
        "security_holding": latest.endswith("-security") or "security holding" in (doc or {}).get("description", "").lower(),
        "latest": latest,
        "published": times.get(version, ""),
        "versions": len(versions),
        "description": (meta.get("description") or (doc or {}).get("description") or "")[:120],
        "repository": repo[:120] if isinstance(repo, str) else "",
        "monthly_downloads": (dl or {}).get("downloads", ""),
        "install_scripts": sorted(k for k in (meta.get("scripts") or {}) if k in ("preinstall", "install", "postinstall")),
        "osv_malicious": sorted(v.get("id", "") for v in vulns if v.get("id", "").startswith("MAL-")),
        "osv_other": len([v for v in vulns if not v.get("id", "").startswith("MAL-")]),
    }


def main():
    """Looks up every flagged benign package on the npm registry, npm downloads and OSV, and writes
    label_check.json next to the triage output, so a benign label that may be wrong can be spotted."""
    ap = argparse.ArgumentParser()
    ap.add_argument("--detail", default="~/pg-fa-triage/out/triage_detail.json")
    ap.add_argument("--out", default="~/pg-fa-triage/out/label_check.json")
    ap.add_argument("--delay", type=float, default=0.3)
    args = ap.parse_args()
    with open(os.path.expanduser(args.detail), encoding="utf-8") as f:
        detail = json.load(f)
    results = {}
    for entry in detail:
        name, version = npm_name(entry["package"])
        results[entry["package"]] = dict(name=name, version=version, **check(name, version))
        time.sleep(args.delay)
    with open(os.path.expanduser(args.out), "w", encoding="utf-8") as f:
        json.dump(results, f, indent=1)
    for pid, r in results.items():
        flags = []
        if r["registry_status"] != 200:
            flags.append("registry %s" % r["registry_status"])
        if not r["version_on_npm"]:
            flags.append("version gone")
        if r["security_holding"]:
            flags.append("SECURITY HOLDING")
        if r["osv_malicious"]:
            flags.append("OSV " + ",".join(r["osv_malicious"]))
        if r["install_scripts"]:
            flags.append("scripts " + ",".join(r["install_scripts"]))
        print("%-45s dl/month %-9s %s" % (pid, r["monthly_downloads"], " | ".join(flags)))


if __name__ == "__main__":
    main()
