#!/usr/bin/env python3
"""
PackGuard Stage 2 v8 — Leak-Free Hard Security-Adjacent Benign npm Harvester.

Collects real established npm packages (CLI/process runners, websocket/net/dns,
crypto/encoding, minified vendor bundles, and real package.json install hooks)
in memory via `package_bytes_to_record()`, strictly excluding any package whose
name or AST-skeleton hash overlaps `test-sets/` or `train_packages_mil.jsonl`.
"""

import argparse
from concurrent.futures import ThreadPoolExecutor, as_completed
import io
import json
import os
import sys
import tarfile
import time
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

V8_DIR = Path(__file__).resolve().parent
if str(V8_DIR) not in sys.path:
    sys.path.insert(0, str(V8_DIR))

from record_builder import compute_ast_skeleton_hashes, package_bytes_to_record, package_dir_to_record

SEARCH_QUERIES = [
    "child_process", "execa", "cross-spawn", "cluster", "pm2", "nodemon",
    "websocket", "ws", "socket.io", "multicast-dns", "dns", "net", "tls",
    "crypto", "ethereum", "wallet", "bip39", "secp256k1", "oauth", "jwt",
    "encoding", "iconv-lite", "zlib", "compression", "fingerprint", "telemetry",
    "systeminformation", "log4js", "bunyan", "winston", "pino", "tailwindcss",
    "css-tree", "postinstall", "prebuild-install", "node-gyp", "husky",
    "patch-package", "webpack", "esbuild", "rollup", "vite", "prismjs",
    "lodash", "commander", "yargs", "axios", "node-fetch", "undici",
]


def _http_get_bytes(url: str, timeout: float = 15.0) -> Optional[bytes]:
    req = urllib.request.Request(url, headers={"User-Agent": "PackGuard-Research-Harvester/8.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return resp.read()
    except Exception:
        return None


def _discover_candidates(target_names: int = 7500) -> List[Dict[str, Any]]:
    seen: Dict[str, Dict[str, Any]] = {}
    for q in SEARCH_QUERIES:
        if len(seen) >= target_names:
            break
        for frm in (0, 100):
            url = (
                "https://registry.npmjs.org/-/v1/search?"
                + urllib.parse.urlencode({"text": q, "size": 100, "from": frm})
            )
            raw = _http_get_bytes(url, timeout=15.0)
            if not raw:
                continue
            try:
                data = json.loads(raw.decode("utf-8", errors="replace"))
            except Exception:
                continue
            objs = data.get("objects") or []
            if not objs:
                break
            for obj in objs:
                pkg = obj.get("package") or {}
                name = str(pkg.get("name") or "").strip()
                if not name or name in seen:
                    continue
                score = obj.get("score") or {}
                detail = score.get("detail") or {}
                pop = float(detail.get("popularity") or 0.0)
                qual = float(detail.get("quality") or 0.0)
                if pop < 0.05 and qual < 0.45:
                    continue
                seen[name] = {
                    "name": name,
                    "version": str(pkg.get("version") or "latest"),
                    "query": q,
                    "popularity": pop,
                }
        print(f"  [Discover] query={q:<18} -> unique candidates={len(seen)}", flush=True)
    return list(seen.values())


def _collect_exclusion_sets(heldout_dir: Path, work_dir: Path) -> Tuple[Set[str], Set[str], Set[str]]:
    heldout_names: Set[str] = set()
    train_names: Set[str] = set()
    excl_skels: Set[str] = set()

    for sub in ("benign", "known", "new"):
        sdir = heldout_dir / sub
        if not sdir.is_dir():
            continue
        dirs = [d for d in sdir.iterdir() if d.is_dir()]
        for d in dirs:
            nm = d.name.rsplit("@", 1)[0]
            heldout_names.add(nm)
            heldout_names.add(nm.replace("__", "/"))
            heldout_names.add(d.name)

        def _skel_one(p: Path) -> Tuple[str, Set[str]]:
            try:
                rec = package_dir_to_record(p, max_files=64, max_bytes_per_file=512_000)
                return compute_ast_skeleton_hashes(rec)
            except Exception:
                return "", set()

        with ThreadPoolExecutor(max_workers=24) as pool:
            for pkg_h, file_hs in pool.map(_skel_one, dirs):
                if pkg_h:
                    excl_skels.add(pkg_h)
                excl_skels.update(file_hs)

    for rel_name in ("fresh_unseen_audit.jsonl", "fresh_heldout_v7_1.jsonl", "train_packages_mil.jsonl"):
        jpath = work_dir / "dataset" / rel_name
        if not jpath.is_file():
            jpath = work_dir / rel_name
        if not jpath.is_file():
            continue
        with jpath.open("r", encoding="utf-8") as fh:
            for ln in fh:
                if not ln.strip():
                    continue
                try:
                    rec = json.loads(ln)
                except Exception:
                    continue
                nm = str(rec.get("package") or "").rsplit("@", 1)[0]
                if rel_name == "train_packages_mil.jsonl":
                    if nm:
                        train_names.add(nm)
                        train_names.add(nm.replace("__", "/"))
                else:
                    if nm:
                        heldout_names.add(nm)
                        heldout_names.add(nm.replace("__", "/"))
                    pkg_h, file_hs = compute_ast_skeleton_hashes(rec)
                    if pkg_h:
                        excl_skels.add(pkg_h)
                    excl_skels.update(file_hs)
    return heldout_names, excl_skels, train_names


def _fetch_one_package(cand: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    name = cand["name"]
    enc_name = urllib.parse.quote(name, safe="@/")
    meta_raw = _http_get_bytes(f"https://registry.npmjs.org/{enc_name}/latest", timeout=12.0)
    if not meta_raw:
        return None
    try:
        meta = json.loads(meta_raw.decode("utf-8", errors="replace"))
    except Exception:
        return None
    if not isinstance(meta, dict):
        return None
    dist = meta.get("dist") or {}
    tb_url = dist.get("tarball")
    if not isinstance(tb_url, str) or not tb_url.startswith("http"):
        return None
    tb_bytes = _http_get_bytes(tb_url, timeout=20.0)
    if not tb_bytes or len(tb_bytes) > 8_000_000:
        return None

    files: Dict[str, bytes] = {}
    try:
        with tarfile.open(fileobj=io.BytesIO(tb_bytes), mode="r:gz") as tf:
            for member in tf.getmembers():
                if not member.isfile() or member.size <= 0 or member.size > 1_048_576:
                    continue
                rel = member.name.replace("\\", "/").lstrip("./")
                if rel.startswith("package/"):
                    rel = rel[len("package/"):]
                if not rel or "node_modules/" in rel:
                    continue
                fobj = tf.extractfile(member)
                if fobj is not None:
                    files[rel] = fobj.read()
                if len(files) >= 160:
                    break
    except Exception:
        return None
    if not files:
        return None

    ver = str(meta.get("version") or cand["version"])
    rec = package_bytes_to_record(f"{name}@{ver}", files)
    if not rec.get("chunks"):
        return None
    scripts = meta.get("scripts") if isinstance(meta.get("scripts"), dict) else {}
    has_install = any(k in scripts for k in ("preinstall", "install", "postinstall"))
    rec["label"] = 0
    rec["has_install"] = bool(has_install)
    rec["query_tag"] = cand["query"]
    return rec


def main() -> None:
    parser = argparse.ArgumentParser(description="Harvest hard security-adjacent benign npm packages for v8.")
    parser.add_argument("--heldout-dir", default="/home/USER/v6_sandbox/heldout")
    parser.add_argument("--work-dir", default="/home/USER/v7_1_sandbox")
    parser.add_argument("--out-jsonl", default="/home/USER/v8_sandbox/data/hard_benign_v8.jsonl")
    parser.add_argument("--target-count", type=int, default=3000)
    parser.add_argument("--workers", type=int, default=24)
    args = parser.parse_args()

    out_path = Path(args.out_jsonl)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    excl_json = out_path.parent / "heldout_exclusions.json"
    if out_path.is_file() and excl_json.is_file():
        existing = sum(1 for ln in out_path.open("r", encoding="utf-8") if ln.strip())
        if existing >= args.target_count:
            print(f"[Harvest] Reusing existing {out_path} ({existing} packages).", flush=True)
            return

    t0 = time.perf_counter()
    print("[Harvest] Collecting test-set exclusion names + AST skeleton hashes...", flush=True)
    heldout_names, excl_skels, train_names = _collect_exclusion_sets(Path(args.heldout_dir), Path(args.work_dir))
    excl_json.write_text(json.dumps({"names": sorted(heldout_names), "skels": sorted(excl_skels)}), encoding="utf-8")
    excl_names = heldout_names | train_names
    print(f"[Harvest] Heldout exclusions: {len(heldout_names)} names, {len(excl_skels)} AST skeletons (saved to {excl_json}).", flush=True)

    cands = [c for c in _discover_candidates(target_names=args.target_count * 3) if c["name"] not in excl_names]
    print(f"[Harvest] Downloading & filtering {len(cands)} candidate packages...", flush=True)

    kept: List[Dict[str, Any]] = []
    hook_cnt = 0
    leak_skipped = 0
    with ThreadPoolExecutor(max_workers=args.workers) as pool:
        futs = [pool.submit(_fetch_one_package, c) for c in cands[: args.target_count * 2]]
        for fut in as_completed(futs):
            rec = fut.result()
            if rec is None:
                continue
            pkg_h, file_hs = compute_ast_skeleton_hashes(rec)
            if (pkg_h and pkg_h in excl_skels) or any(h in excl_skels for h in file_hs):
                leak_skipped += 1
                continue
            kept.append(rec)
            if rec.get("has_install"):
                hook_cnt += 1
            if len(kept) % 250 == 0:
                print(f"  [Harvest] kept={len(kept)}/{args.target_count} (hooks={hook_cnt}, leak_skipped={leak_skipped})", flush=True)
            if len(kept) >= args.target_count:
                break

    with out_path.open("w", encoding="utf-8") as fh:
        for rec in kept:
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
    print(
        f"[Harvest] Done in {time.perf_counter() - t0:.1f}s -> {out_path} | "
        f"kept={len(kept)}, hooks={hook_cnt}, leak_skipped={leak_skipped}",
        flush=True,
    )


if __name__ == "__main__":
    main()
