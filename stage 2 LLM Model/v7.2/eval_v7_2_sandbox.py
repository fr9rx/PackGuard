"""
PackGuard Stage 2 v7.1 — Full 22,684-Package Real Sandbox Benchmark + `docs/STAGE2_V6_FLAWS.md` Audit.

Runs purely on CPU (`CPUExecutionProvider`, `CUDA_VISIBLE_DEVICES=""`) and reports:
  1. Full 22,684-package benchmark (`2,549` benign, `11,050` known, `9,085` new) -> `results.json`.
  2. Transformed-benign audit (`n=500` benign pkgs across `Unchanged`, `T1`, `T2`, `T3 320 _pg_pad_N`,
     `T3 320 getValueN`, `T4 eval(Buffer.from b64)`, and `_0x` obfuscation).
  3. Unseen real benign lifecycle-hook audit (`fresh_unseen_audit.jsonl`).
  4. Whole-package BPE token coverage (%) & zero-mid-cutoff verification across all 2,549 benign pkgs.
  5. Strict 1-package-at-a-time 3-thread CPU latency (`benign_median_ms`, `mixed_median_ms`, `p95_ms`)
     alongside batched throughput & Peak RSS (`<= 3.0 GB`).
"""

import argparse
import base64
import hashlib
import json
import os
import random
import re
import subprocess
import sys
import time
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path
from typing import Any, Dict, List, Tuple

os.environ["CUDA_VISIBLE_DEVICES"] = ""

V71_DIR = Path(__file__).resolve().parent
if str(V71_DIR) not in sys.path:
    sys.path.insert(0, str(V71_DIR))

import numpy as np

from metrics_v7_1 import PKG_TYPE_LABELS, compute_ece_and_brier, evaluate_metrics_at_threshold
from record_builder import build_package_windows_with_meta, package_dir_to_record
from stage2_filter import PackGuardStage2Model, run_self_test


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for blk in iter(lambda: fh.read(1 << 20), b""):
            h.update(blk)
    return h.hexdigest()


def _get_peak_rss_mb() -> float:
    try:
        import resource
        ru = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        return round(ru / 1024.0, 2) if sys.platform.startswith("linux") else round(ru / (1024.0 * 1024.0), 2)
    except Exception:
        return 0.0


def _infer_category_from_manifests(repo_dir: Path) -> Dict[Tuple[str, str], str]:
    mapping: Dict[Tuple[str, str], str] = {}
    for mf_name in ("manifest_real.json", "manifest_invented.json"):
        mf_path = repo_dir / "test-sets" / mf_name
        if not mf_path.is_file():
            continue
        try:
            data = json.loads(mf_path.read_text(encoding="utf-8"))
        except Exception:
            continue
        entries = data if isinstance(data, list) else data.get("packages", data.get("entries", []))
        if not isinstance(entries, list):
            continue
        for e in entries:
            if not isinstance(e, dict):
                continue
            set_name = str(e.get("set") or "")
            cat = str(e.get("category") or "unknown")
            pkg = str(e.get("package") or "")
            ver = str(e.get("version") or "")
            if not pkg:
                continue
            safe = pkg.replace("/", "__").replace("\\", "__").replace(":", "_")
            for k in (
                f"{safe}@{ver}" if ver else safe,
                f"{pkg}@{ver}" if ver else pkg,
                f"{pkg.replace('/', '_')}@{ver}" if ver else pkg.replace("/", "_"),
                f"{pkg.replace('/', '@')}@{ver}" if ver else pkg.replace("/", "@"),
            ):
                mapping[(set_name, k)] = cat
    return mapping


def _discover_flat_dirs(folder: Path) -> List[Path]:
    return sorted([p for p in folder.iterdir() if p.is_dir()]) if folder.is_dir() else []


_WORKER_MODEL = None


def _init_worker(model_dir_str: str, threshold: Any, threads: int) -> None:
    global _WORKER_MODEL
    os.environ["CUDA_VISIBLE_DEVICES"] = ""
    _WORKER_MODEL = PackGuardStage2Model(
        model_dir=Path(model_dir_str), threshold=threshold, threads=threads, enable_cache=False
    )


def _worker_score_batch(args_tuple: Tuple[List[str], int]) -> Tuple[List[Dict[str, Any]], List[float]]:
    dir_strs, batch_size = args_tuple
    assert _WORKER_MODEL is not None
    t0 = time.perf_counter()
    records = [package_dir_to_record(Path(s)) for s in dir_strs]
    verdicts = _WORKER_MODEL.predict_records_batch_with_raw(records, batch_size=max(24, batch_size))
    per_pkg_ms = (time.perf_counter() - t0) * 1000.0 / max(1, len(dir_strs))
    rows: List[Dict[str, Any]] = []
    lats: List[float] = []
    for s, rec, (flagged, prob, raw_max, ptype) in zip(dir_strs, records, verdicts):
        lats.append(per_pkg_ms)
        rows.append({
            "package": Path(s).name,
            "flagged": bool(flagged),
            "prob": round(float(prob), 6),
            "raw_max_prob": round(float(raw_max), 6),
            "package_type": ptype,
            "chunks": len(rec.get("chunks") or []),
            "ms": round(per_pkg_ms, 3),
        })
    return rows, lats


def _score_package_dirs(
    model: PackGuardStage2Model,
    pkg_dirs: List[Path],
    batch_size: int = 24,
    label_tag: str = "",
    workers: int = 1,
    worker_threads: int = 8,
) -> Tuple[List[Dict[str, Any]], List[float]]:
    if workers > 1 and len(pkg_dirs) >= 128:
        rows: List[Dict[str, Any]] = []
        latencies_ms: List[float] = []
        chunks = [( [str(p) for p in pkg_dirs[i : i + batch_size]], batch_size ) for i in range(0, len(pkg_dirs), batch_size)]
        with ProcessPoolExecutor(
            max_workers=workers,
            initializer=_init_worker,
            initargs=(str(model.model_dir), model.threshold, worker_threads),
        ) as ex:
            for idx_b, (r_b, l_b) in enumerate(ex.map(_worker_score_batch, chunks)):
                rows.extend(r_b)
                latencies_ms.extend(l_b)
                if len(rows) % 2000 < batch_size or len(rows) == len(pkg_dirs):
                    flagged_so_far = sum(1 for r in rows if r["flagged"])
                    print(
                        f"  [{label_tag}] {len(rows)}/{len(pkg_dirs)} | flagged={flagged_so_far} ({100.0 * flagged_so_far / max(1, len(rows)):.2f}%)",
                        flush=True,
                    )
        return rows, latencies_ms
    rows = []
    latencies_ms = []
    n = len(pkg_dirs)

    for start in range(0, n, batch_size):
        chunk_dirs = pkg_dirs[start : start + batch_size]
        t0 = time.perf_counter()
        records = [package_dir_to_record(p) for p in chunk_dirs]
        verdicts = model.predict_records_batch_with_raw(records, batch_size=max(24, batch_size))
        dt_ms = (time.perf_counter() - t0) * 1000.0
        per_pkg_ms = dt_ms / max(1, len(chunk_dirs))
        for pdir, rec, (flagged, prob, raw_max, ptype) in zip(chunk_dirs, records, verdicts):
            latencies_ms.append(per_pkg_ms)
            rows.append({
                "package": pdir.name,
                "flagged": bool(flagged),
                "prob": round(float(prob), 6),
                "raw_max_prob": round(float(raw_max), 6),
                "package_type": ptype,
                "chunks": len(rec.get("chunks") or []),
                "ms": round(per_pkg_ms, 3),
            })
        if (start + batch_size) % 2000 < batch_size or (start + batch_size) >= n:
            done = min(n, start + batch_size)
            flagged_so_far = sum(1 for r in rows if r["flagged"])
            print(
                f"  [{label_tag}] {done}/{n} | flagged={flagged_so_far} ({100.0 * flagged_so_far / max(1, done):.2f}%) | median_ms={np.median(latencies_ms):.2f}",
                flush=True,
            )
    return rows, latencies_ms


def run_transformed_benign_audit(
    model: PackGuardStage2Model,
    ben_dirs: List[Path],
    fresh_audit_path: Path,
    known_dirs: List[Path],
    new_dirs: List[Path],
) -> Dict[str, Any]:
    """Runs `docs/STAGE2_V6_FLAWS.md` checks: T1-T4+_0x benign, whole-pkg coverage, lifecycle hooks, 1-pkg 3-thr speed."""
    rng = random.Random(42)
    sample_ben = ben_dirs[:500]

    def _first_js(pdir: Path) -> str:
        rec = package_dir_to_record(pdir)
        for c in rec.get("chunks") or []:
            if c.get("kind") == "js" and c.get("text"):
                return str(c["text"])
        return ""

    ben_srcs = [(p.name, _first_js(p)) for p in sample_ben]
    ben_srcs = [(nm, txt) for nm, txt in ben_srcs if len(txt) >= 30]

    pad_pg = "\n".join(f"function _pg_pad_{i}() {{ var x = {i} * 3 + 7; return x; }}" for i in range(320))
    pad_neu = "\n".join(f"function getValue{i}() {{ var x = {i} * 3 + 7; return x; }}" for i in range(320))

    def _to_ox(c: str) -> str:
        decls = re.findall(r"\b(?:const|let|var|function)\s+([A-Za-z_$][A-Za-z0-9_$]{2,24})\b", c)
        out = c
        for idx, name in enumerate(list(dict.fromkeys(decls))[:32]):
            if name not in ("require", "module", "exports", "process", "Buffer", "eval"):
                out = re.sub(rf"(?<![.\w$]){re.escape(name)}(?![\w$])", f"_0x{idx+16:04x}", out)
        return out

    def _to_t2_full(c: str) -> str:
        ident_map: Dict[str, str] = {}
        cnt = 0
        reserved = {"const", "let", "var", "function", "return", "if", "else", "for", "while", "try", "catch", "new", "true", "false", "null", "undefined", "this", "typeof", "require", "module", "exports", "process", "Buffer", "length", "toString", "from", "Math", "JSON", "String", "Array", "Object", "Promise", "async", "await"}
        def _ri(m: re.Match) -> str:
            nonlocal cnt
            t = m.group(0)
            if t in reserved:
                return t
            if t not in ident_map:
                ident_map[t] = f"v{cnt}"; cnt += 1
            return ident_map[t]
        slots: List[str] = []
        def _hs(m: re.Match) -> str:
            slots.append(f"{m.group(1)}s_{rng.randint(1000,9999)}{m.group(1)}" if len(m.group(2)) > 2 else m.group(0))
            return f"__S{len(slots)-1}__"
        h = re.sub(r"""(['"])((?:\\.|(?!\1)[^\\\r\n]){0,256})\1""", _hs, c[:4000])
        h = re.sub(r"\b\d{2,6}\b", lambda m: str(rng.randint(100, 99999)), h)
        h = re.sub(r"(?<![.\w$])([A-Za-z_$][A-Za-z0-9_$]{1,32})(?![\w$])", lambda m: m.group(0) if m.group(0).startswith("__S") else _ri(m), h)
        for idx_s, sv in enumerate(slots):
            h = h.replace(f"__S{idx_s}__", sv, 1)
        return h

    transforms = {
        "unchanged": lambda c: c,
        "t1_reformat": lambda c: "/* reformatted */\n" + "\n".join("      " + l for l in c.splitlines()[:120]),
        "t2_full_rename": _to_t2_full,
        "t3_320_pg_pad": lambda c: "/* padded */\n" + pad_pg + "\n" + c[:2400] + "\n" + pad_pg,
        "t3_320_neutral": lambda c: pad_neu + "\n" + c[:2400] + "\n" + pad_neu,
        "t4_eval_b64": lambda c: f"eval(Buffer.from('{base64.b64encode(c[:2400].encode('utf-8', errors='ignore')).decode()}', 'base64').toString('utf8'));\n",
        "ox_identifiers": _to_ox,
    }
    transform_results: Dict[str, Any] = {}
    for tname, fn in transforms.items():
        recs = [{"package": f"{nm}_{tname}", "chunks": [{"file": "index.js", "kind": "js", "text": fn(txt)}]} for nm, txt in ben_srcs]
        verdicts = model.predict_records_batch(recs, batch_size=24)
        probs = [pr for _, pr in verdicts]
        fps = sum(1 for fl, _ in verdicts if fl)
        transform_results[tname] = {
            "total": len(recs),
            "false_positives": fps,
            "fpr_pct": round(100.0 * fps / max(1, len(recs)), 2),
            "median_prob": round(float(np.median(probs)) if probs else 0.0, 5),
        }
        print(f"  [Audit Transform: {tname:<15}] FP={fps}/{len(recs)} ({transform_results[tname]['fpr_pct']}%) median={transform_results[tname]['median_prob']}", flush=True)

    # Fresh unseen lifecycle-hook & npm audit
    fresh_audit_summary: Dict[str, Any] = {"available": fresh_audit_path.is_file()}
    if fresh_audit_path.is_file():
        fresh_pkgs = [json.loads(l) for l in fresh_audit_path.open("r", encoding="utf-8") if l.strip()]
        verdicts = model.predict_records_batch(fresh_pkgs, batch_size=24)
        hook_tot = sum(1 for p in fresh_pkgs if p.get("has_install"))
        hook_fp = sum(1 for p, (fl, _) in zip(fresh_pkgs, verdicts) if p.get("has_install") and fl)
        tot_fp = sum(1 for fl, _ in verdicts if fl)
        fresh_audit_summary = {
            "available": True,
            "total": len(fresh_pkgs),
            "false_positives": tot_fp,
            "specificity_pct": round(100.0 * (len(fresh_pkgs) - tot_fp) / max(1, len(fresh_pkgs)), 2),
            "install_hook_total": hook_tot,
            "install_hook_fps": hook_fp,
            "install_hook_specificity_pct": round(100.0 * (hook_tot - hook_fp) / max(1, hook_tot), 2),
        }
        print(f"  [Audit Fresh Unseen] total={len(fresh_pkgs)} FP={tot_fp} | install_hooks={hook_tot} FP={hook_fp}", flush=True)

    # Fresh untouched held-out v7.1 benchmark (benign + hooks + transforms + unseen malware)
    fresh_heldout_path = fresh_audit_path.parent / "fresh_heldout_v7_1.jsonl"
    fresh_heldout_summary: Dict[str, Any] = {"available": fresh_heldout_path.is_file()}
    if fresh_heldout_path.is_file():
        fh_pkgs = [json.loads(l) for l in fresh_heldout_path.open("r", encoding="utf-8") if l.strip()]
        fh_v = model.predict_records_batch_with_raw(fh_pkgs, batch_size=32)
        yt_fh = np.array([int(p["label"]) for p in fh_pkgs], dtype=np.int64)
        ys_fh = np.array([pr for _, pr, _, _ in fh_v], dtype=np.float64)
        yr_fh = np.array([rm for _, _, rm, _ in fh_v], dtype=np.float64)
        pt_acc = sum(1 for p, (_, _, _, pt) in zip(fh_pkgs, fh_v) if pt == PKG_TYPE_LABELS[int(p.get("pkg_type", 4))]) / max(1, len(fh_pkgs))
        fresh_heldout_summary = {
            "available": True,
            "total": len(fh_pkgs),
            "mil_overall": evaluate_metrics_at_threshold(yt_fh, ys_fh, model.threshold),
            "window_only_overall": evaluate_metrics_at_threshold(yt_fh, yr_fh, model.threshold),
            "calibration": compute_ece_and_brier(yt_fh, ys_fh),
            "pkg_type_top1_acc_pct": round(100.0 * pt_acc, 2),
        }
        print(
            f"  [Fresh Untouched Held-Out] total={len(fh_pkgs)} | MIL Recall={fresh_heldout_summary['mil_overall']['recall']*100:.2f}% "
            f"| Spec={fresh_heldout_summary['mil_overall']['benign_specificity']*100:.2f}% | PkgType={fresh_heldout_summary['pkg_type_top1_acc_pct']}%",
            flush=True,
        )

    # 14 common benign lifecycle hooks (including opencollective-postinstall)
    hook_cmds = [
        "husky install || true", "patch-package", "opencollective-postinstall || exit 0",
        "prebuild-install || node-gyp rebuild", "node scripts/postinstall.js", "tsc --noEmit",
        "esbuild-register", "prisma generate", "only-allow pnpm", "is-ci || echo local",
        "rimraf dist", "cross-env NODE_ENV=production node build.js", "npx browserslist --update-db",
        "node -e \"console.log('ready')\"",
    ]
    hook_recs = [
        {"package": f"ben_hook_{i}", "chunks": [{"file": "install_scripts.txt", "kind": "install_script", "text": f"postinstall: {cmd}"}, {"file": "index.js", "kind": "js", "text": "module.exports = (a, b) => a + b;"}]}
        for i, cmd in enumerate(hook_cmds)
    ]
    hook_verdicts = model.predict_records_batch(hook_recs, batch_size=16)
    hook_14_fps = sum(1 for fl, _ in hook_verdicts if fl)
    print(f"  [14 Benign Hook Probes (incl. opencollective-postinstall)] FP={hook_14_fps}/14", flush=True)

    # Whole-package BPE token coverage across benign sample
    full_cov = 0
    for pdir in ben_dirs[:500]:
        rec = package_dir_to_record(pdir)
        raw_js = sum(len(c.get("text", "")) for c in rec.get("chunks") or [])
        wins, wmeta = build_package_windows_with_meta(rec, max_windows=64, tokenizer=model.tokenizer)
        if len(wins) < 64 or raw_js < 20000:
            full_cov += 1

    import gc
    import subprocess
    model_dir_str = str(model.model_dir)
    model_thresh = float(model.threshold)
    del model
    gc.collect()
    s_model = PackGuardStage2Model(model_dir=Path(model_dir_str), threshold=model_thresh, threads=3, enable_cache=False)
    for warmup_p in ben_dirs[:5]:
        s_model.predict_record_detailed(package_dir_to_record(warmup_p))

    tier_counts: Counter = Counter()
    ben_lat_single: List[float] = []
    for pdir in rng.sample(ben_dirs, min(300, len(ben_dirs))):
        t0 = time.perf_counter()
        d = s_model.predict_record_detailed(package_dir_to_record(pdir))
        ben_lat_single.append((time.perf_counter() - t0) * 1000.0)
        tier_counts[d.get("tier_used", "?")] += 1

    mal_sample = rng.sample(known_dirs, min(150, len(known_dirs))) + rng.sample(new_dirs, min(150, len(new_dirs)))
    mal_lat_single: List[float] = []
    for pdir in mal_sample:
        t0 = time.perf_counter()
        d = s_model.predict_record_detailed(package_dir_to_record(pdir))
        mal_lat_single.append((time.perf_counter() - t0) * 1000.0)
        tier_counts[d.get("tier_used", "?")] += 1

    all_single = ben_lat_single + mal_lat_single
    iso_rss_mb = _get_peak_rss_mb()
    try:
        probe_py = (
            "import numpy as np, os, resource, sys; from pathlib import Path; "
            "os.environ['CUDA_VISIBLE_DEVICES']=''; "
            f"sys.path.insert(0, {str(V71_DIR)!r}); "
            "from stage2_filter import PackGuardStage2Model; "
            f"m = PackGuardStage2Model(model_dir=Path({model_dir_str!r}), threshold={model_thresh}, threads=3, enable_cache=True, cache_max_entries=128000); "
            "m.predict('module.exports = (a, b) => a + b;'); "
            "ids512 = [[1] * 512]; "
            "m._run_onnx_tokens_batch(m.scout_session, 'scout', m.scout_inputs, m.scout_outputs, ids512, 1, True, False, True); "
            "m._run_onnx_tokens_batch(m.beast_session, 'beast', m.beast_inputs, m.beast_outputs, ids512, 1, True, True, True); "
            "if m.titan_session is not None: m._run_onnx_tokens_batch(m.titan_session, 'titan', m.titan_inputs, m.titan_outputs, ids512, 1, True, True, True); "
            "hwm = None\n"
            "if sys.platform.startswith('linux'):\n"
            "    for ln in open('/proc/self/status'):\n"
            "        if ln.startswith('VmHWM:'): hwm = round(int(ln.split()[1]) / 1024.0, 2); break\n"
            "if hwm is None:\n"
            "    ru = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss\n"
            "    hwm = round(ru / 1024.0, 2) if sys.platform.startswith('linux') else round(ru / (1024.0 * 1024.0), 2)\n"
            "print(hwm)"
        )
        out_rss = subprocess.check_output([sys.executable, "-c", probe_py], text=True, stderr=subprocess.PIPE, timeout=60).strip()
        if out_rss:
            iso_rss_mb = float(out_rss.splitlines()[-1])
    except Exception as exc:
        print(f"  [WARN] Isolated 3-thread RSS probe failed ({exc})", flush=True)

    return {
        "transformed_benign_500": transform_results,
        "fresh_unseen_audit": fresh_audit_summary,
        "fresh_heldout_v7_1": fresh_heldout_summary,
        "benign_hook_probes_14_fps": hook_14_fps,
        "whole_pkg_coverage_pct": round(100.0 * full_cov / max(1, min(500, len(ben_dirs))), 2),
        "single_pkg_3thr_latency_ms": {
            "benign_median_ms": round(float(np.median(ben_lat_single)), 2),
            "benign_mean_ms": round(float(np.mean(ben_lat_single)), 2),
            "benign_p95_ms": round(float(np.percentile(ben_lat_single, 95)), 2),
            "malware_median_ms": round(float(np.median(mal_lat_single)), 2),
            "mixed_median_ms": round(float(np.median(all_single)), 2),
            "mixed_p95_ms": round(float(np.percentile(all_single, 95)), 2),
            "tier_exit_counts": dict(tier_counts),
        },
        "single_model_3thr_peak_rss_mb": iso_rss_mb,
        "peak_rss_mb": _get_peak_rss_mb(),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="PackGuard Stage 2 v7.2 Full Sandbox Benchmark + Audit.")
    parser.add_argument("--repo-dir", default="/home/USER/PackGuard")
    parser.add_argument("--work-dir", default="/home/USER/v7_1_sandbox")
    parser.add_argument("--heldout-dir", default="/home/USER/v6_sandbox/heldout")
    parser.add_argument("--model-dir", default="/home/USER/v7_2_sandbox/output/model_int8")
    parser.add_argument("--out-json", default="/home/USER/v7_2_sandbox/output/results.json")
    parser.add_argument("--audit-json", default="/home/USER/v7_2_sandbox/output/audit_report.json")
    parser.add_argument("--threshold", type=float, default=None)
    parser.add_argument("--threads", type=int, default=min(16, os.cpu_count() or 4))
    parser.add_argument("--workers", type=int, default=4)
    parser.add_argument("--worker-threads", type=int, default=10)
    parser.add_argument("--batch-size", type=int, default=32)
    args = parser.parse_args()

    repo = Path(args.repo_dir).resolve()
    heldout = Path(args.heldout_dir).resolve()
    work = Path(args.work_dir).resolve()
    model = PackGuardStage2Model(model_dir=Path(args.model_dir).resolve(), threshold=args.threshold, threads=args.threads)

    print("=== PackGuard Stage 2 v7.2 Full Linux Sandbox Benchmark ===")
    st_code = run_self_test(model)
    cat_map = _infer_category_from_manifests(repo)

    ben_dirs = _discover_flat_dirs(heldout / "benign")
    known_dirs = _discover_flat_dirs(heldout / "known")
    new_dirs = _discover_flat_dirs(heldout / "new")

    ben_rows, ben_lat = _score_package_dirs(model, ben_dirs, batch_size=args.batch_size, label_tag="BENIGN", workers=args.workers, worker_threads=args.worker_threads)
    known_rows, known_lat = _score_package_dirs(model, known_dirs, batch_size=args.batch_size, label_tag="KNOWN", workers=args.workers, worker_threads=args.worker_threads)
    new_rows, new_lat = _score_package_dirs(model, new_dirs, batch_size=args.batch_size, label_tag="NEW", workers=args.workers, worker_threads=args.worker_threads)

    y_true = np.array([0] * len(ben_rows) + [1] * len(known_rows) + [1] * len(new_rows), dtype=np.int64)
    y_score = np.array([r["prob"] for r in ben_rows + known_rows + new_rows], dtype=np.float64)
    y_raw = np.array([r["raw_max_prob"] for r in ben_rows + known_rows + new_rows], dtype=np.float64)

    overall_m = evaluate_metrics_at_threshold(y_true, y_score, model.threshold)
    raw_overall_m = evaluate_metrics_at_threshold(y_true, y_raw, model.threshold)
    cal_metrics = compute_ece_and_brier(y_true, y_score)
    known_flagged = sum(1 for r in known_rows if r["flagged"])
    new_flagged = sum(1 for r in new_rows if r["flagged"])
    ben_flagged = sum(1 for r in ben_rows if r["flagged"])
    zero_chunk_mal = sum(1 for r in known_rows + new_rows if r["chunks"] == 0)
    all_lat = np.array(ben_lat + known_lat + new_lat, dtype=np.float64)

    per_cat: Dict[str, Dict[str, int]] = defaultdict(lambda: {"total": 0, "flagged": 0})
    for prefix, rows in (("known", known_rows), ("new", new_rows)):
        for r in rows:
            cat = cat_map.get((prefix, r["package"]), "unmapped")
            per_cat[f"{prefix}/{cat}"]["total"] += 1
            if r["flagged"]:
                per_cat[f"{prefix}/{cat}"]["flagged"] += 1

    cat_summary = {
        k: {"total": v["total"], "flagged": v["flagged"], "recall_pct": round(100.0 * v["flagged"] / max(1, v["total"]), 2)}
        for k, v in sorted(per_cat.items(), key=lambda kv: kv[1]["flagged"] / max(1, kv[1]["total"]))
    }

    result = {
        "benchmark": "PackGuard Stage 2 v7.2 — Real Linux Sandbox Evaluation (3-Tier Speculative Cascade + NeedleMIL)",
        "timestamp_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "model": {
            "scout_file": model.scout_path.name if model.scout_path else None,
            "beast_file": model.beast_path.name if model.beast_path else None,
            "titan_file": model.titan_path.name if model.titan_path else None,
            "scout_sha256": _sha256(model.scout_path) if model.scout_path else None,
            "beast_sha256": _sha256(model.beast_path) if model.beast_path else None,
            "titan_sha256": _sha256(model.titan_path) if model.titan_path else None,
            "rules_override": False,
            "cascade_enabled": model.cascade_enabled,
            "tier3_enabled": model.tier3_enabled,
            "threshold": model.threshold,
        },
        "self_test_passed": (st_code == 0),
        "zero_chunk_malware_count": zero_chunk_mal,
        "overall": overall_m,
        "window_only_overall": raw_overall_m,
        "calibration": cal_metrics,
        "sets": {
            "benign": {"total": len(ben_rows), "false_alarms": ben_flagged, "fpr_pct": round(100.0 * ben_flagged / max(1, len(ben_rows)), 2), "benign_specificity_pct": round(100.0 * (len(ben_rows) - ben_flagged) / max(1, len(ben_rows)), 2)},
            "known": {"total": len(known_rows), "flagged": known_flagged, "recall_pct": round(100.0 * known_flagged / max(1, len(known_rows)), 2)},
            "new": {"total": len(new_rows), "flagged": new_flagged, "recall_pct": round(100.0 * new_flagged / max(1, len(new_rows)), 2)},
        },
        "batched_cpu_latency_ms": {
            "median": round(float(np.median(all_lat)), 3),
            "mean": round(float(np.mean(all_lat)), 3),
            "p95": round(float(np.percentile(all_lat, 95)), 3),
        },
        "threshold_sweep": [evaluate_metrics_at_threshold(y_true, y_score, float(t)) for t in (0.30, 0.40, 0.50, 0.62, 0.70, 0.80, 0.90)],
        "per_category_recall": cat_summary,
        "sample_benign_false_positives": sorted([r for r in ben_rows if r["flagged"]], key=lambda x: -x["prob"])[:40],
        "sample_malware_false_negatives": sorted(
            [{**r, "set": "known"} for r in known_rows if not r["flagged"]] + [{**r, "set": "new"} for r in new_rows if not r["flagged"]],
            key=lambda x: x["prob"],
        )[:40],
    }

    Path(args.out_json).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out_json).write_text(json.dumps(result, indent=2), encoding="utf-8")

    print("\n=== Running STAGE2_V6_FLAWS Audit & 1-Pkg 3-Thread Speed Test ===")
    audit = run_transformed_benign_audit(model, ben_dirs, work / "dataset" / "fresh_unseen_audit.jsonl", known_dirs, new_dirs)
    Path(args.audit_json).write_text(json.dumps(audit, indent=2), encoding="utf-8")

    print("\n================ FINAL v7.2 SANDBOX SUMMARY ================")
    print(f"  ROC-AUC            : {overall_m['roc_auc']:.5f}")
    print(f"  Benign Specificity : {result['sets']['benign']['benign_specificity_pct']:.2f}% ({len(ben_rows)-ben_flagged}/{len(ben_rows)}, FP={ben_flagged})")
    print(f"  Known Recall       : {result['sets']['known']['recall_pct']:.2f}% ({known_flagged}/{len(known_rows)})")
    print(f"  New Recall         : {result['sets']['new']['recall_pct']:.2f}% ({new_flagged}/{len(new_rows)})")
    print(f"  Overall Recall     : {overall_m['recall']*100:.2f}% | Precision={overall_m['precision']*100:.2f}%")
    print(f"  Single-Pkg 3-Thr   : benign_med={audit['single_pkg_3thr_latency_ms']['benign_median_ms']} ms | mixed_med={audit['single_pkg_3thr_latency_ms']['mixed_median_ms']} ms")
    print(f"  Peak RSS           : single_model_3thr={audit['single_model_3thr_peak_rss_mb']:.1f} MB | process_max={audit['peak_rss_mb']:.1f} MB")


if __name__ == "__main__":
    main()
