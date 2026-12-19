#!/usr/bin/env python3
"""
PackGuard Full-Stack Live npm Scale Benchmark (Stage 1 v6 Compressor on CPU + Stage 2 v8.2 on GPU).

Streams real live npm packages in batches using /dev/shm RAM disk (zero NVMe bloat):
  1. Downloads real npm packages concurrently from registry.npmjs.org (JS/CJS/MJS + package.json only).
  2. Runs Stage 1 native C17 `packguard --mode known` (v6 compressor + benign veto) across all CPU cores.
  3. Runs Stage 2 `v8.2` 3-Tier Funnel (Scout6 -> Beast6+MIL -> Judge12/Titan) in BF16 on the RTX PRO 6000 GPU
     using the exact `best_threshold.json` and `prototype_bank.npz` from `output_v8_2/model_int8`.
  4. Logs per-batch metrics, combined Stage 1 + Stage 2 FP reduction, and all flagged live npm packages.
"""

import argparse
import concurrent.futures
import io
import json
import os
import random
import shutil
import subprocess
import sys
import tarfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import quote

import numpy as np
import requests
import torch

V8_DIR = Path(__file__).resolve().parent
if str(V8_DIR) not in sys.path:
    sys.path.insert(0, str(V8_DIR))

from metrics_v8 import PKG_TYPE_LABELS
from model_v8 import PackGuardFusedRoPEModel
from record_builder import package_dir_to_record
from stage2_filter import PackGuardStage2Model

NAMES_URL = "https://raw.githubusercontent.com/nice-registry/all-the-package-names/master/names.json"
VALID_EXTS = (".js", ".cjs", ".mjs")


class PackGuardStage2GPUModel(PackGuardStage2Model):
    """Exact PackGuard v8.2 3-Tier Funnel running PyTorch BF16 on GPU instead of CPU ONNX."""

    def __init__(
        self,
        model_dir: Path,
        ckpt_dir: Path,
        gpu_batch_size: int = 256,
        device_str: str = "cuda",
    ):
        self.device = torch.device(device_str if torch.cuda.is_available() else "cpu")
        self.gpu_batch_size = gpu_batch_size

        # Initialize calibration, tokenizer, proto_bank, MIL, and cascade thresholds via parent
        super().__init__(model_dir=model_dir, threads=4, threshold=None)

        # Free CPU ONNX sessions and load exact PyTorch v8.2 weights onto GPU
        self.scout_session = None
        self.beast_session = None
        self.titan_session = None

        self.gpu_models: Dict[str, PackGuardFusedRoPEModel] = {}
        for tag, preset, fname in (
            ("scout", "scout6", "scout6_v8.pt"),
            ("beast", "beast6", "beast6_v8.pt"),
            ("titan", "judge12", "judge12_v8.pt"),
        ):
            m = PackGuardFusedRoPEModel.from_preset(preset, 512).to(self.device)
            m.load_state_dict(torch.load(ckpt_dir / fname, map_location=self.device, weights_only=True))
            m.eval()
            self.gpu_models[tag] = m

        # Ensure parent cascade flags stay enabled
        self.scout_session = self.gpu_models["scout"]  # type: ignore[assignment]
        self.beast_session = self.gpu_models["beast"]  # type: ignore[assignment]
        self.titan_session = self.gpu_models["titan"]  # type: ignore[assignment]
        self.pad_id = 50283

    @torch.no_grad()
    def _run_onnx_tokens_batch(
        self,
        session: Any,
        model_tag: str,
        input_names: List[str],
        output_names: List[str],
        token_ids_list: List[List[int]],
        batch_size: int = 256,
        include_tactics: bool = True,
        include_emb: bool = False,
        include_pkg_type: bool = True,
    ) -> Tuple[np.ndarray, Optional[np.ndarray], Optional[np.ndarray], Optional[np.ndarray]]:
        n = len(token_ids_list)
        out_set = set(output_names)
        want_tac = bool(include_tactics and ("tactic_logits" in out_set or len(output_names) >= 2))
        want_pt = bool(include_pkg_type and ("pkg_type_logits" in out_set))
        want_emb = bool(include_emb and ("win_emb" in out_set))
        if n == 0:
            return (
                np.zeros((0, 2), dtype=np.float32),
                (np.zeros((0, 8), dtype=np.float32) if want_tac else None),
                (np.zeros((0, 64), dtype=np.float32) if want_emb else None),
                (np.zeros((0, len(PKG_TYPE_LABELS)), dtype=np.float32) if want_pt else None),
            )

        if "scout" in model_tag:
            model = self.gpu_models["scout"]
        elif "titan" in model_tag or "judge" in model_tag:
            model = self.gpu_models["titan"]
        else:
            model = self.gpu_models["beast"]

        bin_out = np.empty((n, 2), dtype=np.float32)
        tac_out = np.empty((n, 8), dtype=np.float32) if want_tac else None
        emb_out = np.empty((n, 64), dtype=np.float32) if want_emb else None
        pt_out = np.empty((n, len(PKG_TYPE_LABELS)), dtype=np.float32) if want_pt else None

        # Sort by length for minimal padding waste on GPU
        order = sorted(range(n), key=lambda i: len(token_ids_list[i]))
        bs = max(64, self.gpu_batch_size)
        use_amp = self.device.type == "cuda"
        for st in range(0, n, bs):
            bi = order[st : st + bs]
            max_l = max(2, min(self.max_length, max(len(token_ids_list[i]) for i in bi)))
            in_ids = torch.full((len(bi), max_l), self.pad_id, dtype=torch.long)
            att = torch.zeros((len(bi), max_l), dtype=torch.long)
            for r, oi in enumerate(bi):
                seq = token_ids_list[oi][:max_l]
                if seq:
                    in_ids[r, : len(seq)] = torch.tensor(seq, dtype=torch.long)
                    att[r, : len(seq)] = 1
            in_ids = in_ids.to(self.device, non_blocking=True)
            att = att.to(self.device, non_blocking=True)
            if use_amp:
                with torch.amp.autocast("cuda", dtype=torch.bfloat16):
                    b_lg, t_lg, p_lg, emb = model.forward_with_aux(in_ids, att)
            else:
                b_lg, t_lg, p_lg, emb = model.forward_with_aux(in_ids, att)
            b_np = b_lg.float().cpu().numpy()
            t_np = t_lg.float().cpu().numpy() if want_tac else None
            p_np = p_lg.float().cpu().numpy() if want_pt else None
            e_np = emb.float().cpu().numpy() if want_emb else None
            for r, oi in enumerate(bi):
                bin_out[oi] = b_np[r]
                if tac_out is not None and t_np is not None:
                    tac_out[oi] = t_np[r]
                if emb_out is not None and e_np is not None:
                    emb_out[oi] = e_np[r]
                if pt_out is not None and p_np is not None:
                    pt_out[oi] = p_np[r]
        return bin_out, tac_out, emb_out, pt_out


def _ensure_names_list(cache_path: Path, seed: int) -> List[str]:
    if not cache_path.is_file() or cache_path.stat().st_size < 1_000_000:
        print(f"[Names] Downloading official npm all-the-package-names tarball to {cache_path}...", flush=True)
        cache_path.parent.mkdir(parents=True, exist_ok=True)
        meta = requests.get("https://registry.npmjs.org/all-the-package-names/latest", timeout=20).json()
        r = requests.get(meta["dist"]["tarball"], timeout=90)
        r.raise_for_status()
        with tarfile.open(fileobj=io.BytesIO(r.content), mode="r:gz") as tf:
            for m in tf.getmembers():
                if m.name.endswith("names.json"):
                    fobj = tf.extractfile(m)
                    assert fobj is not None
                    cache_path.write_bytes(fobj.read())
                    break
    names = json.loads(cache_path.read_text(encoding="utf-8"))
    rng = random.Random(seed)
    rng.shuffle(names)
    print(f"[Names] Loaded & shuffled {len(names):,} real npm package names.", flush=True)
    return names


def _safe_dir_name(pkg_name: str, version: str) -> str:
    s = f"{pkg_name}@{version}".replace("/", "__").replace("\\", "__")
    return "".join(c if (c.isalnum() or c in "._-@+") else "_" for c in s)[:140]


def _download_one_package(
    pkg_name: str,
    batch_dir: Path,
    session: requests.Session,
    registry_base: str = "https://registry.npmmirror.com",
    max_tgz_bytes: int = 4 * 1024 * 1024,
    max_file_bytes: int = 262_144,
    max_files: int = 40,
) -> Optional[Dict[str, Any]]:
    try:
        enc_name = quote(pkg_name, safe="")
        r = session.get(f"{registry_base}/{enc_name}/latest", timeout=8)
        if r.status_code == 429:
            time.sleep(min(5.0, float(r.headers.get("Retry-After", 2))))
            return None
        if r.status_code != 200:
            return None
        meta = r.json()
        ver = str(meta.get("version") or "0.0.0")
        tarball_url = (meta.get("dist") or {}).get("tarball")
        if not tarball_url:
            return None

        rt = session.get(tarball_url, timeout=12, stream=True)
        if rt.status_code != 200:
            return None
        cl = rt.headers.get("Content-Length")
        if cl and int(cl) > max_tgz_bytes:
            rt.close()
            return None

        buf = io.BytesIO()
        tot = 0
        for chunk in rt.iter_content(chunk_size=65536):
            tot += len(chunk)
            if tot > max_tgz_bytes:
                rt.close()
                return None
            buf.write(chunk)
        rt.close()
        buf.seek(0)

        safe_nm = _safe_dir_name(pkg_name, ver)
        pkg_dir = batch_dir / safe_nm
        pkg_dir.mkdir(parents=True, exist_ok=True)

        extracted = 0
        has_pkg_json = False
        with tarfile.open(fileobj=buf, mode="r:gz") as tf:
            for member in tf.getmembers():
                if not member.isfile() or member.size <= 0 or member.size > max_file_bytes:
                    continue
                parts = Path(member.name).parts
                if not parts:
                    continue
                rel_parts = parts[1:] if parts[0] == "package" and len(parts) > 1 else parts
                rel_path = Path(*rel_parts)
                if ".." in rel_path.parts or rel_path.is_absolute():
                    continue
                low_name = rel_path.name.lower()
                is_root_pkg_json = (len(rel_path.parts) == 1 and low_name == "package.json")
                is_js = low_name.endswith(VALID_EXTS)
                if not (is_root_pkg_json or is_js):
                    continue
                if is_js and extracted >= max_files:
                    continue
                fobj = tf.extractfile(member)
                if fobj is None:
                    continue
                data = fobj.read(max_file_bytes)
                dest = pkg_dir / rel_path
                dest.parent.mkdir(parents=True, exist_ok=True)
                dest.write_bytes(data)
                if is_root_pkg_json:
                    has_pkg_json = True
                else:
                    extracted += 1

        if extracted == 0 and not has_pkg_json:
            shutil.rmtree(pkg_dir, ignore_errors=True)
            return None
        return {"package": pkg_name, "version": ver, "dir_name": safe_nm, "dir": str(pkg_dir), "js_files": extracted}
    except Exception:
        return None


def _run_stage1_batch(
    packguard_bin: str,
    refs_dir: str,
    benign_dir: str,
    pkg_dirs: List[str],
    report_dir: Path,
    threads: int,
    s1_p: int = 32,
    s1_q: int = 16,
) -> Tuple[Dict[str, Dict[str, Any]], float]:
    report_dir.mkdir(parents=True, exist_ok=True)
    cmd = [
        packguard_bin,
        "--mode", "known",
        "-p", str(s1_p),
        "-q", str(s1_q),
        "-j", str(threads),
        "-B", benign_dir,
        "-d", str(report_dir),
        refs_dir,
    ] + pkg_dirs
    t0 = time.perf_counter()
    proc = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True)
    dt = time.perf_counter() - t0
    if proc.returncode not in (0, 1):
        print(f"  [Stage1 Warn] exit={proc.returncode} stderr={proc.stderr[:300]}", flush=True)

    out: Dict[str, Dict[str, Any]] = {}
    for rf in report_dir.glob("*.json"):
        try:
            obj = json.loads(rf.read_text(encoding="utf-8"))
            out[rf.stem] = {
                "flagged": bool(obj.get("flagged", False)),
                "score": obj.get("score"),
                "norm_score": obj.get("score_normalized"),
            }
        except Exception:
            continue
    if pkg_dirs and not out:
        raise RuntimeError(f"Stage 1 packguard produced 0 reports! exit={proc.returncode} stderr={proc.stderr[:400]}")
    return out, dt


def main() -> None:
    parser = argparse.ArgumentParser(description="Live 200k npm Full PackGuard (v6 CPU + v8.2 GPU) Benchmark")
    parser.add_argument("--target", type=int, default=200_000)
    parser.add_argument("--batch-size", type=int, default=1000)
    parser.add_argument("--dl-workers", type=int, default=64)
    parser.add_argument("--cpu-threads", type=int, default=48)
    parser.add_argument("--s1-p", type=int, default=32)
    parser.add_argument("--s1-q", type=int, default=16)
    parser.add_argument("--gpu-batch", type=int, default=256)
    parser.add_argument("--seed", type=int, default=2026)
    parser.add_argument("--packguard-bin", default="/home/USER/PackGuard/build/packguard")
    parser.add_argument("--refs-dir", default="/home/USER/packguard-data/combined/malware_js")
    parser.add_argument("--benign-dir", default="/home/USER/packguard-data/v7/benign_refs")
    parser.add_argument("--model-dir", default="/home/USER/v8_sandbox/output_v8_2/model_int8")
    parser.add_argument("--ckpt-dir", default="/home/USER/v8_sandbox/checkpoints")
    parser.add_argument("--out-dir", default="/home/USER/v8_sandbox/live_200k")
    parser.add_argument("--ram-dir", default="/tmp/pg_200k")
    parser.add_argument("--registry", default="https://registry.npmmirror.com")
    parser.add_argument("--s2-audit-rate", type=float, default=0.10, help="Fraction of S1-unflagged packages also audited by S2 GPU (1.0 = all)")
    args = parser.parse_args()

    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    ram_dir = Path(args.ram_dir)
    if ram_dir.exists():
        shutil.rmtree(ram_dir, ignore_errors=True)
    ram_dir.mkdir(parents=True, exist_ok=True)

    names = _ensure_names_list(out_dir / "all_npm_names.json", args.seed)
    print(f"[Init] Loading PackGuard v8.2 GPU model on {torch.cuda.get_device_name(0) if torch.cuda.is_available() else 'CPU'}...", flush=True)
    s2_model = PackGuardStage2GPUModel(
        model_dir=Path(args.model_dir),
        ckpt_dir=Path(args.ckpt_dir),
        gpu_batch_size=args.gpu_batch,
    )
    print("[Init] v8.2 GPU model ready.", flush=True)

    # Persistent HTTP session pool
    adapter = requests.adapters.HTTPAdapter(pool_connections=args.dl_workers, pool_maxsize=args.dl_workers)
    http_sess = requests.Session()
    http_sess.mount("https://", adapter)
    http_sess.mount("http://", adapter)
    http_sess.headers.update({"User-Agent": "PackGuard-ISEF2026-Benchmark/1.0"})

    flagged_log = out_dir / "flagged_packages.jsonl"
    summary_path = out_dir / "live_200k_summary.json"

    stats: Dict[str, Any] = {
        "target": args.target,
        "scanned": 0,
        "attempted": 0,
        "stage1_flagged": 0,
        "stage2_scored": 0,
        "stage2_flagged": 0,
        "both_flagged": 0,
        "stage1_only_flagged": 0,
        "stage2_audit_scored": 0,
        "stage2_audit_flagged": 0,
        "tier_counts": {},
        "total_dl_sec": 0.0,
        "total_s1_sec": 0.0,
        "total_rec_sec": 0.0,
        "total_s2_sec": 0.0,
        "batches_done": 0,
        "started_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }

    cursor = 0
    t_global = time.perf_counter()
    batch_num = 0

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.dl_workers) as dl_pool, \
         concurrent.futures.ThreadPoolExecutor(max_workers=min(32, args.cpu_threads)) as rec_pool, \
         concurrent.futures.ThreadPoolExecutor(max_workers=2) as stage_pool:

        def _fetch_batch(b_idx: int, need_n: int) -> Tuple[Path, List[Dict[str, Any]], float, int]:
            nonlocal cursor
            grab = min(int(need_n * 2.5) + 100, len(names) - cursor)
            if grab <= 0:
                return ram_dir / f"b_{b_idx:04d}", [], 0.0, 0
            cand_names = names[cursor : cursor + grab]
            cursor += grab
            b_dir_local = ram_dir / f"b_{b_idx:04d}"
            b_pkgs_local = b_dir_local / "pkgs"
            b_pkgs_local.mkdir(parents=True, exist_ok=True)
            t0 = time.perf_counter()
            futs = [dl_pool.submit(_download_one_package, nm, b_pkgs_local, http_sess, args.registry) for nm in cand_names]
            got: List[Dict[str, Any]] = []
            for f in concurrent.futures.as_completed(futs):
                res = f.result()
                if res is not None:
                    got.append(res)
            return b_dir_local, got, time.perf_counter() - t0, len(cand_names)

        audit_rng = random.Random(args.seed + 77)
        # Prefetch batch 1
        next_fut = stage_pool.submit(_fetch_batch, 1, min(args.batch_size, args.target))

        while stats["scanned"] < args.target and next_fut is not None:
            batch_num += 1
            b_dir, pkgs, t_dl, n_att = next_fut.result()
            stats["attempted"] += n_att
            next_fut = None

            rem_after = args.target - (stats["scanned"] + len(pkgs))
            if rem_after > 0 and cursor < len(names):
                next_fut = stage_pool.submit(_fetch_batch, batch_num + 1, min(args.batch_size, rem_after))

            if not pkgs:
                shutil.rmtree(b_dir, ignore_errors=True)
                continue

            rem = args.target - stats["scanned"]
            if len(pkgs) > rem:
                pkgs = pkgs[:rem]

            b_reps_dir = b_dir / "reports"

            # Stage 1: Native C17 v6 Compressor on 48 vCPUs (runs while batch N+1 downloads in background!)
            s1_map, t_s1 = _run_stage1_batch(
                args.packguard_bin,
                args.refs_dir,
                args.benign_dir,
                [p["dir"] for p in pkgs],
                b_reps_dir,
                args.cpu_threads,
                args.s1_p,
                args.s1_q,
            )

            # Select 100% of S1-flagged packages + audit sample of S1-unflagged for Stage 2 GPU
            s2_indices: List[int] = []
            s1_flags: List[bool] = []
            for idx_p, p in enumerate(pkgs):
                f1 = bool(s1_map.get(p["dir_name"], {}).get("flagged", False))
                s1_flags.append(f1)
                if f1 or (args.s2_audit_rate >= 1.0) or (audit_rng.random() < args.s2_audit_rate):
                    s2_indices.append(idx_p)

            t_rec0 = time.perf_counter()
            s2_pkgs = [pkgs[i] for i in s2_indices]
            recs = list(rec_pool.map(lambda p: package_dir_to_record(Path(p["dir"])), s2_pkgs))
            t_rec = time.perf_counter() - t_rec0

            t_s20 = time.perf_counter()
            s2_preds_sub = s2_model.predict_records_batch_detailed(recs, batch_size=args.gpu_batch) if recs else []
            t_s2 = time.perf_counter() - t_s20
            s2_by_idx = {idx_p: pr for idx_p, pr in zip(s2_indices, s2_preds_sub)}

            flagged_lines: List[str] = []
            for idx_p, (p, f1) in enumerate(zip(pkgs, s1_flags)):
                s1 = s1_map.get(p["dir_name"], {"flagged": False, "score": None, "norm_score": None})
                if f1:
                    stats["stage1_flagged"] += 1
                pr = s2_by_idx.get(idx_p)
                if pr is not None:
                    stats["stage2_scored"] += 1
                    f2, s2_prob, s2_raw_max, pt_name, tier = pr
                    f2 = bool(f2)
                    tier = str(tier)
                    stats["tier_counts"][tier] = stats["tier_counts"].get(tier, 0) + 1
                    if f2:
                        stats["stage2_flagged"] += 1
                    if f1 and f2:
                        stats["both_flagged"] += 1
                    elif f1:
                        stats["stage1_only_flagged"] += 1
                    else:
                        stats["stage2_audit_scored"] += 1
                        if f2:
                            stats["stage2_audit_flagged"] += 1
                    if f1 or f2:
                        flagged_lines.append(json.dumps({
                            "package": p["package"],
                            "version": p["version"],
                            "stage1_flagged": f1,
                            "stage1_score": s1.get("score"),
                            "stage1_norm_score": s1.get("norm_score"),
                            "stage2_flagged": f2,
                            "stage2_prob": round(float(s2_prob), 6),
                            "stage2_raw_max": round(float(s2_raw_max), 6),
                            "tier_used": tier,
                            "package_type": pt_name,
                        }))

            if flagged_lines:
                with flagged_log.open("a", encoding="utf-8") as fh:
                    fh.write("\n".join(flagged_lines) + "\n")

            stats["scanned"] += len(pkgs)
            stats["total_dl_sec"] += t_dl
            stats["total_s1_sec"] += t_s1
            stats["total_rec_sec"] += t_rec
            stats["total_s2_sec"] += t_s2
            stats["batches_done"] = batch_num

            elapsed = time.perf_counter() - t_global
            rate_min = (stats["scanned"] / max(elapsed, 1e-6)) * 60.0
            eta_min = (args.target - stats["scanned"]) / max(rate_min, 1e-6)
            s1_pct = (stats["stage1_flagged"] / max(1, stats["scanned"])) * 100.0
            s2_aud_pct = (stats["stage2_audit_flagged"] / max(1, stats["stage2_audit_scored"])) * 100.0
            both_pct = (stats["both_flagged"] / max(1, stats["scanned"])) * 100.0
            fp_red = ((stats["stage1_flagged"] - stats["both_flagged"]) / max(1, stats["stage1_flagged"])) * 100.0

            stats["elapsed_sec"] = round(elapsed, 1)
            stats["rate_pkgs_per_min"] = round(rate_min, 1)
            stats["stage1_flag_rate_pct"] = round(s1_pct, 4)
            stats["stage2_audit_flag_rate_pct"] = round(s2_aud_pct, 4)
            stats["combined_flag_rate_pct"] = round(both_pct, 4)
            stats["stage2_fp_reduction_of_stage1_pct"] = round(fp_red, 2)
            summary_path.write_text(json.dumps(stats, indent=2), encoding="utf-8")

            print(
                f"[Batch {batch_num:03d}] scanned={stats['scanned']:,}/{args.target:,} ({rate_min:,.0f} pkg/min, ETA={eta_min:.1f}m) | "
                f"dl={t_dl:.1f}s s1_cpu={t_s1:.1f}s rec={t_rec:.1f}s s2_gpu={t_s2:.1f}s (s2_n={len(s2_indices)}) | "
                f"S1={stats['stage1_flagged']} ({s1_pct:.2f}%) BOTH={stats['both_flagged']} ({both_pct:.3f}%, S2 cut {fp_red:.1f}% of S1) "
                f"S2_aud={stats['stage2_audit_flagged']}/{stats['stage2_audit_scored']} ({s2_aud_pct:.2f}%)",
                flush=True,
            )
            shutil.rmtree(b_dir, ignore_errors=True)

    stats["finished_utc"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    summary_path.write_text(json.dumps(stats, indent=2), encoding="utf-8")
    shutil.rmtree(ram_dir, ignore_errors=True)
    print(f"=== LIVE_200K_COMPLETE: scanned={stats['scanned']:,} in {stats['elapsed_sec']:.1f}s ===", flush=True)


if __name__ == "__main__":
    main()
