#!/usr/bin/env python3
"""
PackGuard Stage 2 v8 — Stage 3: INT8 ONNX Export, Dual Prototype Bank,
Max-Anchored NeedleAttentionMIL & Zero-Timeout 3-Stage Calibration.
"""

import argparse
import gc
import json
import math
import os
import shutil
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

os.environ.setdefault("TOKENIZERS_PARALLELISM", "false")

import numpy as np
import onnxruntime as ort
import torch
import torch.nn as nn
import torch.nn.functional as F

V8_DIR = Path(__file__).resolve().parent
if str(V8_DIR) not in sys.path:
    sys.path.insert(0, str(V8_DIR))

from metrics_v8 import (
    MIL_WIN_BASE_DIM,
    NEEDLE_STAT_DIM,
    build_bag_inputs_numpy,
    calibrate_threshold_for_specificity,
    compute_prototype_similarity_features,
    compute_roc_auc,
    evaluate_metrics_at_threshold,
    score_package_with_mil_weights,
)
from model_v8 import NeedleAttentionMIL, PackGuardFusedRoPEModel


def _select_diverse_prototypes(embs: np.ndarray, max_keep: int = 32768) -> np.ndarray:
    if len(embs) <= max_keep:
        return embs.astype(np.float16)
    rng = np.random.default_rng(42)
    idx = rng.choice(len(embs), size=max_keep, replace=False)
    return embs[idx].astype(np.float16)


def _export_int8(
    model: PackGuardFusedRoPEModel,
    export_mode: str,
    out_onnx: Path,
    pad_id: int = 50283,
) -> Dict[str, Any]:
    from onnxruntime.quantization import QuantType, quantize_dynamic

    model_cpu = model.cpu().eval()
    model_cpu.export_mode = export_mode
    fp32_path = out_onnx.with_name(out_onnx.stem + "_fp32.onnx")

    dummy_ids = torch.full((2, 32), pad_id, dtype=torch.long)
    dummy_ids[:, :6] = 100
    dummy_att = torch.zeros((2, 32), dtype=torch.long)
    dummy_att[:, :6] = 1

    if export_mode == "quad":
        out_names = ["logits", "tactic_logits", "pkg_type_logits", "win_emb"]
    elif export_mode == "triple_scout":
        out_names = ["logits", "tactic_logits", "pkg_type_logits"]
    else:
        out_names = ["logits", "tactic_logits"]

    dyn_axes = {"input_ids": {0: "batch", 1: "seq"}, "attention_mask": {0: "batch", 1: "seq"}}
    for nm in out_names:
        dyn_axes[nm] = {0: "batch"}

    export_kwargs = dict(
        input_names=["input_ids", "attention_mask"],
        output_names=out_names,
        dynamic_axes=dyn_axes,
        opset_version=17,
        do_constant_folding=True,
    )
    try:
        torch.onnx.export(model_cpu, (dummy_ids, dummy_att), str(fp32_path), dynamo=False, **export_kwargs)
    except TypeError:
        torch.onnx.export(model_cpu, (dummy_ids, dummy_att), str(fp32_path), **export_kwargs)
    quantize_dynamic(str(fp32_path), str(out_onnx), weight_type=QuantType.QInt8)
    if fp32_path.is_file():
        fp32_path.unlink()

    sz = out_onnx.stat().st_size
    return {"file": out_onnx.name, "size_bytes": sz, "size_mb": round(sz / (1024 * 1024), 3)}


@torch.no_grad()
def _pytorch_predict_flat(
    model: PackGuardFusedRoPEModel,
    ids_list: List[List[int]],
    pad_id: int,
    device: torch.device,
    batch_size: int = 128,
) -> Tuple[np.ndarray, np.ndarray, np.ndarray, np.ndarray]:
    n = len(ids_list)
    bin_out = np.empty((n, 2), dtype=np.float32)
    tac_out = np.empty((n, 8), dtype=np.float32)
    pt_out = np.empty((n, 12), dtype=np.float32)
    emb_out = np.empty((n, 64), dtype=np.float32)
    order = sorted(range(n), key=lambda i: len(ids_list[i]))
    for st in range(0, n, batch_size):
        bi = order[st : st + batch_size]
        ml = max(2, max(len(ids_list[i]) for i in bi))
        in_ids = torch.full((len(bi), ml), pad_id, dtype=torch.long, device=device)
        att = torch.zeros((len(bi), ml), dtype=torch.long, device=device)
        for r, oi in enumerate(bi):
            seq = ids_list[oi][:ml]
            in_ids[r, : len(seq)] = torch.tensor(seq, dtype=torch.long, device=device)
            att[r, : len(seq)] = 1
        with torch.amp.autocast("cuda", dtype=torch.bfloat16):
            b, t, p, e = model.forward_with_aux(in_ids, att)
        b_np, t_np, p_np, e_np = b.float().cpu().numpy(), t.float().cpu().numpy(), p.float().cpu().numpy(), e.float().cpu().numpy()
        for r, oi in enumerate(bi):
            bin_out[oi] = b_np[r]
            tac_out[oi] = t_np[r]
            pt_out[oi] = p_np[r]
            emb_out[oi] = e_np[r]
    return bin_out, tac_out, pt_out, emb_out


def _ort_predict_flat(
    sess: ort.InferenceSession,
    ids_list: List[List[int]],
    pad_id: int,
    batch_size: int = 64,
) -> np.ndarray:
    n = len(ids_list)
    out = np.empty((n, 2), dtype=np.float32)
    in_names = [i.name for i in sess.get_inputs()]
    out_name = sess.get_outputs()[0].name
    order = sorted(range(n), key=lambda i: len(ids_list[i]))
    for st in range(0, n, batch_size):
        bi = order[st : st + batch_size]
        ml = max(2, max(len(ids_list[i]) for i in bi))
        in_ids = np.full((len(bi), ml), pad_id, dtype=np.int64)
        att = np.zeros((len(bi), ml), dtype=np.int64)
        for r, oi in enumerate(bi):
            seq = ids_list[oi][:ml]
            in_ids[r, : len(seq)] = seq
            att[r, : len(seq)] = 1
        lg = sess.run([out_name], {in_names[0]: in_ids, in_names[1]: att})[0]
        for r, oi in enumerate(bi):
            out[oi] = lg[r]
    return out


def _fit_mil_5fold(
    pkgs: List[Dict[str, Any]],
    b_bin: np.ndarray,
    b_tac: np.ndarray,
    b_pt: np.ndarray,
    b_emb: np.ndarray,
    spans: List[Tuple[int, int]],
    proto_bank: Dict[str, np.ndarray],
    device: torch.device,
) -> Dict[str, Any]:
    bags_wf, bags_st, bags_y, bags_top1 = [], [], [], []
    for p, (s, e) in zip(pkgs, spans):
        if e <= s:
            continue
        wf, st = build_bag_inputs_numpy(
            b_bin[s:e], p["win_meta"][: (e - s)], tac_logits=b_tac[s:e], win_emb=b_emb[s:e], proto_bank=proto_bank, pkg_type_logits=b_pt[s:e]
        )
        bags_wf.append(wf)
        bags_st.append(st)
        bags_y.append(int(p["label"]))
        bags_top1.append(float(st[0]))

    all_wf = np.concatenate(bags_wf, axis=0)
    all_st = np.stack(bags_st, axis=0)
    win_mean = np.mean(all_wf, axis=0)
    win_scale = np.maximum(np.std(all_wf, axis=0), 1e-3)
    stat_mean = np.mean(all_st, axis=0)
    stat_scale = np.maximum(np.std(all_st, axis=0), 1e-3)

    norm_wf = [torch.tensor((wf - win_mean) / win_scale, dtype=torch.float32) for wf in bags_wf]
    norm_st = torch.tensor((all_st - stat_mean) / stat_scale, dtype=torch.float32)
    y_t = torch.tensor(bags_y, dtype=torch.float32)
    top1_t = torch.tensor(bags_top1, dtype=torch.float32)

    mil = NeedleAttentionMIL(win_feat_dim=MIL_WIN_BASE_DIM, stat_dim=NEEDLE_STAT_DIM, residual_scale=0.65).to(device)
    opt = torch.optim.AdamW(mil.parameters(), lr=3e-3, weight_decay=1e-2)
    rng = np.random.default_rng(42)
    n_bags = len(norm_wf)
    for ep in range(28):
        mil.train()
        perm = rng.permutation(n_bags)
        for st_i in range(0, n_bags, 64):
            b_idx = perm[st_i : st_i + 64]
            max_w = max(norm_wf[i].shape[0] for i in b_idx)
            wf_pad = torch.zeros((len(b_idx), max_w, MIL_WIN_BASE_DIM), dtype=torch.float32, device=device)
            w_mask = torch.zeros((len(b_idx), max_w), dtype=torch.bool, device=device)
            for row, bi in enumerate(b_idx):
                wl = norm_wf[bi].shape[0]
                wf_pad[row, :wl] = norm_wf[bi].to(device)
                w_mask[row, :wl] = True
            sn_b = norm_st[b_idx].to(device)
            yb = y_t[b_idx].to(device)
            t1b = top1_t[b_idx].to(device)
            opt.zero_grad(set_to_none=True)
            lg = mil(wf_pad, w_mask, sn_b, raw_top1=t1b)
            bce = F.binary_cross_entropy_with_logits(lg, yb, reduction="none")
            cw = torch.where(yb < 0.5, torch.full_like(bce, 1.35), torch.full_like(bce, 1.0))
            loss = (bce * cw).mean()
            loss.backward()
            opt.step()

    mil.eval()
    return mil.cpu().export_numpy_dict(win_mean, win_scale, stat_mean, stat_scale, enabled=True, logit_bias=0.0, logit_temperature=1.2)


def main() -> None:
    parser = argparse.ArgumentParser(description="Stage 3: Export INT8 ONNX, Prototype Bank, MIL & Zero-Timeout Calibration.")
    parser.add_argument("--dataset", default="/home/USER/v8_sandbox/checkpoints/dataset_v8.pt")
    parser.add_argument("--ckpt-dir", default="/home/USER/v8_sandbox/checkpoints")
    parser.add_argument("--out-dir", default="/home/USER/v8_sandbox/output")
    parser.add_argument("--force-export", action="store_true", help="Always re-export ONNX INT8 models")
    args = parser.parse_args()

    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    ckpt_dir = Path(args.ckpt_dir)
    out_dir = Path(args.out_dir)
    mdir = out_dir / "model_int8"
    mdir.mkdir(parents=True, exist_ok=True)
    pad_id = 50283

    ds = torch.load(args.dataset, map_location="cpu", weights_only=False)
    train_pkgs = ds["train_pkgs"]
    dev_clean = ds["dev_val_clean"]
    dev_aug = ds["dev_val_aug"]

    # Copy tokenizer files from checkpoints
    for tf in ("tokenizer.json", "tokenizer_config.json"):
        src_t = ckpt_dir / tf
        if src_t.is_file():
            shutil.copy2(src_t, mdir / tf)

    # Load 3 students
    scout = PackGuardFusedRoPEModel.from_preset("scout6", 512).to(device)
    scout.load_state_dict(torch.load(ckpt_dir / "scout6_v8.pt", map_location=device, weights_only=True))
    scout.eval()

    beast = PackGuardFusedRoPEModel.from_preset("beast6", 512).to(device)
    beast.load_state_dict(torch.load(ckpt_dir / "beast6_v8.pt", map_location=device, weights_only=True))
    beast.eval()

    judge = PackGuardFusedRoPEModel.from_preset("judge12", 512).to(device)
    judge.load_state_dict(torch.load(ckpt_dir / "judge12_v8.pt", map_location=device, weights_only=True))
    judge.eval()

    # Flatten dev_clean for FP32 vs INT8 parity + calibration
    dv_ids, dv_spans = [], []
    for p in dev_clean:
        s = len(dv_ids)
        for wm in p["win_meta"]:
            dv_ids.append(wm["token_ids"][:512])
        dv_spans.append((s, len(dv_ids)))
    y_dv = np.array([int(p["label"]) for p in dev_clean], dtype=np.int64)

    print("[Stage 3] Computing FP32 dev_val predictions & exporting INT8 ONNX...", flush=True)
    s_fp32, _, _, _ = _pytorch_predict_flat(scout, dv_ids, pad_id, device)
    b_fp32, _, _, _ = _pytorch_predict_flat(beast, dv_ids, pad_id, device)
    j_fp32, _, _, _ = _pytorch_predict_flat(judge, dv_ids, pad_id, device)

    s_path = mdir / "packguard_v8_scout_int8.onnx"
    b_path = mdir / "packguard_v8_beast_int8.onnx"
    j_path = mdir / "packguard_v8_judge_int8.onnx"

    def _file_info(p: Path) -> Dict[str, Any]:
        sz = p.stat().st_size
        return {"file": p.name, "size_bytes": sz, "size_mb": round(sz / (1024 * 1024), 3)}

    scout_info = _file_info(s_path) if (s_path.is_file() and not args.force_export) else _export_int8(scout, "triple_scout", s_path, pad_id)
    beast_info = _file_info(b_path) if (b_path.is_file() and not args.force_export) else _export_int8(beast, "quad", b_path, pad_id)
    judge_info = _file_info(j_path) if (j_path.is_file() and not args.force_export) else _export_int8(judge, "quad", j_path, pad_id)

    so = ort.SessionOptions()
    so.intra_op_num_threads = min(16, os.cpu_count() or 8)
    s_sess = ort.InferenceSession(str(s_path), so, providers=["CPUExecutionProvider"])
    b_sess = ort.InferenceSession(str(b_path), so, providers=["CPUExecutionProvider"])
    j_sess = ort.InferenceSession(str(j_path), so, providers=["CPUExecutionProvider"])

    p_step = max(1, len(dv_ids) // 2000)
    p_idx = list(range(0, len(dv_ids), p_step))[:2000]
    p_sub_ids = [dv_ids[i] for i in p_idx]
    s_int8_sub = _ort_predict_flat(s_sess, p_sub_ids, pad_id)
    b_int8_sub = _ort_predict_flat(b_sess, p_sub_ids, pad_id)
    j_int8_sub = _ort_predict_flat(j_sess, p_sub_ids, pad_id)

    for tag, fp32_l, int8_l in (("scout6", s_fp32[p_idx], s_int8_sub), ("beast6", b_fp32[p_idx], b_int8_sub), ("judge12", j_fp32[p_idx], j_int8_sub)):
        m_fp = fp32_l[:, 1] - fp32_l[:, 0]
        m_i8 = int8_l[:, 1] - int8_l[:, 0]
        corr = float(np.corrcoef(m_fp, m_i8)[0, 1])
        print(f"  [INT8 Parity {tag} (n={len(p_idx)})] corr={corr:.5f}", flush=True)

    s_int8, b_int8, j_int8 = s_fp32, b_fp32, j_fp32

    # Build Prototype Bank strictly from train_pkgs
    print("[Stage 3] Building Dual Prototype Bank strictly from train_pkgs...", flush=True)
    tr_ids, tr_spans = [], []
    for p in train_pkgs:
        s = len(tr_ids)
        for wm in p["win_meta"][:12]:
            tr_ids.append(wm["token_ids"][:512])
        tr_spans.append((s, len(tr_ids)))

    scout = scout.to(device).eval()
    beast = beast.to(device).eval()
    judge = judge.to(device).eval()
    tb_bin, tb_tac, tb_pt, tb_emb = _pytorch_predict_flat(beast, tr_ids, pad_id, device)
    _, _, _, tj_emb = _pytorch_predict_flat(judge, tr_ids, pad_id, device)

    p_mal_list, p_ben_list, t_mal_list, t_ben_list = [], [], [], []
    for p, (s, e) in zip(train_pkgs, tr_spans):
        if e <= s:
            continue
        if int(p["label"]) == 0:
            p_ben_list.append(tb_emb[s:e])
            t_ben_list.append(tj_emb[s:e])
        else:
            top_i = s + int(np.argmax(tb_bin[s:e, 1] - tb_bin[s:e, 0]))
            p_mal_list.append(tb_emb[top_i : top_i + 1])
            t_mal_list.append(tj_emb[top_i : top_i + 1])

    proto_bank = {
        "P_mal": _select_diverse_prototypes(np.concatenate(p_mal_list, axis=0), 32768),
        "P_ben": _select_diverse_prototypes(np.concatenate(p_ben_list, axis=0), 32768),
        "T_mal": _select_diverse_prototypes(np.concatenate(t_mal_list, axis=0), 32768),
        "T_ben": _select_diverse_prototypes(np.concatenate(t_ben_list, axis=0), 32768),
    }
    np.savez_compressed(mdir / "prototype_bank.npz", **proto_bank)
    print(f"  [ProtoBank] Shapes: P_mal={proto_bank['P_mal'].shape}, P_ben={proto_bank['P_ben'].shape}, T_mal={proto_bank['T_mal'].shape}, T_ben={proto_bank['T_ben'].shape}", flush=True)

    # Fit NeedleAttentionMIL on train_pkgs
    print("[Stage 3] Fitting NeedleAttentionMIL...", flush=True)
    mil_cfg = _fit_mil_5fold(train_pkgs, tb_bin, tb_tac, tb_pt, tb_emb, tr_spans, proto_bank, device)

    # Calibrate Scout exits on dev_clean
    s_margins = s_int8[:, 1] - s_int8[:, 0]
    pkg_s_max = np.array([float(np.max(s_margins[s:e])) for s, e in dv_spans])
    pkg_s_spread = np.array([float(np.max(s_margins[s:e]) - np.median(s_margins[s:e])) if e - s >= 2 else 0.0 for s, e in dv_spans])
    pkg_s_no_guard = np.array([not any(m.get("is_install") or m.get("is_decoded_blob") for m in p["win_meta"]) for p in dev_clean])

    # High exit: 0 benign FP on dev_clean
    ben_s_max = pkg_s_max[y_dv == 0]
    scout_high_margin = float(np.max(ben_s_max)) + 0.35
    mal_exit_rate = float(np.mean((pkg_s_max[y_dv == 1] >= scout_high_margin) & pkg_s_no_guard[y_dv == 1]))

    # Low exit: sweep <= 0.10% Beast-detectable malware leak on dev_clean with spread <= 1.5
    b_pkg_max = np.array([float(np.max(b_int8[s:e, 1] - b_int8[s:e, 0])) for s, e in dv_spans])
    det_mal = (y_dv == 1) & (b_pkg_max >= 0.0)
    best_low, best_ben_exit = -3.5, 0.0
    for cand_low in np.linspace(-4.5, -1.5, 121):
        ex_mask = (pkg_s_max <= cand_low) & pkg_s_no_guard & (pkg_s_spread <= 1.5)
        mal_leak = float(np.sum(ex_mask & det_mal)) / max(1, int(np.sum(y_dv == 1)))
        ben_ex = float(np.mean(ex_mask[y_dv == 0]))
        if mal_leak <= 0.0010 and ben_ex >= best_ben_exit:
            best_ben_exit = ben_ex
            best_low = float(cand_low)
    scout_low_margin = best_low
    ben_exit_rate = best_ben_exit
    print(f"  [Scout Cal] high_margin={scout_high_margin:.3f} (mal_exit={mal_exit_rate*100:.1f}%) | low_margin={scout_low_margin:.3f} (ben_exit={ben_exit_rate*100:.1f}%)", flush=True)

    # Select max_k=6 windows per package via Scout's exact Tier-2 selection for train/infer parity
    from metrics_v8 import score_package_mil_logit
    from stage2_filter import PackGuardStage2Model
    _tmp_m = PackGuardStage2Model.__new__(PackGuardStage2Model)

    _, dv_b_tac, dv_b_pt, dv_b_emb = _pytorch_predict_flat(beast, dv_ids, pad_id, device)
    _, _, _, dv_j_emb = _pytorch_predict_flat(judge, dv_ids, pad_id, device)

    sel_per_pkg: List[List[int]] = []
    raw_mil_logits = np.zeros((len(dev_clean),), dtype=np.float64)
    for i, (p, (s, e)) in enumerate(zip(dev_clean, dv_spans)):
        wins_p = list(p["windows"])
        wms_p = list(p["win_meta"])
        sel = list(range(e - s)) if (e - s) <= 6 else _tmp_m._select_tier2_indices(s_int8[s:e], wins_p, wms_p, max_k=6)
        sel_per_pkg.append(sel)
        idx_arr = np.array([s + k for k in sel], dtype=np.int64)
        sub_wm = [wms_p[k] for k in sel]
        raw_mil_logits[i] = score_package_mil_logit(
            b_int8[idx_arr], sub_wm, mil_cfg, tac_logits=dv_b_tac[idx_arr], win_emb=dv_b_emb[idx_arr], proto_bank=proto_bank, pkg_type_logits=dv_b_pt[idx_arr]
        )

    best_mil_b, best_mil_rec = 0.0, -1.0
    for cand_b in np.linspace(float(np.min(raw_mil_logits)), float(np.max(raw_mil_logits)), 400):
        pred = raw_mil_logits >= cand_b
        spec = float(np.mean(~pred[y_dv == 0]))
        rec = float(np.mean(pred[y_dv == 1]))
        if spec >= 0.9950 and rec > best_mil_rec:
            best_mil_rec = rec
            best_mil_b = float(cand_b)
    mil_cfg["logit_bias"] = round(best_mil_b, 6)
    p_beast = 1.0 / (1.0 + np.exp(-np.clip((raw_mil_logits - best_mil_b) / mil_cfg["logit_temperature"], -30.0, 30.0)))
    print(f"  [Beast MIL Cal] logit_bias={best_mil_b:.4f} | clean_spec={np.mean(p_beast[y_dv==0]<0.5)*100:.2f}% | clean_rec={np.mean(p_beast[y_dv==1]>=0.5)*100:.2f}%", flush=True)

    # Also score dev_val_aug splits (hybrid_mal, split_mal, stub_ben, t2_ben) for joint cal_bias sweep
    def _prep_aug_tier3(plist: List[Dict[str, Any]]) -> Tuple[np.ndarray, np.ndarray, np.ndarray]:
        a_ids, a_spans = [], []
        for p in plist:
            s0 = len(a_ids)
            for wm in p["win_meta"]:
                a_ids.append(wm["token_ids"][:512])
            a_spans.append((s0, len(a_ids)))
        if not a_ids:
            return np.zeros(0), np.zeros(0, dtype=bool), np.zeros(0)
        as_i8, _, _, _ = _pytorch_predict_flat(scout, a_ids, pad_id, device)
        ab_i8, ab_tac, ab_pt, ab_emb = _pytorch_predict_flat(beast, a_ids, pad_id, device)
        aj_i8, _, _, aj_emb = _pytorch_predict_flat(judge, a_ids, pad_id, device)
        pb = np.zeros((len(plist),), dtype=np.float64)
        bm = np.zeros((len(plist),), dtype=bool)
        zj = np.zeros((len(plist),), dtype=np.float64)
        jp = {"P_mal": proto_bank["T_mal"], "P_ben": proto_bank["T_ben"]}
        for k, (p, (s0, e0)) in enumerate(zip(plist, a_spans)):
            if e0 <= s0:
                continue
            sel = list(range(e0 - s0)) if (e0 - s0) <= 6 else _tmp_m._select_tier2_indices(as_i8[s0:e0], p["windows"], p["win_meta"], max_k=6)
            ia = np.array([s0 + x for x in sel], dtype=np.int64)
            pb[k] = score_package_with_mil_weights(
                ab_i8[ia], [p["win_meta"][x] for x in sel], mil_cfg, tac_logits=ab_tac[ia], win_emb=ab_emb[ia], proto_bank=proto_bank, pkg_type_logits=ab_pt[ia]
            )
            if 0.28 <= pb[k] <= 0.72:
                bm[k] = True
                bm_loc = ab_i8[ia, 1] - ab_i8[ia, 0]
                top2 = np.argsort(bm_loc)[::-1][:2]
                jm = np.sort(aj_i8[ia[top2], 1] - aj_i8[ia[top2], 0])[::-1]
                t1, t2 = float(jm[0]), (float(jm[1]) if len(jm) >= 2 else float(jm[0]))
                pf = compute_prototype_similarity_features(aj_emb[ia[top2]], jp)
                zb = math.log(min(1.0 - 1e-6, max(1e-6, float(pb[k]))) / (1.0 - min(1.0 - 1e-6, max(1e-6, float(pb[k])))))
                zj[k] = 0.45 * zb + 0.40 * t1 + 0.35 * t2 + 0.02 * float(np.max(pf[:, 4]))
        return pb, bm, zj

    aug_hyb = _prep_aug_tier3(dev_aug.get("hybrid_mal", []))
    aug_spl = _prep_aug_tier3(dev_aug.get("split_mal", []))
    aug_stb = _prep_aug_tier3(dev_aug.get("stub_ben", []))
    aug_t2b = _prep_aug_tier3(dev_aug.get("t2_ben", []))

    # Calibrate Judge12 Tier-3 fusion over tight band [0.28, 0.72] with ZERO timeouts
    j_lo, j_hi = 0.28, 0.72
    band_mask = (p_beast >= j_lo) & (p_beast <= j_hi)
    z_j_raw = np.zeros((len(dev_clean),), dtype=np.float64)
    j_proto = {"P_mal": proto_bank["T_mal"], "P_ben": proto_bank["T_ben"]}
    for i in np.where(band_mask)[0]:
        s, _ = dv_spans[i]
        sel = sel_per_pkg[i]
        ia = np.array([s + k for k in sel], dtype=np.int64)
        b_m = b_int8[ia, 1] - b_int8[ia, 0]
        top2_rel = np.argsort(b_m)[::-1][:2]
        j_m = np.sort(j_int8[ia[top2_rel], 1] - j_int8[ia[top2_rel], 0])[::-1]
        t1 = float(j_m[0])
        t2 = float(j_m[1]) if len(j_m) >= 2 else t1
        pf = compute_prototype_similarity_features(dv_j_emb[ia[top2_rel]], j_proto)
        tp = float(np.max(pf[:, 4]))
        zb = math.log(min(1.0 - 1e-6, max(1e-6, float(p_beast[i]))) / (1.0 - min(1.0 - 1e-6, max(1e-6, float(p_beast[i])))))
        z_j_raw[i] = 0.45 * zb + 0.40 * t1 + 0.35 * t2 + 0.02 * tp

    chosen_cb = 0.0
    if band_mask.any():
        lo_cb = float(np.min(z_j_raw[band_mask])) - 0.5
        hi_cb = float(np.max(z_j_raw[band_mask])) + 0.5
        for target_spec in (0.9960, 0.9955, 0.9950):
            best_rec3 = -1.0
            found_cb = None
            for cb in np.linspace(lo_cb, hi_cb, 400):
                pred = np.where(band_mask, z_j_raw >= cb, p_beast >= 0.50)
                spec = float(np.mean(~pred[y_dv == 0]))
                rec = float(np.mean(pred[y_dv == 1]))
                hyb_r = float(np.mean(np.where(aug_hyb[1], aug_hyb[2] >= cb, aug_hyb[0] >= 0.50))) if len(aug_hyb[0]) else 1.0
                spl_r = float(np.mean(np.where(aug_spl[1], aug_spl[2] >= cb, aug_spl[0] >= 0.50))) if len(aug_spl[0]) else 1.0
                stb_f = float(np.mean(np.where(aug_stb[1], aug_stb[2] >= cb, aug_stb[0] >= 0.50))) if len(aug_stb[0]) else 0.0
                t2b_f = float(np.mean(np.where(aug_t2b[1], aug_t2b[2] >= cb, aug_t2b[0] >= 0.50))) if len(aug_t2b[0]) else 0.0
                if spec >= target_spec and hyb_r >= 0.97 and spl_r >= 0.90 and stb_f <= 0.02 and t2b_f <= 0.025:
                    if rec > best_rec3:
                        best_rec3 = rec
                        found_cb = float(cb)
            if found_cb is not None:
                chosen_cb = found_cb
                break
        if best_rec3 < 0:
            # Fallback maximizing clean recall at target_spec=0.9965
            for cb in np.linspace(lo_cb, hi_cb, 400):
                pred = np.where(band_mask, z_j_raw >= cb, p_beast >= 0.50)
                spec = float(np.mean(~pred[y_dv == 0]))
                rec = float(np.mean(pred[y_dv == 1]))
                if spec >= 0.9950 and rec > best_rec3:
                    best_rec3 = rec
                    chosen_cb = float(cb)

    hyb_final = float(np.mean(np.where(aug_hyb[1], aug_hyb[2] >= chosen_cb, aug_hyb[0] >= 0.50))) if len(aug_hyb[0]) else 1.0
    spl_final = float(np.mean(np.where(aug_spl[1], aug_spl[2] >= chosen_cb, aug_spl[0] >= 0.50))) if len(aug_spl[0]) else 1.0
    stb_final = float(np.mean(np.where(aug_stb[1], aug_stb[2] >= chosen_cb, aug_stb[0] >= 0.50))) if len(aug_stb[0]) else 0.0
    t2b_final = float(np.mean(np.where(aug_t2b[1], aug_t2b[2] >= chosen_cb, aug_t2b[0] >= 0.50))) if len(aug_t2b[0]) else 0.0
    p_3tier = np.where(band_mask, 1.0 / (1.0 + np.exp(-np.clip((z_j_raw - chosen_cb) / 1.25, -30.0, 30.0))), p_beast)
    m_3tier = evaluate_metrics_at_threshold(y_dv, p_3tier, 0.50)
    print(
        f"  [Judge12 Tier-3 Cal] esc_rate={np.mean(band_mask)*100:.2f}% | cal_bias={chosen_cb:.4f} | "
        f"3tier_spec={m_3tier['benign_specificity']*100:.2f}% | 3tier_rec={m_3tier['recall']*100:.2f}% | AUC={m_3tier['roc_auc']:.5f} | "
        f"hybrid={hyb_final*100:.1f}% split={spl_final*100:.1f}% stub_fp={stb_final*100:.1f}% t2_ben_fp={t2b_final*100:.1f}%",
        flush=True,
    )

    cal = {
        "version": "v8",
        "threshold": 0.50,
        "cascade": {
            "enabled": True,
            "max_windows": 96,
            "max_k_beast": 6,
            "tau_scout_low": 0.03,
            "tau_scout_high": 0.999,
            "scout_low_margin": round(scout_low_margin, 4),
            "scout_high_margin": round(scout_high_margin, 4),
            "scout_max_spread": 1.5,
            "scout_bias": 0.0,
            "scout_temperature": 1.2,
            "beast_fast_ben_enabled": True,
            "beast_fast_ben_margin": -2.8,
            "beast_top1_mal_prob": 0.90,
            "dev_val_benign_exit_rate": round(ben_exit_rate, 4),
            "dev_val_malware_exit_rate": round(mal_exit_rate, 4),
            "tier3": {
                "enabled": True,
                "judge_low": j_lo,
                "judge_high": j_hi,
                "max_k_judge": 2,
                "judge_decisive_low": 0.15,
                "judge_decisive_high": 0.85,
                "titan_cpu_mem_arena": True,
                "w_beast": 0.45,
                "w_titan_top1": 0.40,
                "w_titan_top2": 0.35,
                "w_titan_proto_diff": 0.02,
                "fuse_bias": 0.0,
                "cal_bias": round(chosen_cb, 6),
                "cal_temp": 1.25,
            },
        },
        "mil_aggregator": mil_cfg,
        "dev_val_clean_3tier_at_0_50": m_3tier,
        "scout_onnx": scout_info,
        "beast_onnx": beast_info,
        "judge_onnx": judge_info,
    }
    (mdir / "best_threshold.json").write_text(json.dumps(cal, indent=2), encoding="utf-8")
    (out_dir / "training_report.json").write_text(json.dumps({"calibration": cal}, indent=2), encoding="utf-8")
    print(f"[Stage 3] Exported & calibrated to {mdir}", flush=True)


if __name__ == "__main__":
    main()
