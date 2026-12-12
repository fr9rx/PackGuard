#!/usr/bin/env python3
"""
PackGuard Stage 2 v7.3 — Zero-Retraining WiSE-FT Adapter Soup + Full-`dev_val_clean` Tier-3 Calibration.
"""

import argparse
import gc
import json
import os
import random
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Tuple

V73_DIR = Path(__file__).resolve().parent
if str(V73_DIR) not in sys.path:
    sys.path.insert(0, str(V73_DIR))

import numpy as np
import torch
import torch.nn.functional as F
from peft import PeftModel
from tokenizers import Tokenizer
from transformers import AutoTokenizer

from metrics_v7_1 import (
    MIL_WIN_BASE_DIM,
    NEEDLE_STAT_DIM,
    build_bag_inputs_numpy,
    compute_prototype_similarity_features,
    compute_roc_auc,
    evaluate_metrics_at_threshold,
)
from model_v7_1 import NeedleAttentionMIL, PackGuardFusedRoPEModel
from patch_v7_3_pipeline import _assert_no_peft_wrappers, _eval_dev_aug, _fit_l2_logistic
from train_v7_1_pipeline import (
    _fit_centered_logit_calibration,
    _select_diverse_prototypes,
    evaluate_packages_pytorch,
    export_int8_onnx_model,
)


def _merge_adapter_state(base_ckpt: Path, adapter_dir: Path) -> Tuple[Dict[str, Any], Dict[str, torch.Tensor], Dict[str, torch.Tensor]]:
    ck_b = torch.load(str(base_ckpt), map_location="cpu")
    cfg = ck_b["config"]
    base_state = {k: v.detach().cpu().clone() for k, v in ck_b["model_state_dict"].items()}

    mdl = PackGuardFusedRoPEModel(**cfg)
    mdl.load_state_dict(base_state, strict=False)
    peft_m = PeftModel.from_pretrained(mdl, str(adapter_dir))
    merged = peft_m.merge_and_unload()
    _assert_no_peft_wrappers(merged)
    dora_state = {k: v.detach().cpu().clone() for k, v in merged.state_dict().items()}
    del peft_m, merged, mdl, ck_b
    gc.collect()
    return cfg, base_state, dora_state


def _wise_ft_select(
    name: str,
    base_ckpt: Path,
    adapter_dir: Path,
    alphas: Tuple[float, ...],
    dev_val_clean: List[Dict[str, Any]],
    dev_clean_ids: List[List[int]],
    dev_clean_spans: List[Tuple[int, int]],
    dev_val_aug: List[Dict[str, Any]],
    fast_tok: Tokenizer,
    pad_id: int,
    device: torch.device,
    min_mal_aug_rec: float,
    prefer_lowest_t2: bool = False,
) -> Tuple[PackGuardFusedRoPEModel, Dict[str, Any]]:
    print(f"\n=== WiSE-FT Adapter Soup: {name} ===", flush=True)
    cfg, base_sd, dora_sd = _merge_adapter_state(base_ckpt, adapter_dir)

    candidates: List[Dict[str, Any]] = []
    base_auc = 0.0
    for alpha in alphas:
        interp_sd: Dict[str, torch.Tensor] = {}
        for k, v_base in base_sd.items():
            v_dora = dora_sd.get(k)
            if v_dora is not None and v_dora.shape == v_base.shape and v_base.is_floating_point():
                interp_sd[k] = (1.0 - alpha) * v_base + alpha * v_dora
            else:
                interp_sd[k] = v_base
        mdl = PackGuardFusedRoPEModel(**cfg).to(device)
        mdl.load_state_dict(interp_sd, strict=False)
        clean_m, _ = evaluate_packages_pytorch(
            mdl, dev_val_clean, dev_clean_ids, dev_clean_spans, pad_id, device,
            is_hf_model=False, target_specificity=0.992, tag=f"{name}-a{alpha:.2f}",
        )
        aug_m = _eval_dev_aug(mdl, dev_val_aug, fast_tok, pad_id, device)
        auc = float(clean_m["calibrated"]["roc_auc"])
        if alpha == 0.0:
            base_auc = auc
        print(f"  [{name} alpha={alpha:.2f}] clean_AUC={auc:.5f} | aug={aug_m}", flush=True)
        candidates.append({"alpha": alpha, "auc": auc, "aug": aug_m, "sd": interp_sd})
        del mdl; torch.cuda.empty_cache()

    feasible = [
        c for c in candidates
        if c["auc"] >= base_auc - 0.0005 and c["aug"]["mal_aug_rec"] >= min_mal_aug_rec
    ]
    if not feasible:
        feasible = [candidates[0]]
    if prefer_lowest_t2:
        chosen = min(feasible, key=lambda c: (c["aug"]["t2_fpr"], -c["aug"]["composite"]))
    else:
        chosen = max(feasible, key=lambda c: (c["aug"]["composite"], c["alpha"]))

    print(f"  [{name}] SELECTED alpha={chosen['alpha']:.2f} (clean_AUC={chosen['auc']:.5f}, aug={chosen['aug']})", flush=True)
    out_mdl = PackGuardFusedRoPEModel(**cfg)
    out_mdl.load_state_dict(chosen["sd"], strict=False)
    return out_mdl, {"selected_alpha": chosen["alpha"], "clean_auc": chosen["auc"], "aug": chosen["aug"], "all_alphas": [{k: v for k, v in c.items() if k != "sd"} for c in candidates]}


def calibrate_v73_final(
    out_model_dir: Path,
    mil_bags: List[Dict[str, Any]],
    aug_items: List[Dict[str, Any]],
    dev_val_clean: List[Dict[str, Any]],
    dev_val_aug: List[Dict[str, Any]],
    beast_ckpt_path: Path,
    titan_ckpt_path: Path,
    device: torch.device,
) -> Dict[str, Any]:
    from stage2_filter import PackGuardStage2Model, _is_obf_or_decoded_eval_window

    helper_cfg = {"threshold": 0.50, "mil_aggregator": None, "cascade": {"enabled": False}}
    (out_model_dir / "best_threshold.json").write_text(json.dumps(helper_cfg), encoding="utf-8")

    fast_threads = min(24, os.cpu_count() or 12)
    ort_m = PackGuardStage2Model(model_dir=out_model_dir, threads=fast_threads, enable_cache=False)
    pad_id = ort_m.pad_id

    print("\n=== STAGE E: Prototype Bank + OOF MIL + Full-dev_val_clean Tier-3 Sweep ===", flush=True)
    rng_pb = random.Random(42)
    mal_bags = [b for b in mil_bags if int(b["label"]) == 1 and b.get("source") != "trojan_needle_bag"]
    ben_bags = [b for b in mil_bags if int(b["label"]) == 0]
    rng_pb.shuffle(mal_bags); rng_pb.shuffle(ben_bags)

    hard_ben_wins: List[str] = []
    for b in ben_bags:
        for w in b.get("windows") or []:
            if not isinstance(w, str):
                continue
            if w.startswith("// [INSTALL_SCRIPTS]") or any(k in w for k in ("child_process", "exec(", "execSync(", "spawn(", "eval(", "new Function", "atob(", "Buffer.from(")):
                hard_ben_wins.append(w)
                if len(hard_ben_wins) >= 4000:
                    break
        if len(hard_ben_wins) >= 4000:
            break

    pb_ids: List[List[int]] = []
    pb_spans: List[Tuple[int, int, int]] = []
    for b in mal_bags[:16000] + ben_bags[:12000]:
        ws = list(b.get("windows") or [])[:6]
        s = len(pb_ids)
        pb_ids.extend([e.ids[:512] for e in ort_m.tokenizer.encode_batch(ws)] if ws else [])
        pb_spans.append((s, len(pb_ids), int(b["label"])))
    if hard_ben_wins:
        s = len(pb_ids)
        pb_ids.extend([e.ids[:512] for e in ort_m.tokenizer.encode_batch(hard_ben_wins)])
        pb_spans.append((s, len(pb_ids), 0))
    aug_ben_ids = [it["ids"][:512] for it in aug_items if int(it["label"]) == 0]
    if aug_ben_ids:
        s = len(pb_ids)
        pb_ids.extend(aug_ben_ids)
        pb_spans.append((s, len(pb_ids), 0))

    def _collect_bank(ckpt_path: Path, bs: int) -> Tuple[np.ndarray, np.ndarray]:
        ckpt = torch.load(str(ckpt_path), map_location="cpu")
        mdl = PackGuardFusedRoPEModel(**ckpt["config"]).to(device)
        mdl.load_state_dict(ckpt["model_state_dict"], strict=False)
        mdl.eval()
        bins_l, embs_l = [], []
        with torch.no_grad():
            for i in range(0, len(pb_ids), bs):
                chunk = pb_ids[i : i + bs]
                ml = max(2, max(len(x) for x in chunk))
                in_ids = torch.full((len(chunk), ml), pad_id, dtype=torch.long)
                att = torch.zeros((len(chunk), ml), dtype=torch.long)
                for j, x in enumerate(chunk):
                    in_ids[j, : len(x)] = torch.tensor(x, dtype=torch.long)
                    att[j, : len(x)] = 1
                with torch.amp.autocast("cuda", dtype=torch.bfloat16):
                    b_l, _, _, w_e = mdl.forward_with_aux(in_ids.to(device), att.to(device))
                bins_l.append(b_l.float().cpu().numpy())
                embs_l.append(w_e.float().cpu().numpy())
        del mdl, ckpt
        gc.collect(); torch.cuda.empty_cache()
        all_b = np.concatenate(bins_l, axis=0)
        all_e = np.concatenate(embs_l, axis=0)
        ben_e, mal_e = [], []
        for s, e, lbl in pb_spans:
            if e <= s:
                continue
            if lbl == 0:
                ben_e.append(all_e[s:e])
            else:
                mrgs = all_b[s:e, 1] - all_b[s:e, 0]
                ti = s + int(np.argmax(mrgs))
                if mrgs[ti - s] > 0.5:
                    mal_e.append(all_e[ti : ti + 1])
        p_b = _select_diverse_prototypes(np.concatenate(ben_e, axis=0), k=32768) if ben_e else np.zeros((0, 64), dtype=np.float32)
        p_m = _select_diverse_prototypes(np.concatenate(mal_e, axis=0), k=32768) if mal_e else np.zeros((0, 64), dtype=np.float32)
        return p_m.astype(np.float16), p_b.astype(np.float16)

    p_mal_f16, p_ben_f16 = _collect_bank(beast_ckpt_path, bs=192)
    t_mal_f16, t_ben_f16 = _collect_bank(titan_ckpt_path, bs=64)
    np.savez_compressed(str(out_model_dir / "prototype_bank.npz"), P_mal=p_mal_f16, P_ben=p_ben_f16, T_mal=t_mal_f16, T_ben=t_ben_f16)
    proto_bank = {"P_mal": p_mal_f16.astype(np.float32), "P_ben": p_ben_f16.astype(np.float32), "T_mal": t_mal_f16.astype(np.float32), "T_ben": t_ben_f16.astype(np.float32)}
    print(f"  Saved `prototype_bank.npz`: P_mal={p_mal_f16.shape}, P_ben={p_ben_f16.shape}, T_mal={t_mal_f16.shape}, T_ben={t_ben_f16.shape}", flush=True)

    cal_pkgs = dev_val_clean + dev_val_aug
    n_clean = len(dev_val_clean)
    cal_w = np.array([1.0] * n_clean + [0.5] * len(dev_val_aug), dtype=np.float32)
    max_w = 8
    max_w_judge = 2

    raw_wins: List[str] = []
    raw_spans: List[Tuple[int, int]] = []
    for p in cal_pkgs:
        ws = list(p["windows"])[:48]
        s = len(raw_wins)
        raw_wins.extend(ws)
        raw_spans.append((s, len(raw_wins)))
    raw_ids = [e.ids[:512] for e in ort_m.tokenizer.encode_batch(raw_wins)]

    d_s_bin, _, _, _ = ort_m._run_onnx_tokens_batch(
        ort_m.scout_session, "scout", ort_m.scout_inputs, ort_m.scout_outputs,
        raw_ids, batch_size=64, include_tactics=False, include_emb=False, include_pkg_type=False,
    )

    t2_ids: List[List[int]] = []
    t2_metas: List[List[Dict[str, Any]]] = []
    t2_wins: List[List[str]] = []
    t2_spans: List[Tuple[int, int]] = []
    for p, (rs, re_) in zip(cal_pkgs, raw_spans):
        ws = list(p["windows"])[:48]
        wms = list(p.get("win_meta") or [{} for _ in ws])[:48]
        chosen = list(range(len(ws))) if len(ws) <= max_w else ort_m._select_tier2_indices(d_s_bin[rs:re_], ws, wms, max_k=max_w)
        ts = len(t2_ids)
        for ci in chosen:
            t2_ids.append(raw_ids[rs + ci])
        t2_metas.append([wms[ci] if ci < len(wms) else {} for ci in chosen])
        t2_wins.append([ws[ci] for ci in chosen])
        t2_spans.append((ts, len(t2_ids)))

    d_b_bin, d_b_tac, d_b_emb, d_b_pt = ort_m._run_onnx_tokens_batch(
        ort_m.beast_session, "beast", ort_m.beast_inputs, ort_m.beast_outputs,
        t2_ids, batch_size=64, include_tactics=True, include_emb=True, include_pkg_type=True,
    )

    y_cal = np.array([int(p["label"]) for p in cal_pkgs], dtype=np.int64)
    w_feats_list, w_masks_list, stats_list = [], [], []
    for sub_m, (s, e) in zip(t2_metas, t2_spans):
        if e <= s:
            pad_wf = np.zeros((max_w, MIL_WIN_BASE_DIM), dtype=np.float32)
            msk = np.zeros((max_w,), dtype=bool); msk[0] = True
            nst = np.zeros((NEEDLE_STAT_DIM,), dtype=np.float32)
        else:
            wf, nst = build_bag_inputs_numpy(
                d_b_bin[s:e], sub_m,
                tac_logits=(d_b_tac[s:e] if d_b_tac is not None else None),
                win_emb=(d_b_emb[s:e] if d_b_emb is not None else None),
                proto_bank=proto_bank,
                pkg_type_logits=(d_b_pt[s:e] if d_b_pt is not None else None),
            )
            cur_w = min(max_w, len(wf))
            pad_wf = np.zeros((max_w, MIL_WIN_BASE_DIM), dtype=np.float32)
            pad_wf[:cur_w] = wf[:cur_w]
            msk = np.zeros((max_w,), dtype=bool); msk[:cur_w] = True
        w_feats_list.append(pad_wf); w_masks_list.append(msk); stats_list.append(nst)

    W_val = np.stack(w_feats_list).astype(np.float32)
    M_val = np.stack(w_masks_list)
    S_val = np.stack(stats_list).astype(np.float32)
    valid_rows = W_val[M_val]
    win_mean = valid_rows.mean(axis=0)
    win_scale = np.maximum(valid_rows.std(axis=0), 1e-4)
    win_scale[:64] = 1e6; win_scale[74:86] = 1e6
    stat_mean = S_val.mean(axis=0)
    stat_scale = np.maximum(S_val.std(axis=0), 1e-4)

    Wn_t = torch.tensor((W_val - win_mean) / win_scale, dtype=torch.float32, device=device)
    Mt_t = torch.tensor(M_val, dtype=torch.bool, device=device)
    Sn_t = torch.tensor((S_val - stat_mean) / stat_scale, dtype=torch.float32, device=device)
    RawTop1_t = torch.tensor(S_val[:, 0], dtype=torch.float32, device=device)
    Yt_t = torch.tensor(y_cal.astype(np.float32), dtype=torch.float32, device=device)
    Cw_t = torch.tensor(cal_w, dtype=torch.float32, device=device)
    n_neg_f, n_pos_f = max(1.0, float((y_cal == 0).sum())), max(1.0, float((y_cal == 1).sum()))
    pw = torch.where(Yt_t == 0, torch.full_like(Yt_t, 0.5 / n_neg_f), torch.full_like(Yt_t, 0.5 / n_pos_f)) * float(len(y_cal)) * Cw_t
    m_center = float(0.5 * (np.median(S_val[y_cal == 0, 0]) + np.median(S_val[y_cal == 1, 0])))

    rng_np = np.random.RandomState(42)
    perm = rng_np.permutation(len(y_cal))
    oof_logits = np.zeros((len(y_cal),), dtype=np.float64)
    for val_idx in np.array_split(perm, 5):
        tr_idx = np.setdiff1d(perm, val_idx)
        m_f = NeedleAttentionMIL(residual_scale=0.55).to(device)
        o_f = torch.optim.AdamW(m_f.parameters(), lr=2e-3, weight_decay=0.35)
        torch.manual_seed(42)
        for _ in range(180):
            o_f.zero_grad()
            out_l = m_f(Wn_t[tr_idx], Mt_t[tr_idx], Sn_t[tr_idx] + 0.08 * torch.randn_like(Sn_t[tr_idx]), raw_top1=RawTop1_t[tr_idx])
            loss = (F.binary_cross_entropy_with_logits(out_l - m_center, Yt_t[tr_idx], reduction="none") * pw[tr_idx]).mean()
            loss.backward(); o_f.step()
        with torch.no_grad():
            oof_logits[val_idx] = m_f(Wn_t[val_idx], Mt_t[val_idx], Sn_t[val_idx], raw_top1=RawTop1_t[val_idx]).float().cpu().numpy()

    raw_clean_auc = compute_roc_auc(y_cal[:n_clean], S_val[:n_clean, 0])
    oof_clean_auc = compute_roc_auc(y_cal[:n_clean], oof_logits[:n_clean])
    mil_model = NeedleAttentionMIL(residual_scale=0.55).to(device)
    opt = torch.optim.AdamW(mil_model.parameters(), lr=2e-3, weight_decay=0.35)
    torch.manual_seed(42)
    for _ in range(180):
        opt.zero_grad()
        out_l = mil_model(Wn_t, Mt_t, Sn_t + 0.08 * torch.randn_like(Sn_t), raw_top1=RawTop1_t)
        loss = (F.binary_cross_entropy_with_logits(out_l - m_center, Yt_t, reduction="none") * pw).mean()
        loss.backward(); opt.step()

    print(f"  [NeedleMIL 5-Fold OOF] clean_OOF_AUC={oof_clean_auc:.5f} (raw={raw_clean_auc:.5f})", flush=True)
    if oof_clean_auc < raw_clean_auc - 0.001:
        with torch.no_grad():
            mil_model.fc2.weight.zero_(); mil_model.fc2.bias.zero_()

    with torch.no_grad():
        final_cal_logits = mil_model(Wn_t, Mt_t, Sn_t, raw_top1=RawTop1_t).float().cpu().numpy().astype(np.float64)
    n_neg_clean = max(1, int((y_cal[:n_clean] == 0).sum()))
    cal_target = min(0.994, (n_neg_clean - 1) / n_neg_clean)
    bias, temp = _fit_centered_logit_calibration(final_cal_logits[:n_clean], y_cal[:n_clean], target_specificity=cal_target)
    final_mil = mil_model.export_numpy_dict(win_mean, win_scale, stat_mean, stat_scale, enabled=True, logit_bias=bias, logit_temperature=temp)
    z_beast_pkg = (final_cal_logits - bias) / max(temp, 1e-3)
    p_beast_pkg = 1.0 / (1.0 + np.exp(-np.clip(z_beast_pkg, -30.0, 30.0)))

    judge_low, judge_high = 0.36, 0.64
    for delta in np.arange(0.02, 0.22, 0.02):
        lo = round(0.50 - float(delta), 2)
        hi = round(0.50 + float(delta), 2)
        p_c = p_beast_pkg[:n_clean]
        y_c = y_cal[:n_clean]
        b_esc = float(np.mean((p_c[y_c == 0] >= lo) & (p_c[y_c == 0] <= hi)))
        m_esc = float(np.mean((p_c[y_c == 1] >= lo) & (p_c[y_c == 1] <= hi)))
        if max(b_esc, m_esc) <= 0.11:
            judge_low, judge_high = lo, hi
        else:
            break
    print(f"  [Tier-3 Band Selection] judge_low={judge_low:.2f}, judge_high={judge_high:.2f} (max_k_judge={max_w_judge})", flush=True)

    wide_mask = (p_beast_pkg >= 0.08) & (p_beast_pkg <= 0.92)
    clear_ben_idx = np.where((y_cal == 0) & (~wide_mask))[0]
    clear_mal_idx = np.where((y_cal == 1) & (~wide_mask))[0]
    rng_np.shuffle(clear_ben_idx); rng_np.shuffle(clear_mal_idx)
    eval_t3_mask = wide_mask.copy()
    eval_t3_mask[clear_ben_idx[:150]] = True
    eval_t3_mask[clear_mal_idx[:150]] = True

    t3_toks: List[List[int]] = []
    t3_spans: Dict[int, Tuple[int, int]] = {}
    for pi, ((s, e), sub_m, sub_w) in enumerate(zip(t2_spans, t2_metas, t2_wins)):
        if e <= s or not eval_t3_mask[pi]:
            continue
        sel_j = ort_m._select_tier3_indices(d_b_bin[s:e], sub_w, sub_m, max_k=max_w_judge)
        js = len(t3_toks)
        for ji in sel_j:
            t3_toks.append(t2_ids[s + ji])
        t3_spans[pi] = (js, len(t3_toks))

    tier3_cfg: Dict[str, Any] = {"enabled": False}
    final_out_logits = z_beast_pkg.copy()
    band_mask = (p_beast_pkg >= judge_low) & (p_beast_pkg <= judge_high)
    if ort_m.titan_session is not None and t3_toks:
        print(f"  [Titan Stage-E] Scoring {len(t3_spans)} pkgs ({len(t3_toks)} windows)...", flush=True)
        d_t_bin, _, d_t_emb, _ = ort_m._run_onnx_tokens_batch(
            ort_m.titan_session, "titan", ort_m.titan_inputs, ort_m.titan_outputs,
            t3_toks, batch_size=32, include_tactics=False, include_emb=True, include_pkg_type=False,
        )
        t_top1 = np.zeros((len(cal_pkgs),), dtype=np.float64)
        t_top2 = np.zeros((len(cal_pkgs),), dtype=np.float64)
        t_pdiff = np.zeros((len(cal_pkgs),), dtype=np.float64)
        t_proto_only = {"P_mal": proto_bank["T_mal"], "P_ben": proto_bank["T_ben"]}
        for pi, (js, je) in t3_spans.items():
            if je <= js:
                continue
            tm = np.sort((d_t_bin[js:je, 1] - d_t_bin[js:je, 0]).astype(np.float64))[::-1]
            t_top1[pi] = float(tm[0])
            t_top2[pi] = float(tm[1]) if len(tm) >= 2 else float(tm[0])
            if d_t_emb is not None and len(proto_bank["T_mal"]) > 0 and len(proto_bank["T_ben"]) > 0:
                pf = compute_prototype_similarity_features(d_t_emb[js:je], t_proto_only)
                t_pdiff[pi] = float(np.max(pf[:, 4]))

        X_fuse = np.stack([z_beast_pkg, t_top1, t_top2, t_pdiff], axis=1)
        sub_idx = np.where(eval_t3_mask)[0]
        w_all, b_all = _fit_l2_logistic(X_fuse[sub_idx], y_cal[sub_idx], l2=0.05, steps=500)
        w_all[0] = max(0.45, float(w_all[0]))
        w_all[1] = max(0.20, float(w_all[1]))

        # Exact Full-dev_val_clean Tier-3 bias sweep (all 2,882 clean packages)
        z_t3_raw_clean = X_fuse[:n_clean] @ w_all + b_all
        y_c = y_cal[:n_clean]
        band_c = band_mask[:n_clean]
        z_b_c = z_beast_pkg[:n_clean]
        lo_p = float(np.percentile(z_t3_raw_clean[band_c], 5)) if band_c.any() else -3.0
        hi_p = float(np.percentile(z_t3_raw_clean[band_c], 95)) if band_c.any() else 3.0
        best_b = 0.0
        best_rec = -1.0
        best_spec = 0.0
        for cand_b in np.linspace(lo_p, hi_p, 400):
            pred_c = np.where(band_c, z_t3_raw_clean >= cand_b, z_b_c >= 0.0)
            tn = int(((~pred_c) & (y_c == 0)).sum())
            fp = int((pred_c & (y_c == 0)).sum())
            tp = int((pred_c & (y_c == 1)).sum())
            fn = int(((~pred_c) & (y_c == 1)).sum())
            spec = tn / max(1, tn + fp)
            rec = tp / max(1, tp + fn)
            if spec >= 0.9945 and (rec > best_rec or (abs(rec - best_rec) < 1e-9 and spec > best_spec)):
                best_rec = rec
                best_spec = spec
                best_b = float(cand_b)
        if best_rec < 0.0:
            # Fallback to highest specificity point
            best_b = float(hi_p)
        t_t3 = 1.25
        z_t3_cal_full = (X_fuse @ w_all + b_all - best_b) / t_t3
        final_out_logits = np.where(band_mask, z_t3_cal_full, z_beast_pkg)

        band_mal = band_c & (y_c == 1)
        band_rec = float(np.mean(z_t3_raw_clean[band_mal] >= best_b)) if band_mal.any() else 1.0
        print(f"  [Full-dev_val_clean T3 Sweep] cal_bias={best_b:.4f} | band_mal_recall={band_rec*100:.1f}% | full_clean_rec={best_rec*100:.2f}% | full_clean_spec={best_spec*100:.2f}%", flush=True)
        if band_rec < 0.45:
            raise RuntimeError(f"Tier-3 band malware recall collapsed ({band_rec:.3f} < 0.45) at cal_bias={best_b:.4f}")

        tier3_cfg = {
            "enabled": True,
            "judge_low": judge_low,
            "judge_high": judge_high,
            "max_k_judge": max_w_judge,
            "judge_decisive_low": 0.18,
            "judge_decisive_high": 0.82,
            "timeout_ms": 1500.0,
            "titan_cpu_mem_arena": True,
            "w_beast": round(float(w_all[0]), 6),
            "w_titan_top1": round(float(w_all[1]), 6),
            "w_titan_top2": round(float(w_all[2]), 6),
            "w_titan_proto_diff": round(float(w_all[3]), 6),
            "fuse_bias": round(float(b_all), 6),
            "cal_bias": round(float(best_b), 6),
            "cal_temp": t_t3,
        }

    y_final_prob = 1.0 / (1.0 + np.exp(-np.clip(final_out_logits, -30.0, 30.0)))
    m_clean_05 = evaluate_metrics_at_threshold(y_cal[:n_clean], y_final_prob[:n_clean], 0.50)
    print(f"  [Live 3-Tier dev_val_clean @0.50] AUC={m_clean_05['roc_auc']:.5f} | Recall={m_clean_05['recall']*100:.2f}% | FP={m_clean_05['fp']}", flush=True)

    scout_margins_flat = (d_s_bin[:, 1] - d_s_bin[:, 0]).astype(np.float64)
    scout_margin_pkg = np.array([float(np.max(scout_margins_flat[s:e])) if e > s else -30.0 for s, e in raw_spans], dtype=np.float64)
    is_obf_pkg = np.array(
        [any(_is_obf_or_decoded_eval_window(w, m) for w, m in zip(list(p["windows"])[:48], list(p.get("win_meta") or [{}] * len(p["windows"]))[:48])) for p in cal_pkgs],
        dtype=bool,
    )
    is_inst_pkg = np.array([any(m.get("is_install") for m in (p.get("win_meta") or [])[:48]) for p in cal_pkgs], dtype=bool)
    mal_catchable = np.sort(scout_margin_pkg[(y_cal == 1) & (y_final_prob >= 0.30) & (~is_obf_pkg) & (~is_inst_pkg)])
    if len(mal_catchable) == 0:
        mal_catchable = np.sort(scout_margin_pkg[y_cal == 1])

    q_val = float(np.quantile(mal_catchable, 0.0002)) if len(mal_catchable) else -4.0
    scout_low_margin = float(min(-3.2, max(-5.8, q_val - 0.30)))
    tau_low = float(1.0 / (1.0 + np.exp(-scout_low_margin)))
    ben_clean_m = scout_margin_pkg[(y_cal == 0) & (~is_obf_pkg) & (~is_inst_pkg)]
    ben_exit_frac = float(np.mean(ben_clean_m < scout_low_margin)) if len(ben_clean_m) else 0.0

    a_slope, c_inter = np.polyfit(scout_margin_pkg, final_out_logits, 1)
    a_slope = float(max(0.25, min(2.0, a_slope)))
    scout_temp = 1.0 / a_slope
    scout_bias = -float(c_inter) / a_slope
    if (scout_low_margin - scout_bias) / max(scout_temp, 1e-3) > -3.5:
        scout_bias = float(scout_low_margin + 3.5 * scout_temp)

    ben_plain_m = scout_margin_pkg[(y_cal == 0) & (~is_obf_pkg)]
    max_ben_m = float(np.max(ben_plain_m)) if len(ben_plain_m) else -30.0
    scout_high_margin = float(max(6.8, max_ben_m + 1.5))
    tau_high = float(min(0.99995, 1.0 / (1.0 + np.exp(-scout_high_margin)))) if scout_high_margin < 10.0 else 0.99995
    mal_plain_m = scout_margin_pkg[(y_cal == 1) & (~is_obf_pkg)]
    mal_exit_frac = float(np.mean(mal_plain_m >= scout_high_margin)) if len(mal_plain_m) else 0.0

    beast_top2_m = np.array(
        [float(np.max(d_b_bin[s : min(e, s + 2), 1] - d_b_bin[s : min(e, s + 2), 0])) if e > s else -30.0 for s, e in t2_spans],
        dtype=np.float64,
    )
    mal_t2_catch = beast_top2_m[(y_cal == 1) & (y_final_prob >= 0.30) & (~is_obf_pkg) & (~is_inst_pkg) & np.array([(e - s) > 2 for s, e in t2_spans])]
    q2_val = float(np.quantile(mal_t2_catch, 0.0002)) if len(mal_t2_catch) else -4.0
    beast_fast_ben_margin = float(min(-3.0, max(-5.8, q2_val - 0.30)))

    print(
        f"  [Cascade Calibration] scout_low_m={scout_low_margin:.3f} (ben_exit={ben_exit_frac*100:.1f}%) | "
        f"scout_high_m={scout_high_margin:.3f} (mal_exit={mal_exit_frac*100:.1f}%) | beast_fast_ben_m={beast_fast_ben_margin:.3f}",
        flush=True,
    )

    payload = {
        "version": "v7.3",
        "threshold": 0.50,
        "target_specificity": cal_target,
        "cascade": {
            "enabled": True,
            "max_windows": 48,
            "max_k_beast": 8,
            "tau_scout_low": round(tau_low, 5),
            "tau_scout_high": round(tau_high, 5),
            "scout_low_margin": round(scout_low_margin, 4),
            "scout_high_margin": round(scout_high_margin, 4),
            "scout_max_spread": 2.5,
            "scout_bias": round(float(scout_bias), 4),
            "scout_temperature": round(float(scout_temp), 4),
            "beast_fast_ben_enabled": True,
            "beast_fast_ben_margin": round(beast_fast_ben_margin, 4),
            "beast_top1_mal_prob": 0.88,
            "dev_val_benign_exit_rate": round(ben_exit_frac, 4),
            "dev_val_malware_exit_rate": round(mal_exit_frac, 4),
            "tier3": tier3_cfg,
        },
        "mil_aggregator": final_mil,
        "dev_val_clean_3tier_at_0_50": m_clean_05,
        "dev_val_clean_3tier_at_0_62": evaluate_metrics_at_threshold(y_cal[:n_clean], y_final_prob[:n_clean], 0.62),
    }
    (out_model_dir / "best_threshold.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return payload


def main() -> None:
    parser = argparse.ArgumentParser(description="PackGuard Stage 2 v7.3 WiSE-FT + Clean Calibration")
    parser.add_argument("--v71-dir", default="/home/USER/v7_1_sandbox")
    parser.add_argument("--v72-dir", default="/home/USER/v7_2_sandbox")
    parser.add_argument("--out-dir", default="/home/USER/v7_3_sandbox/output")
    args = parser.parse_args()

    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    print(f"[PackGuard v7.3 Finalize] Device: {device}", flush=True)

    v71_dir = Path(args.v71_dir).resolve()
    v72_ckpt = Path(args.v72_dir).resolve() / "output" / "checkpoints"
    ds_dir = v71_dir / "dataset"
    out_dir = Path(args.out_dir).resolve()
    ckpt_dir = out_dir / "checkpoints"
    model_int8_dir = out_dir / "model_int8"
    model_int8_dir.mkdir(parents=True, exist_ok=True)

    hf_tok = AutoTokenizer.from_pretrained("answerdotai/ModernBERT-base")
    hf_tok.save_pretrained(str(model_int8_dir))
    pad_id = hf_tok.pad_token_id if hf_tok.pad_token_id is not None else 50283
    fast_tok = Tokenizer.from_file(str(model_int8_dir / "tokenizer.json"))
    fast_tok.no_truncation()
    fast_tok.no_padding()

    mil_bags = [json.loads(l) for l in (ds_dir / "train_packages_mil.jsonl").open("r", encoding="utf-8") if l.strip()]
    aug_bundle = torch.load(str(ckpt_dir / "aug_cache_v7_3_v2.pt"), map_location="cpu", weights_only=False)
    aug_items = aug_bundle["aug_items"]
    dev_val_clean = aug_bundle["dev_val_clean"]
    dev_val_aug = aug_bundle["dev_val_aug"]

    dev_clean_ids: List[List[int]] = []
    dev_clean_spans: List[Tuple[int, int]] = []
    for p in dev_val_clean:
        s = len(dev_clean_ids)
        for w in p["windows"]:
            dev_clean_ids.append(fast_tok.encode(w).ids[:512])
        dev_clean_spans.append((s, len(dev_clean_ids)))

    beast_mdl, beast_soup = _wise_ft_select(
        "Beast", v72_ckpt / "beast_v7_2.pt", ckpt_dir / "dora_beast_v73_v2", (0.0, 0.35, 0.50, 0.65),
        dev_val_clean, dev_clean_ids, dev_clean_spans, dev_val_aug, fast_tok, pad_id, device,
        min_mal_aug_rec=0.84, prefer_lowest_t2=True,
    )
    beast_final_p = ckpt_dir / "beast_v7_3_final.pt"
    torch.save({"model_state_dict": beast_mdl.state_dict(), "config": beast_mdl.config_dict}, beast_final_p)

    titan_mdl, titan_soup = _wise_ft_select(
        "Titan", v72_ckpt / "titan_v7_2.pt", ckpt_dir / "rslora_titan_v73_v2", (0.0, 0.50, 0.75, 1.0),
        dev_val_clean, dev_clean_ids, dev_clean_spans, dev_val_aug, fast_tok, pad_id, device,
        min_mal_aug_rec=0.86, prefer_lowest_t2=False,
    )
    titan_final_p = ckpt_dir / "titan_v7_3_final.pt"
    torch.save({"model_state_dict": titan_mdl.state_dict(), "config": titan_mdl.config_dict}, titan_final_p)

    s_ck = torch.load(str(ckpt_dir / "scout_v7_3.pt"), map_location="cpu")
    scout_mdl = PackGuardFusedRoPEModel(**s_ck["config"])
    scout_mdl.load_state_dict(s_ck["model_state_dict"], strict=False)

    print("\n=== Exporting Final INT8 ONNX Models ===", flush=True)
    scout_info = export_int8_onnx_model(scout_mdl.cpu(), model_int8_dir / "packguard_v7_3_scout_int8.onnx", export_mode="triple_scout")
    beast_info = export_int8_onnx_model(beast_mdl.cpu(), model_int8_dir / "packguard_v7_3_beast_int8.onnx", export_mode="quad")
    titan_info = export_int8_onnx_model(titan_mdl.cpu(), model_int8_dir / "packguard_v7_3_titan_int8.onnx", export_mode="quad")
    del scout_mdl, beast_mdl, titan_mdl; gc.collect()

    cal_payload = calibrate_v73_final(
        model_int8_dir, mil_bags, aug_items, dev_val_clean, dev_val_aug,
        beast_final_p, titan_final_p, device,
    )
    cal_payload["scout_onnx"] = scout_info
    cal_payload["beast_onnx"] = beast_info
    cal_payload["titan_onnx"] = titan_info
    (model_int8_dir / "best_threshold.json").write_text(json.dumps(cal_payload, indent=2), encoding="utf-8")

    from stage2_filter import PackGuardStage2Model
    live_cascade = PackGuardStage2Model(model_dir=model_int8_dir, threads=min(16, os.cpu_count() or 12), enable_cache=False)
    for split_name, pkgs in [
        ("dev_val_clean", dev_val_clean),
        ("dev_val_aug", dev_val_aug),
        ("fresh_unseen_audit", [json.loads(l) for l in (ds_dir / "fresh_unseen_audit.jsonl").open("r", encoding="utf-8") if l.strip()]),
    ]:
        verdicts = live_cascade.predict_records_batch_with_raw(pkgs, batch_size=32)
        yt = np.array([int(p["label"]) for p in pkgs], dtype=np.int64)
        ys = np.array([pr for _, pr, _, _ in verdicts], dtype=np.float64)
        if np.any(yt == 1) and np.any(yt == 0):
            m = evaluate_metrics_at_threshold(yt, ys, live_cascade.threshold)
            print(f"[LIVE 3-TIER {split_name}] AUC={m['roc_auc']:.5f} | Recall={m['recall']*100:.2f}% | Spec={m['benign_specificity']*100:.2f}% (FP={m['fp']})", flush=True)
            if split_name == "dev_val_aug":
                for tg in ("t2_ben", "ox_ben", "b64_ben", "hex_ben", "stub_ben", "hook_ben", "t2_mal", "b64_mal", "hex_mal", "split_mal", "hook_mal"):
                    sub = [ys[i] for i, p in enumerate(pkgs) if str(p.get("tag", "")).startswith(tg)]
                    if sub:
                        print(f"    dev_val_aug[{tg:<9}] rate={float(np.mean([x >= live_cascade.threshold for x in sub])) * 100.0:.2f}% (n={len(sub)})", flush=True)
        else:
            fp_cnt = int(np.sum(ys >= live_cascade.threshold))
            print(f"[LIVE 3-TIER {split_name}] Benign Spec={(len(pkgs)-fp_cnt)/max(1,len(pkgs))*100:.2f}% (FP={fp_cnt}/{len(pkgs)})", flush=True)

    (out_dir / "training_report.json").write_text(
        json.dumps({
            "version": "v7.3",
            "completed_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "wise_ft": {"beast": beast_soup, "titan": titan_soup},
            "scout": scout_info,
            "beast": beast_info,
            "titan": titan_info,
            "calibration": cal_payload,
        }, indent=2),
        encoding="utf-8",
    )
    print("\n[PackGuard v7.3 Finalize] COMPLETE!", flush=True)


if __name__ == "__main__":
    main()
