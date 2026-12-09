#!/usr/bin/env python3
"""
PackGuard Stage 2 v7.2 — Surgical 3-Tier Cascade Upgrade & High-End DoRA/rsLoRA Patch.

Builds on persisted v7.1 GPU caches/checkpoints (`teacher_cache_v7_1.pt`, `beast_v7_1.pt`, `scout_v7_1.pt`)
without repeating multi-hour scratch teacher training:
  A. Upgrade `Beast-Verifier` (`beast8`, 78 MB INT8) with 2 KL-anchored DoRA/rsLoRA (`r=64, alpha=16`)
     hard-mining rounds on `train_ids` + frozen-backbone class-balanced `pkg_type_head` refinement.
  B. Upgrade `Nano-Scout` (`scout4`, 13 MB INT8) with recall-sharpening DoRA/rsLoRA (`r=64, alpha=16`)
     + balanced `pkg_type_head` refinement.
  C. Distill & rsLoRA-patch Tier-3 `Titan-Judge` (`titan28`, 395M `ModernBERT-large` 28L x 1024d)
     with exact alternating global/local RoPE + sliding-window attention parity.
  D. Export 3 self-contained INT8 ONNX models (`scout`, `beast`, `titan`).
  E. Build dense `float16` `prototype_bank.npz` (`P_mal`/`P_ben` + `T_mal`/`T_ben`, up to 32,768 each),
     fit 5-fold OOF `NeedleAttentionMIL`, calibrate Tier-3 fusion & faster `Scout` exits strictly on `dev_val`.
"""

import argparse
import gc
import hashlib
import json
import math
import os
import random
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

V72_DIR = Path(__file__).resolve().parent
if str(V72_DIR) not in sys.path:
    sys.path.insert(0, str(V72_DIR))

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F
from torch.utils.data import DataLoader
from transformers import AutoModel, AutoTokenizer, get_cosine_schedule_with_warmup

from metrics_v7_1 import (
    MIL_WIN_BASE_DIM,
    NEEDLE_STAT_DIM,
    PKG_TYPE_LABELS,
    build_bag_inputs_numpy,
    compute_ece_and_brier,
    compute_prototype_similarity_features,
    compute_roc_auc,
    evaluate_metrics_at_threshold,
)
from model_v7_1 import (
    NeedleAttentionMIL,
    PackGuardFusedRoPEModel,
    count_parameters,
    get_student_lora_target_modules,
)
from train_v7_1_pipeline import (
    PreTokenizedDataset,
    _fit_centered_logit_calibration,
    _log_gpu,
    _logits_to_pos_probs,
    _select_diverse_prototypes,
    asymmetric_focal_ce_loss,
    evaluate_packages_pytorch,
    export_int8_onnx_model,
    make_pad_collate,
    predict_ids_pytorch,
    pretokenize_texts,
)


def _assert_no_peft_wrappers(model: nn.Module) -> None:
    for name, mod in model.named_modules():
        cls_name = type(mod).__name__.lower()
        if "lora" in cls_name or "dora" in cls_name or "peft" in cls_name:
            raise RuntimeError(f"Residual PEFT wrapper found after merge_and_unload(): {name} ({type(mod).__name__})")


def _run_dora_rslora_round(
    model: nn.Module,
    train_ids: List[List[int]],
    train_labels: List[int],
    train_tactics: List[int],
    train_pkg_types: List[int],
    dev_val_pkgs: List[Dict[str, Any]],
    dev_flat_ids: List[List[int]],
    dev_spans: List[Tuple[int, int]],
    pad_id: int,
    device: torch.device,
    round_name: str,
    save_adapter_dir: Path,
    anchor_logits_all: np.ndarray,
    lora_r: int = 64,
    lr: float = 5e-5,
    epochs: int = 2,
    fp_weight: float = 1.35,
    fn_weight: float = 1.0,
    kl_weight: float = 0.40,
    target_specificity: float = 0.991,
    try_dora: bool = True,
    batch_size: int = 160,
    hard_cap: int = 10000,
    is_scout: bool = False,
) -> Tuple[nn.Module, Dict[str, Any], bool]:
    from peft import LoraConfig, get_peft_model

    before_metrics, _ = evaluate_packages_pytorch(
        model, dev_val_pkgs, dev_flat_ids, dev_spans, pad_id, device,
        is_hf_model=False, target_specificity=target_specificity, tag=f"{round_name}-Before",
    )
    cur_logits = predict_ids_pytorch(model, train_ids, pad_id, device, batch_size=batch_size, is_hf_model=False)
    train_probs = _logits_to_pos_probs(cur_logits)

    hard_fp = [i for i, (y, p) in enumerate(zip(train_labels, train_probs)) if y == 0 and p >= 0.12]
    hard_fn = [i for i, (y, p) in enumerate(zip(train_labels, train_probs)) if y == 1 and p <= 0.88]
    easy_ben = [i for i, (y, p) in enumerate(zip(train_labels, train_probs)) if y == 0 and p < 0.12]
    easy_mal = [i for i, (y, p) in enumerate(zip(train_labels, train_probs)) if y == 1 and p > 0.88]
    print(f"  [{round_name}] Mined train errors: hard_FP={len(hard_fp)}, hard_FN={len(hard_fn)}", flush=True)

    rng = random.Random(int(hashlib.sha256(round_name.encode()).hexdigest()[:8], 16))
    for lst in (hard_fp, hard_fn, easy_ben, easy_mal):
        rng.shuffle(lst)

    sel_idx: List[int] = []
    sel_w: List[float] = []
    for i in hard_fp[:hard_cap]:
        sel_idx.append(i); sel_w.append(2.2)
    for i in hard_fn[:hard_cap]:
        sel_idx.append(i); sel_w.append(2.2 if not is_scout else 2.5)
    replay_n = max(8000, min(12000, len(sel_idx)))
    for i in easy_ben[:replay_n] + easy_mal[:replay_n]:
        sel_idx.append(i); sel_w.append(1.0)

    prior_state = {k: v.detach().cpu().clone() for k, v in model.state_dict().items()}
    has_tok_proj = getattr(model, "tok_proj", None) is not None
    target_modules = get_student_lora_target_modules(has_tok_proj=has_tok_proj)
    modules_to_save = ["classifier", "tactic_head", "pkg_type_head", "tok_attn_gate", "win_emb_proj"]

    # CRITICAL rsLoRA scaling: scale = alpha / sqrt(r). For r=64, alpha=16 => 16/8 = 2.0
    peft_model = None
    used_mode = ""
    for use_dora, use_rslora, alpha in (
        (try_dora, True, max(8, lora_r // 4)),
        (False, True, max(8, lora_r // 4)),
        (False, False, lora_r * 2),
    ):
        try:
            cfg = LoraConfig(
                r=lora_r,
                lora_alpha=alpha,
                lora_dropout=0.05,
                bias="none",
                target_modules=target_modules,
                modules_to_save=modules_to_save,
                use_dora=use_dora,
                use_rslora=use_rslora,
            )
            peft_model = get_peft_model(model, cfg)
            used_mode = f"dora={use_dora}, rslora={use_rslora}, r={lora_r}, alpha={alpha}"
            break
        except Exception as exc:
            print(f"  [{round_name}] LoraConfig(dora={use_dora}, rslora={use_rslora}) fallback ({exc})", flush=True)
    assert peft_model is not None
    print(f"  [{round_name}] Adapter config: {used_mode} | samples={len(sel_idx)}", flush=True)

    ds = PreTokenizedDataset(
        [train_ids[i] for i in sel_idx],
        [train_labels[i] for i in sel_idx],
        tactics=[train_tactics[i] for i in sel_idx],
        pkg_types=[train_pkg_types[i] for i in sel_idx],
        teacher_logits=anchor_logits_all[sel_idx],
        sample_weights=np.array(sel_w, dtype=np.float32),
    )
    loader = DataLoader(ds, batch_size=batch_size, shuffle=True, num_workers=8, pin_memory=True, collate_fn=make_pad_collate(pad_id))
    accum_steps = 2 if batch_size <= 32 else 1
    optimizer = torch.optim.AdamW([p for p in peft_model.parameters() if p.requires_grad], lr=lr, weight_decay=0.01)
    total_steps = max(1, (len(loader) // accum_steps) * epochs)
    scheduler = get_cosine_schedule_with_warmup(optimizer, int(total_steps * 0.1), total_steps)

    for ep in range(1, epochs + 1):
        peft_model.train()
        rloss = 0.0
        optimizer.zero_grad(set_to_none=True)
        for step_i, batch in enumerate(loader):
            input_ids = batch["input_ids"].to(device, non_blocking=True)
            attention_mask = batch["attention_mask"].to(device, non_blocking=True)
            labels = batch["labels"].to(device, non_blocking=True)
            tactics = batch["tactics"].to(device, non_blocking=True)
            ptypes = batch["pkg_types"].to(device, non_blocking=True)
            weights = batch["weights"].to(device, non_blocking=True)
            t_logits = batch["teacher_logits"].to(device, non_blocking=True)
            with torch.amp.autocast("cuda", dtype=torch.bfloat16):
                logits, tac_logits, pt_logits, _ = peft_model.base_model.model.forward_with_aux(input_ids, attention_mask)
                loss_hard = asymmetric_focal_ce_loss(logits, labels, weights=weights, fp_weight=fp_weight, fn_weight=fn_weight, gamma=1.25)
                T = 2.0
                loss_kl = F.kl_div(F.log_softmax(logits / T, dim=-1), F.softmax(t_logits / T, dim=-1), reduction="batchmean") * (T * T)
                loss_aux = F.cross_entropy(tac_logits, tactics) + F.cross_entropy(pt_logits, ptypes)
                loss = ((1.0 - kl_weight) * loss_hard + kl_weight * loss_kl + 0.08 * loss_aux) / accum_steps
            loss.backward()
            if (step_i + 1) % accum_steps == 0 or (step_i + 1) == len(loader):
                torch.nn.utils.clip_grad_norm_(peft_model.parameters(), 1.0)
                optimizer.step()
                scheduler.step()
                optimizer.zero_grad(set_to_none=True)
            rloss += float(loss.item()) * accum_steps
        print(f"  [{round_name} Ep {ep}/{epochs}] loss={rloss / max(1, len(loader)):.4f}", flush=True)
    _log_gpu(round_name)

    after_metrics, _ = evaluate_packages_pytorch(
        peft_model, dev_val_pkgs, dev_flat_ids, dev_spans, pad_id, device,
        is_hf_model=False, target_specificity=target_specificity, tag=f"{round_name}-After",
    )
    b_c, a_c = before_metrics["calibrated"], after_metrics["calibrated"]
    b_score = b_c["roc_auc"] + 0.45 * b_c["recall"] + 0.25 * b_c["benign_specificity"]
    a_score = a_c["roc_auc"] + 0.45 * a_c["recall"] + 0.25 * a_c["benign_specificity"]
    if is_scout:
        b_score += 0.25 * float(b_c.get("benign_clean_exit_est", 0.0))
        a_score += 0.25 * float(a_c.get("benign_clean_exit_est", 0.0))

    accepted = (
        a_c["roc_auc"] >= b_c["roc_auc"] - 0.0005
        and a_c["recall"] >= b_c["recall"] - 0.003
        and a_score > b_score + 0.00005
    )
    save_adapter_dir.mkdir(parents=True, exist_ok=True)
    peft_model.save_pretrained(str(save_adapter_dir), save_embedding_layers=False)
    if accepted:
        print(f"  [{round_name}] ACCEPTED ({b_score:.5f} -> {a_score:.5f}) -> merging.", flush=True)
        merged = peft_model.merge_and_unload()
        _assert_no_peft_wrappers(merged)
        return merged, after_metrics, True

    print(f"  [{round_name}] REJECTED ({b_score:.5f} -> {a_score:.5f}) -> reverting.", flush=True)
    unloaded = peft_model.unload()
    unloaded.load_state_dict(prior_state)
    _assert_no_peft_wrappers(unloaded)
    return unloaded, before_metrics, False


def refine_pkg_type_head(
    model: PackGuardFusedRoPEModel,
    train_ids: List[List[int]],
    train_labels: List[int],
    train_tactics: List[int],
    train_pkg_types: List[int],
    pad_id: int,
    device: torch.device,
    tag: str,
    batch_size: int = 256,
    epochs: int = 2,
) -> None:
    """
    Frozen-backbone refinement of `pkg_type_head` over ALL `train_ids` using inverse-sqrt
    class weights. Leaves `classifier`, `tactic_head`, `win_emb_proj`, and backbone 100% untouched.
    """
    counts = np.bincount(np.asarray(train_pkg_types, dtype=np.int64), minlength=len(PKG_TYPE_LABELS)).astype(np.float64)
    total = float(np.sum(counts))
    raw_w = np.sqrt(total / np.maximum(counts, 1.0))
    clipped_w = np.clip(raw_w, 0.5, 4.0)
    norm_w = (clipped_w / np.mean(clipped_w)).astype(np.float32)
    class_w_t = torch.tensor(norm_w, dtype=torch.float32, device=device)

    for p in model.parameters():
        p.requires_grad_(False)
    for p in model.pkg_type_head.parameters():
        p.requires_grad_(True)

    ds = PreTokenizedDataset(train_ids, train_labels, tactics=train_tactics, pkg_types=train_pkg_types)
    loader = DataLoader(ds, batch_size=batch_size, shuffle=True, num_workers=8, pin_memory=True, collate_fn=make_pad_collate(pad_id))
    opt = torch.optim.AdamW(model.pkg_type_head.parameters(), lr=1.5e-3, weight_decay=0.01)

    t0 = time.time()
    for ep in range(1, epochs + 1):
        model.eval()
        model.pkg_type_head.train()
        rloss = 0.0
        for batch in loader:
            opt.zero_grad(set_to_none=True)
            input_ids = batch["input_ids"].to(device, non_blocking=True)
            attention_mask = batch["attention_mask"].to(device, non_blocking=True)
            ptypes = batch["pkg_types"].to(device, non_blocking=True)
            with torch.no_grad():
                with torch.amp.autocast("cuda", dtype=torch.bfloat16):
                    pooled = model.encode_pooled(input_ids, attention_mask)
            with torch.amp.autocast("cuda", dtype=torch.bfloat16):
                pt_logits = model.pkg_type_head(pooled)
                loss = F.cross_entropy(pt_logits, ptypes, weight=class_w_t)
            loss.backward()
            opt.step()
            rloss += float(loss.item())
        print(f"  [{tag} PkgType Head Ep {ep}/{epochs}] loss={rloss / max(1, len(loader)):.4f} ({time.time() - t0:.1f}s)", flush=True)

    for p in model.parameters():
        p.requires_grad_(True)


def verify_titan_hf_parity(titan: PackGuardFusedRoPEModel, hf_model: nn.Module, pad_id: int) -> float:
    """Checks 1:1 weight + alternating global/local RoPE parity against HF ModernBERT-large."""
    titan_cpu = titan.float().cpu().eval()
    hf_cpu = hf_model.float().cpu().eval()
    base_hf = getattr(hf_cpu, "model", hf_cpu)

    torch.manual_seed(123)
    in_ids = torch.randint(10, 5000, (2, 64), dtype=torch.long)
    in_ids[:, 0] = 50281
    in_ids[1, 40:] = pad_id
    att = torch.ones((2, 64), dtype=torch.long)
    att[1, 40:] = 0

    with torch.no_grad():
        hf_out = base_hf(input_ids=in_ids, attention_mask=att).last_hidden_state
        # Run titan encoder layers directly before pooling
        safe_ids = in_ids.clamp(0, titan_cpu.vocab_size - 1)
        x = titan_cpu.embed_norm(titan_cpu.tok_embed(safe_ids))
        seq_len = in_ids.shape[1]
        cos = titan_cpu.cos_cached[:, :, :seq_len, :]
        sin = titan_cpu.sin_cached[:, :, :seq_len, :]
        use_local = titan_cpu.local_attention > 0 and titan_cpu.global_attn_every_n_layers > 1 and titan_cpu.local_mask_cached is not None
        cos_l = titan_cpu.cos_local_cached[:, :, :seq_len, :]
        sin_l = titan_cpu.sin_local_cached[:, :, :seq_len, :]
        local_bias = titan_cpu.local_mask_cached[:, :, :seq_len, :seq_len] if use_local else None
        for li, layer in enumerate(titan_cpu.layers):
            if use_local and (li % titan_cpu.global_attn_every_n_layers != 0):
                x = layer(x, cos=cos_l, sin=sin_l, attention_mask=att, local_attn_bias=local_bias)
            else:
                x = layer(x, cos=cos, sin=sin, attention_mask=att)
        x = titan_cpu.final_norm(x)
        max_diff = float((hf_out - x).abs().max().item())
        valid_diff = float((hf_out[0, :40] - x[0, :40]).abs().max().item())
    print(f"  [Titan HF Parity] max_abs_diff={max_diff:.6f} | non_pad_max_diff={valid_diff:.6f}", flush=True)
    if valid_diff > 0.05:
        raise RuntimeError(f"Titan HF parity failed! valid_diff={valid_diff:.6f} > 0.05")
    return valid_diff


def train_titan_judge(
    teacher_logits: np.ndarray,
    train_ids: List[List[int]],
    train_labels: List[int],
    train_tactics: List[int],
    train_pkg_types: List[int],
    dev_val_pkgs: List[Dict[str, Any]],
    dev_flat_ids: List[List[int]],
    dev_spans: List[Tuple[int, int]],
    pad_id: int,
    device: torch.device,
    preset: str = "titan28",
    max_epochs: int = 3,
    batch_size: int = 96,
    target_specificity: float = 0.991,
) -> Tuple[PackGuardFusedRoPEModel, Dict[str, Any]]:
    print(f"\n=== STAGE C: Distilling Tier-3 Titan-Judge (`{preset}`) from ModernBERT-large ===", flush=True)
    try:
        mb_large = AutoModel.from_pretrained("answerdotai/ModernBERT-large", reference_compile=False)
    except TypeError:
        mb_large = AutoModel.from_pretrained("answerdotai/ModernBERT-large")

    titan = PackGuardFusedRoPEModel.from_preset(preset=preset, max_position_embeddings=512)
    init_info = titan.init_from_modernbert_pretrained(mb_large)
    tot_p, _ = count_parameters(titan)
    print(f"  Initialized `{preset}` ({tot_p:,} params): {init_info}", flush=True)
    if preset == "titan28":
        verify_titan_hf_parity(titan, mb_large, pad_id)
    del mb_large
    gc.collect()

    titan = titan.to(device)
    ds = PreTokenizedDataset(train_ids, train_labels, tactics=train_tactics, pkg_types=train_pkg_types, teacher_logits=teacher_logits)
    loader = DataLoader(ds, batch_size=batch_size, shuffle=True, num_workers=8, pin_memory=True, collate_fn=make_pad_collate(pad_id))

    head_params = (
        list(titan.tok_attn_gate.parameters())
        + list(titan.pool_proj.parameters())
        + list(titan.pool_norm.parameters())
        + list(titan.classifier.parameters())
        + list(titan.tactic_head.parameters())
        + list(titan.pkg_type_head.parameters())
        + list(titan.win_emb_proj.parameters())
        + list(titan.win_emb_norm.parameters())
    )
    head_ids = {id(p) for p in head_params}
    backbone_params = [p for p in titan.parameters() if id(p) not in head_ids]
    accum_steps = 1
    optimizer = torch.optim.AdamW(
        [{"params": backbone_params, "lr": 6.0e-5}, {"params": head_params, "lr": 3.0e-4}],
        weight_decay=0.01,
    )
    total_steps = max(1, (len(loader) // accum_steps) * max_epochs)
    scheduler = get_cosine_schedule_with_warmup(optimizer, int(total_steps * 0.08), total_steps)

    best_score = -1.0
    best_state: Optional[Dict[str, torch.Tensor]] = None
    best_metrics: Dict[str, Any] = {}

    for ep in range(1, max_epochs + 1):
        ep_t0 = time.time()
        titan.train()
        rloss = 0.0
        optimizer.zero_grad(set_to_none=True)
        for step_i, batch in enumerate(loader):
            input_ids = batch["input_ids"].to(device, non_blocking=True)
            attention_mask = batch["attention_mask"].to(device, non_blocking=True)
            labels = batch["labels"].to(device, non_blocking=True)
            tactics = batch["tactics"].to(device, non_blocking=True)
            ptypes = batch["pkg_types"].to(device, non_blocking=True)
            t_logits = batch["teacher_logits"].to(device, non_blocking=True)
            with torch.amp.autocast("cuda", dtype=torch.bfloat16):
                s_logits, tac_logits, pt_logits, w_emb = titan.forward_with_aux(input_ids, attention_mask)
                loss_hard = asymmetric_focal_ce_loss(s_logits, labels, fp_weight=1.30, fn_weight=1.0, gamma=1.25)
                T = 2.5
                loss_kl = F.kl_div(F.log_softmax(s_logits / T, dim=-1), F.softmax(t_logits / T, dim=-1), reduction="batchmean") * (T * T)
                loss_tac = F.cross_entropy(tac_logits, tactics)
                loss_pt = F.cross_entropy(pt_logits, ptypes)
                ben_m = labels == 0
                mal_m = labels == 1
                loss_proto = torch.tensor(0.0, device=device)
                if ben_m.any() and mal_m.any():
                    c_ben = F.normalize(w_emb[ben_m].mean(dim=0, keepdim=True), p=2, dim=-1)
                    c_mal = F.normalize(w_emb[mal_m].mean(dim=0, keepdim=True), p=2, dim=-1)
                    sep_center = F.relu((c_ben * c_mal).sum() + 0.25)
                    pull_same = (1.0 - (w_emb[ben_m] @ c_ben.T)).mean() + (1.0 - (w_emb[mal_m] @ c_mal.T)).mean()
                    push_opp = F.relu((w_emb[ben_m] @ c_mal.T) - 0.10).mean() + F.relu((w_emb[mal_m] @ c_ben.T) - 0.10).mean()
                    loss_proto = 0.5 * sep_center + 0.35 * pull_same + 0.50 * push_opp
                loss = (0.36 * loss_hard + 0.36 * loss_kl + 0.06 * loss_tac + 0.12 * loss_pt + 0.10 * loss_proto) / accum_steps
            loss.backward()
            if (step_i + 1) % accum_steps == 0 or (step_i + 1) == len(loader):
                torch.nn.utils.clip_grad_norm_(titan.parameters(), 1.0)
                optimizer.step()
                scheduler.step()
                optimizer.zero_grad(set_to_none=True)
            rloss += float(loss.item()) * accum_steps
            if (step_i + 1) % 100 == 0 or (step_i + 1) == len(loader):
                print(
                    f"  [{preset} Ep {ep}/{max_epochs} Step {step_i + 1}/{len(loader)}] "
                    f"loss={rloss / (step_i + 1):.4f} ({time.time() - ep_t0:.1f}s)",
                    flush=True,
                )

        ep_sec = time.time() - ep_t0
        _log_gpu(f"{preset}-Ep{ep} ({ep_sec:.1f}s)")
        ep_m, _ = evaluate_packages_pytorch(
            titan, dev_val_pkgs, dev_flat_ids, dev_spans, pad_id, device,
            is_hf_model=False, target_specificity=target_specificity, tag=f"{preset}-Ep{ep}",
        )
        c = ep_m["calibrated"]
        sc = c["roc_auc"] + 0.45 * c["recall"] + 0.25 * c["benign_specificity"]
        if sc > best_score:
            best_score = sc
            best_state = {k: v.detach().cpu().clone() for k, v in titan.state_dict().items()}
            best_metrics = ep_m

        # Time guard: if epoch 1 took > 155s, stop after epoch 2 to stay inside 25-min VM budget
        if ep == 2 and ep_sec > 155.0 and max_epochs > 2:
            print(f"  [Time Guard] Titan Ep2 took {ep_sec:.1f}s (>155s) -> stopping distillation at Ep2.", flush=True)
            break

    if best_state is not None:
        titan.load_state_dict(best_state)
    return titan, best_metrics


def _fit_l2_logistic(X: np.ndarray, y: np.ndarray, l2: float = 0.05, steps: int = 500) -> Tuple[np.ndarray, float]:
    """Fits tiny L2-regularized logistic regression on standardized/low-dim features via Adam."""
    X_t = torch.tensor(X, dtype=torch.float32)
    y_t = torch.tensor(y, dtype=torch.float32)
    n_neg = max(1.0, float((y == 0).sum()))
    n_pos = max(1.0, float((y == 1).sum()))
    pw = torch.where(y_t == 0, torch.full_like(y_t, 0.5 / n_neg), torch.full_like(y_t, 0.5 / n_pos)) * float(len(y))
    w = torch.zeros(X.shape[1], dtype=torch.float32, requires_grad=True)
    b = torch.zeros(1, dtype=torch.float32, requires_grad=True)
    opt = torch.optim.Adam([w, b], lr=0.05)
    for _ in range(steps):
        opt.zero_grad()
        logits = X_t @ w + b
        loss = (F.binary_cross_entropy_with_logits(logits, y_t, reduction="none") * pw).mean() + l2 * (w ** 2).sum()
        loss.backward()
        opt.step()
    return w.detach().numpy().astype(np.float64), float(b.detach().item())


def build_v72_banks_and_calibrate(
    out_model_dir: Path,
    mil_bags: List[Dict[str, Any]],
    dev_val_pkgs: List[Dict[str, Any]],
    beast_ckpt_path: Path,
    titan_ckpt_path: Path,
    device: torch.device,
    target_specificity: float = 0.991,
) -> Dict[str, Any]:
    from stage2_filter import PackGuardStage2Model, _is_obf_or_decoded_eval_window

    helper_cfg = {"threshold": 0.50, "mil_aggregator": None, "cascade": {"enabled": False}}
    (out_model_dir / "best_threshold.json").write_text(json.dumps(helper_cfg), encoding="utf-8")

    fast_threads = min(24, os.cpu_count() or 12)
    ort_m = PackGuardStage2Model(model_dir=out_model_dir, threads=fast_threads, enable_cache=False)
    pad_id = ort_m.pad_id

    print(f"\n=== STAGE E: Dense 32k Dual Prototype Bank + 5-Fold OOF MIL & 3-Tier Calibration ===", flush=True)

    # 1. Build dense float16 prototype_bank.npz (`P_mal`, `P_ben`, `T_mal`, `T_ben`, up to 32,768 each)
    rng_pb = random.Random(42)
    mal_bags = [b for b in mil_bags if int(b["label"]) == 1 and b.get("source") != "trojan_needle_bag"]
    ben_bags = [b for b in mil_bags if int(b["label"]) == 0]
    rng_pb.shuffle(mal_bags); rng_pb.shuffle(ben_bags)
    proto_bags = mal_bags[:16000] + ben_bags[:12000]

    pb_wins: List[str] = []
    pb_spans: List[Tuple[int, int, int]] = []
    for b in proto_bags:
        ws = list(b.get("windows") or [])[:6]
        s = len(pb_wins)
        pb_wins.extend(ws)
        pb_spans.append((s, len(pb_wins), int(b["label"])))
    pb_ids = [e.ids[:512] for e in ort_m.tokenizer.encode_batch(pb_wins)]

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
    np.savez_compressed(
        str(out_model_dir / "prototype_bank.npz"),
        P_mal=p_mal_f16, P_ben=p_ben_f16, T_mal=t_mal_f16, T_ben=t_ben_f16,
    )
    proto_bank = {
        "P_mal": p_mal_f16.astype(np.float32),
        "P_ben": p_ben_f16.astype(np.float32),
        "T_mal": t_mal_f16.astype(np.float32),
        "T_ben": t_ben_f16.astype(np.float32),
    }
    print(f"  Saved dense `prototype_bank.npz` (fp16): P_mal={p_mal_f16.shape}, P_ben={p_ben_f16.shape}, T_mal={t_mal_f16.shape}, T_ben={t_ben_f16.shape}", flush=True)

    # 2. Score `dev_val` with real CPU INT8 Scout (`max_windows=96`), Beast (`max_k=12`), and Titan (`max_k_judge=4`)
    max_w = 12
    max_w_judge = 4
    dev_raw_wins: List[str] = []
    dev_raw_spans: List[Tuple[int, int]] = []
    for p in dev_val_pkgs:
        ws = list(p["windows"])[:96]
        s = len(dev_raw_wins)
        dev_raw_wins.extend(ws)
        dev_raw_spans.append((s, len(dev_raw_wins)))
    dev_raw_ids = [e.ids[:512] for e in ort_m.tokenizer.encode_batch(dev_raw_wins)]

    d_s_bin, _, _, _ = ort_m._run_onnx_tokens_batch(
        ort_m.scout_session, "scout", ort_m.scout_inputs, ort_m.scout_outputs,
        dev_raw_ids, batch_size=64, include_tactics=False, include_emb=False, include_pkg_type=False,
    )

    dev_t2_ids: List[List[int]] = []
    dev_t2_metas: List[List[Dict[str, Any]]] = []
    dev_t2_wins: List[List[str]] = []
    dev_t2_spans: List[Tuple[int, int]] = []
    for p, (rs, re_) in zip(dev_val_pkgs, dev_raw_spans):
        ws = list(p["windows"])[:96]
        wms = list(p.get("win_meta") or [{} for _ in ws])[:96]
        chosen = list(range(len(ws))) if len(ws) <= max_w else ort_m._select_tier2_indices(d_s_bin[rs:re_], ws, wms, max_k=max_w)
        ts = len(dev_t2_ids)
        for ci in chosen:
            dev_t2_ids.append(dev_raw_ids[rs + ci])
        dev_t2_metas.append([wms[ci] if ci < len(wms) else {} for ci in chosen])
        dev_t2_wins.append([ws[ci] for ci in chosen])
        dev_t2_spans.append((ts, len(dev_t2_ids)))

    d_b_bin, d_b_tac, d_b_emb, d_b_pt = ort_m._run_onnx_tokens_batch(
        ort_m.beast_session, "beast", ort_m.beast_inputs, ort_m.beast_outputs,
        dev_t2_ids, batch_size=64, include_tactics=True, include_emb=True, include_pkg_type=True,
    )

    # 3. 5-fold OOF `NeedleAttentionMIL` on Beast
    y_val = np.array([int(p["label"]) for p in dev_val_pkgs], dtype=np.int64)
    raw_top1_margin = np.array(
        [float(np.max(d_b_bin[s:e, 1] - d_b_bin[s:e, 0])) if e > s else -30.0 for s, e in dev_t2_spans],
        dtype=np.float64,
    )
    raw_auc = compute_roc_auc(y_val, raw_top1_margin)

    w_feats_list, w_masks_list, stats_list = [], [], []
    for sub_m, (s, e) in zip(dev_t2_metas, dev_t2_spans):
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
    win_scale[:64] = 1e6
    win_scale[74:86] = 1e6
    stat_mean = S_val.mean(axis=0)
    stat_scale = np.maximum(S_val.std(axis=0), 1e-4)

    Wn_t = torch.tensor((W_val - win_mean) / win_scale, dtype=torch.float32, device=device)
    Mt_t = torch.tensor(M_val, dtype=torch.bool, device=device)
    Sn_t = torch.tensor((S_val - stat_mean) / stat_scale, dtype=torch.float32, device=device)
    RawTop1_t = torch.tensor(S_val[:, 0], dtype=torch.float32, device=device)
    Yt_t = torch.tensor(y_val.astype(np.float32), dtype=torch.float32, device=device)
    n_neg_f, n_pos_f = max(1.0, float((y_val == 0).sum())), max(1.0, float((y_val == 1).sum()))
    pw = torch.where(Yt_t == 0, torch.full_like(Yt_t, 0.5 / n_neg_f), torch.full_like(Yt_t, 0.5 / n_pos_f)) * float(len(y_val))
    m_center = float(0.5 * (np.median(S_val[y_val == 0, 0]) + np.median(S_val[y_val == 1, 0])))

    rng_np = np.random.RandomState(42)
    perm = rng_np.permutation(len(y_val))
    oof_logits = np.zeros((len(y_val),), dtype=np.float64)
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

    oof_auc = compute_roc_auc(y_val, oof_logits)
    mil_model = NeedleAttentionMIL(residual_scale=0.55).to(device)
    opt = torch.optim.AdamW(mil_model.parameters(), lr=2e-3, weight_decay=0.35)
    torch.manual_seed(42)
    for _ in range(180):
        opt.zero_grad()
        out_l = mil_model(Wn_t, Mt_t, Sn_t + 0.08 * torch.randn_like(Sn_t), raw_top1=RawTop1_t)
        loss = (F.binary_cross_entropy_with_logits(out_l - m_center, Yt_t, reduction="none") * pw).mean()
        loss.backward(); opt.step()

    n_neg_dev = max(1, int((y_val == 0).sum()))
    cal_target = min(float(target_specificity), (n_neg_dev - 1) / n_neg_dev)
    raw_b, _ = _fit_centered_logit_calibration(S_val[:, 0], y_val, target_specificity=cal_target)
    raw_rec = float(np.mean(S_val[y_val == 1, 0] >= raw_b))
    oof_b, _ = _fit_centered_logit_calibration(oof_logits, y_val, target_specificity=cal_target)
    oof_rec = float(np.mean(oof_logits[y_val == 1] >= oof_b))
    print(f"  [NeedleMIL 5-Fold OOF] OOF_AUC={oof_auc:.5f} (raw={raw_auc:.5f}) | OOF_Rec={oof_rec*100:.2f}% (raw={raw_rec*100:.2f}%)", flush=True)
    if oof_auc < raw_auc - 0.0005 or oof_rec < raw_rec - 0.003:
        print("  [NeedleMIL Gate] Clamping nonlinear branch to monotonic top1_skip.", flush=True)
        with torch.no_grad():
            mil_model.fc2.weight.zero_(); mil_model.fc2.bias.zero_()

    with torch.no_grad():
        final_dev_logits = mil_model(Wn_t, Mt_t, Sn_t, raw_top1=RawTop1_t).float().cpu().numpy().astype(np.float64)
    bias, temp = _fit_centered_logit_calibration(final_dev_logits, y_val, target_specificity=cal_target)
    final_mil = mil_model.export_numpy_dict(win_mean, win_scale, stat_mean, stat_scale, enabled=True, logit_bias=bias, logit_temperature=temp)
    z_beast_pkg = (final_dev_logits - bias) / max(temp, 1e-3)
    p_beast_pkg = 1.0 / (1.0 + np.exp(-np.clip(z_beast_pkg, -30.0, 30.0)))

    # 4. Run Tier-3 `Titan-Judge` INT8 ONNX ONLY on `dev_val` borderline band + 200 ben + 200 mal anchors!
    judge_low, judge_high = 0.10, 0.90
    max_w_judge = 3
    band_mask = (p_beast_pkg >= judge_low) & (p_beast_pkg <= judge_high)
    wide_mask = (p_beast_pkg >= 0.05) & (p_beast_pkg <= 0.95)
    clear_ben_idx = np.where((y_val == 0) & (~wide_mask))[0]
    clear_mal_idx = np.where((y_val == 1) & (~wide_mask))[0]
    rng_np.shuffle(clear_ben_idx); rng_np.shuffle(clear_mal_idx)
    eval_t3_mask = wide_mask.copy()
    eval_t3_mask[clear_ben_idx[:200]] = True
    eval_t3_mask[clear_mal_idx[:200]] = True

    t3_toks: List[List[int]] = []
    t3_spans: Dict[int, Tuple[int, int]] = {}
    for pi, ((s, e), sub_m, sub_w) in enumerate(zip(dev_t2_spans, dev_t2_metas, dev_t2_wins)):
        if e <= s or not eval_t3_mask[pi]:
            continue
        sel_j = ort_m._select_tier3_indices(d_b_bin[s:e], sub_w, sub_m, max_k=max_w_judge)
        js = len(t3_toks)
        for ji in sel_j:
            t3_toks.append(dev_t2_ids[s + ji])
        t3_spans[pi] = (js, len(t3_toks))

    tier3_cfg: Dict[str, Any] = {"enabled": False}
    final_cal_logits = z_beast_pkg.copy()
    if ort_m.titan_session is not None and t3_toks:
        print(f"  [Titan Stage-E] Scoring {len(t3_spans)} dev_val packages ({len(t3_toks)} windows) on CPU INT8...", flush=True)
        d_t_bin, _, d_t_emb, _ = ort_m._run_onnx_tokens_batch(
            ort_m.titan_session, "titan", ort_m.titan_inputs, ort_m.titan_outputs,
            t3_toks, batch_size=32, include_tactics=False, include_emb=True, include_pkg_type=False,
        )
        t_top1 = np.zeros((len(dev_val_pkgs),), dtype=np.float64)
        t_top2 = np.zeros((len(dev_val_pkgs),), dtype=np.float64)
        t_pdiff = np.zeros((len(dev_val_pkgs),), dtype=np.float64)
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
        sub_perm = rng_np.permutation(len(sub_idx))
        oof_sub_z = np.zeros((len(sub_idx),), dtype=np.float64)
        for v_i in np.array_split(sub_perm, 5):
            tr_i = np.setdiff1d(sub_perm, v_i)
            w_f, b_f = _fit_l2_logistic(X_fuse[sub_idx[tr_i]], y_val[sub_idx[tr_i]], l2=0.04, steps=450)
            oof_sub_z[v_i] = X_fuse[sub_idx[v_i]] @ w_f + b_f

        w_all, b_all = _fit_l2_logistic(X_fuse[sub_idx], y_val[sub_idx], l2=0.04, steps=500)
        w_all[0] = max(0.15, float(w_all[0]))
        w_all[1] = max(0.15, float(w_all[1]))
        z_t3_sub = X_fuse[sub_idx] @ w_all + b_all

        auc_2tier_sub = compute_roc_auc(y_val[sub_idx], z_beast_pkg[sub_idx])
        auc_3tier_oof_sub = compute_roc_auc(y_val[sub_idx], oof_sub_z)
        b_t3, t_t3 = _fit_centered_logit_calibration(z_t3_sub, y_val[sub_idx], target_specificity=cal_target)
        oof_full_cal = z_beast_pkg.copy()
        oof_sub_cal = (oof_sub_z - b_t3) / max(t_t3, 1e-3)
        for k_s, orig_i in enumerate(sub_idx):
            if band_mask[orig_i]:
                oof_full_cal[orig_i] = oof_sub_cal[k_s]

        auc_2tier = compute_roc_auc(y_val, z_beast_pkg)
        auc_3tier_oof = compute_roc_auc(y_val, oof_full_cal)
        z_t3_cal_full = (X_fuse @ w_all + b_all - b_t3) / max(t_t3, 1e-3)
        print(
            f"  [3-Tier Titan Fusion OOF] subset_AUC: {auc_2tier_sub:.5f} -> {auc_3tier_oof_sub:.5f} | "
            f"full_dev_val_AUC: {auc_2tier:.5f} -> {auc_3tier_oof:.5f} | band_frac={band_mask.mean()*100:.1f}%",
            flush=True,
        )
        if auc_3tier_oof >= auc_2tier - 0.0005 and auc_3tier_oof_sub >= auc_2tier_sub - 0.001:
            tier3_cfg = {
                "enabled": True,
                "judge_low": judge_low,
                "judge_high": judge_high,
                "max_k_judge": max_w_judge,
                "titan_cpu_mem_arena": True,
                "w_beast": round(float(w_all[0]), 6),
                "w_titan_top1": round(float(w_all[1]), 6),
                "w_titan_top2": round(float(w_all[2]), 6),
                "w_titan_proto_diff": round(float(w_all[3]), 6),
                "fuse_bias": round(float(b_all), 6),
                "cal_bias": round(float(b_t3), 6),
                "cal_temp": round(float(t_t3), 6),
            }
            final_cal_logits = np.where(band_mask, z_t3_cal_full, z_beast_pkg)
        else:
            print("  [3-Tier Gate] Titan fusion did not hold OOF AUC -> disabling Tier-3 override.", flush=True)

    y_final_prob = 1.0 / (1.0 + np.exp(-np.clip(final_cal_logits, -30.0, 30.0)))
    m_05 = evaluate_metrics_at_threshold(y_val, y_final_prob, 0.50)
    print(f"  [Live 3-Tier dev_val @0.50] AUC={m_05['roc_auc']:.5f} | Recall={m_05['recall']*100:.2f}% | Spec={m_05['benign_specificity']*100:.2f}% (FP={m_05['fp']})", flush=True)

    # 5. Faster Nano-Scout Tier-1 Exits (55–80% benign early-exit while passing >=99.5% catchable malware)
    scout_margins_flat = (d_s_bin[:, 1] - d_s_bin[:, 0]).astype(np.float64)
    scout_margin_pkg = np.array([float(np.max(scout_margins_flat[s:e])) if e > s else -30.0 for s, e in dev_raw_spans], dtype=np.float64)
    is_obf_pkg = np.array(
        [any(_is_obf_or_decoded_eval_window(w, m) for w, m in zip(list(p["windows"])[:96], list(p.get("win_meta") or [{}]*len(p["windows"]))[:96])) for p in dev_val_pkgs],
        dtype=bool,
    )
    is_inst_pkg = np.array([any(m.get("is_install") for m in (p.get("win_meta") or [])[:96]) for p in dev_val_pkgs], dtype=bool)
    mal_catchable = np.sort(scout_margin_pkg[(y_val == 1) & (y_final_prob >= 0.35) & (~is_obf_pkg) & (~is_inst_pkg)])
    if len(mal_catchable) == 0:
        mal_catchable = np.sort(scout_margin_pkg[y_val == 1])

    ben_clean_m = scout_margin_pkg[(y_val == 0) & (~is_obf_pkg) & (~is_inst_pkg)]
    ben_plain_m = scout_margin_pkg[(y_val == 0) & (~is_obf_pkg)]
    mal_plain_m = scout_margin_pkg[(y_val == 1) & (~is_obf_pkg)]

    idx_q = max(0, min(len(mal_catchable) - 1, int(len(mal_catchable) * 0.0025)))
    scout_low_margin = float(min(-1.0, max(-3.2, mal_catchable[idx_q] - 0.15))) if len(mal_catchable) else -2.5
    tau_low = float(1.0 / (1.0 + np.exp(-scout_low_margin)))
    ben_exit_frac = float(np.mean(ben_clean_m < scout_low_margin)) if len(ben_clean_m) else 0.0
    catch_pass_frac = float(np.mean(mal_catchable >= scout_low_margin)) if len(mal_catchable) else 1.0

    a_slope, c_inter = np.polyfit(scout_margin_pkg, final_cal_logits, 1)
    a_slope = float(max(0.25, min(2.0, a_slope)))
    scout_temp = 1.0 / a_slope
    scout_bias = -float(c_inter) / a_slope
    if (scout_low_margin - scout_bias) / max(scout_temp, 1e-3) > -3.5:
        scout_bias = float(scout_low_margin + 3.5 * scout_temp)

    max_ben_m = float(np.max(ben_plain_m)) if len(ben_plain_m) else -30.0
    scout_high_margin = float(max(7.2, max_ben_m + 1.6))
    tau_high = float(min(0.99995, 1.0 / (1.0 + np.exp(-scout_high_margin)))) if scout_high_margin < 10.0 else 0.99995
    mal_exit_frac = float(np.mean(mal_plain_m >= scout_high_margin)) if len(mal_plain_m) else 0.0

    print(
        f"  [Cascade Calibration] scout_low_m={scout_low_margin:.3f} (ben_exit={ben_exit_frac*100:.1f}%, pass={catch_pass_frac*100:.2f}%) | "
        f"scout_high_m={scout_high_margin:.3f} (mal_exit={mal_exit_frac*100:.1f}%)",
        flush=True,
    )

    payload = {
        "version": "v7.2",
        "threshold": 0.50,
        "target_specificity": cal_target,
        "cascade": {
            "enabled": True,
            "max_windows": 96,
            "max_k_beast": 12,
            "tau_scout_low": round(tau_low, 5),
            "tau_scout_high": round(tau_high, 5),
            "scout_low_margin": round(scout_low_margin, 4),
            "scout_high_margin": round(scout_high_margin, 4),
            "scout_bias": round(float(scout_bias), 4),
            "scout_temperature": round(float(scout_temp), 4),
            "dev_val_benign_exit_rate": round(ben_exit_frac, 4),
            "dev_val_malware_exit_rate": round(mal_exit_frac, 4),
            "tier3": tier3_cfg,
        },
        "mil_aggregator": final_mil,
        "dev_val_3tier_at_0_50": m_05,
        "dev_val_3tier_at_0_62": evaluate_metrics_at_threshold(y_val, y_final_prob, 0.62),
    }
    (out_model_dir / "best_threshold.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return payload


def main() -> None:
    parser = argparse.ArgumentParser(description="PackGuard Stage 2 v7.2 DoRA/rsLoRA + 3-Tier Titan-Judge Pipeline")
    parser.add_argument("--v71-dir", default="/home/USER/v7_1_sandbox")
    parser.add_argument("--out-dir", default="/home/USER/v7_2_sandbox/output")
    parser.add_argument("--titan-preset", choices=["titan28", "titan10_global", "titan16_large"], default="titan28")
    parser.add_argument("--titan-epochs", type=int, default=2)
    parser.add_argument("--target-specificity", type=float, default=0.991)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    random.seed(args.seed); np.random.seed(args.seed); torch.manual_seed(args.seed)
    torch.backends.cuda.matmul.allow_tf32 = True
    torch.backends.cudnn.allow_tf32 = True
    if not torch.cuda.is_available():
        raise RuntimeError("CUDA GPU required for Stage 2 v7.2.")
    device = torch.device("cuda")
    print(f"[PackGuard v7.2] GPU: {torch.cuda.get_device_name(0)} ({torch.cuda.get_device_properties(0).total_memory / 1e9:.1f} GB)", flush=True)

    v71_dir = Path(args.v71_dir).resolve()
    ds_dir = v71_dir / "dataset"
    v71_ckpt = v71_dir / "output" / "checkpoints"
    out_dir = Path(args.out_dir).resolve()
    ckpt_dir = out_dir / "checkpoints"
    model_int8_dir = out_dir / "model_int8"
    ckpt_dir.mkdir(parents=True, exist_ok=True)
    model_int8_dir.mkdir(parents=True, exist_ok=True)

    for req in (v71_ckpt / "teacher_cache_v7_1.pt", v71_ckpt / "beast_v7_1.pt", v71_ckpt / "scout_v7_1.pt"):
        if not req.is_file():
            raise FileNotFoundError(f"Missing required v7.1 cache/checkpoint: {req}")

    dev_val_pkgs = [json.loads(l) for l in (ds_dir / "dev_val_packages.jsonl").open("r", encoding="utf-8") if l.strip()]
    mil_bags = [json.loads(l) for l in (ds_dir / "train_packages_mil.jsonl").open("r", encoding="utf-8") if l.strip()]
    tokenizer = AutoTokenizer.from_pretrained("answerdotai/ModernBERT-base")
    tokenizer.save_pretrained(str(model_int8_dir))
    pad_id = tokenizer.pad_token_id if tokenizer.pad_token_id is not None else 50283

    dev_flat_texts: List[str] = []
    dev_spans: List[Tuple[int, int]] = []
    for pkg in dev_val_pkgs:
        s = len(dev_flat_texts)
        dev_flat_texts.extend(pkg["windows"])
        dev_spans.append((s, len(dev_flat_texts)))
    dev_flat_ids = pretokenize_texts(tokenizer, dev_flat_texts, max_length=512)

    print(f"\n[Cache] Loading {v71_ckpt / 'teacher_cache_v7_1.pt'}", flush=True)
    t_cache = torch.load(str(v71_ckpt / "teacher_cache_v7_1.pt"), map_location="cpu")
    teacher_logits = np.asarray(t_cache["teacher_logits"], dtype=np.float32)
    train_ids = list(t_cache["train_ids"])
    train_labels = list(t_cache["train_labels"])
    train_tactics = list(t_cache["train_tactics"])
    train_pkg_types = list(t_cache["train_pkg_types"])
    del t_cache; gc.collect()

    # Stage A: Upgrade Beast-Verifier with 2 DoRA/rsLoRA rounds + balanced pkg_type_head
    beast_v72_p = ckpt_dir / "beast_v7_2.pt"
    beast_logits_p = ckpt_dir / "beast_logits_v7_2.npy"
    if beast_v72_p.is_file() and beast_logits_p.is_file():
        b_ck = torch.load(str(beast_v72_p), map_location="cpu")
        beast = PackGuardFusedRoPEModel(**b_ck["config"])
        beast.load_state_dict(b_ck["model_state_dict"], strict=False)
        beast_logits = np.load(str(beast_logits_p))
    else:
        print(f"\n=== STAGE A: Upgrading Beast-Verifier (`beast_v7_1.pt`) with DoRA + rsLoRA (r=64) ===", flush=True)
        b_ck = torch.load(str(v71_ckpt / "beast_v7_1.pt"), map_location="cpu")
        beast = PackGuardFusedRoPEModel(**b_ck["config"])
        beast.load_state_dict(b_ck["model_state_dict"], strict=False)
        beast = beast.to(device)
        beast, _, acc1 = _run_dora_rslora_round(
            beast, train_ids, train_labels, train_tactics, train_pkg_types, dev_val_pkgs, dev_flat_ids, dev_spans,
            pad_id, device, "Beast-DoRA-R1", ckpt_dir / "dora_beast_r1", teacher_logits,
            lora_r=64, lr=5e-5, epochs=2, fp_weight=1.35, kl_weight=0.40, target_specificity=args.target_specificity,
        )
        if acc1:
            beast, _, _ = _run_dora_rslora_round(
                beast, train_ids, train_labels, train_tactics, train_pkg_types, dev_val_pkgs, dev_flat_ids, dev_spans,
                pad_id, device, "Beast-DoRA-R2", ckpt_dir / "dora_beast_r2", teacher_logits,
                lora_r=64, lr=3e-5, epochs=2, fp_weight=1.40, kl_weight=0.45, target_specificity=args.target_specificity,
            )
        refine_pkg_type_head(beast, train_ids, train_labels, train_tactics, train_pkg_types, pad_id, device, "Beast")
        beast_logits = predict_ids_pytorch(beast, train_ids, pad_id, device, batch_size=192, is_hf_model=False)
        torch.save({"model_state_dict": beast.state_dict(), "config": beast.config_dict}, beast_v72_p)
        np.save(str(beast_logits_p), np.asarray(beast_logits, dtype=np.float32))
    beast_cpu = beast.cpu(); torch.cuda.empty_cache()

    # Stage B: Upgrade Nano-Scout with recall-sharpening DoRA/rsLoRA + balanced pkg_type_head
    scout_v72_p = ckpt_dir / "scout_v7_2.pt"
    if scout_v72_p.is_file():
        s_ck = torch.load(str(scout_v72_p), map_location="cpu")
        scout = PackGuardFusedRoPEModel(**s_ck["config"])
        scout.load_state_dict(s_ck["model_state_dict"], strict=False)
    else:
        print(f"\n=== STAGE B: Upgrading Nano-Scout (`scout_v7_1.pt`) with DoRA + rsLoRA (r=64) ===", flush=True)
        s_ck = torch.load(str(v71_ckpt / "scout_v7_1.pt"), map_location="cpu")
        scout = PackGuardFusedRoPEModel(**s_ck["config"])
        scout.load_state_dict(s_ck["model_state_dict"], strict=False)
        scout = scout.to(device)
        ens_logits = 0.5 * teacher_logits + 0.5 * beast_logits
        scout, _, _ = _run_dora_rslora_round(
            scout, train_ids, train_labels, train_tactics, train_pkg_types, dev_val_pkgs, dev_flat_ids, dev_spans,
            pad_id, device, "Scout-DoRA-R1", ckpt_dir / "dora_scout_r1", ens_logits,
            lora_r=64, lr=8e-5, epochs=2, fp_weight=1.0, fn_weight=1.6, kl_weight=0.35, target_specificity=0.985,
            batch_size=224, is_scout=True,
        )
        refine_pkg_type_head(scout, train_ids, train_labels, train_tactics, train_pkg_types, pad_id, device, "Scout")
        torch.save({"model_state_dict": scout.state_dict(), "config": scout.config_dict}, scout_v72_p)
    scout_cpu = scout.cpu(); torch.cuda.empty_cache()

    # Stage C: Distill + rsLoRA-patch Tier-3 Titan-Judge (ModernBERT-large 395M)
    titan_v72_p = ckpt_dir / "titan_v7_2.pt"
    if titan_v72_p.is_file():
        t_ck = torch.load(str(titan_v72_p), map_location="cpu")
        titan = PackGuardFusedRoPEModel(**t_ck["config"])
        titan.load_state_dict(t_ck["model_state_dict"], strict=False)
    else:
        titan, _ = train_titan_judge(
            teacher_logits, train_ids, train_labels, train_tactics, train_pkg_types,
            dev_val_pkgs, dev_flat_ids, dev_spans, pad_id, device,
            preset=args.titan_preset, max_epochs=args.titan_epochs, batch_size=64, target_specificity=args.target_specificity,
        )
        titan, _, _ = _run_dora_rslora_round(
            titan, train_ids, train_labels, train_tactics, train_pkg_types, dev_val_pkgs, dev_flat_ids, dev_spans,
            pad_id, device, "Titan-rsLoRA-R1", ckpt_dir / "rslora_titan_r1", teacher_logits,
            lora_r=64, lr=3.5e-5, epochs=1, fp_weight=1.35, kl_weight=0.35, target_specificity=args.target_specificity,
            try_dora=False, batch_size=48,
        )
        refine_pkg_type_head(titan, train_ids, train_labels, train_tactics, train_pkg_types, pad_id, device, "Titan", batch_size=64)
        torch.save({"model_state_dict": titan.state_dict(), "config": titan.config_dict}, titan_v72_p)
    titan_cpu = titan.cpu(); torch.cuda.empty_cache()

    # Stage D: Export 3 INT8 ONNX models
    print("\n=== STAGE D: Exporting 3 INT8 ONNX Models (Scout + Beast + Titan) ===", flush=True)
    scout_info = export_int8_onnx_model(scout_cpu, model_int8_dir / "packguard_v7_2_scout_int8.onnx", export_mode="triple_scout")
    beast_info = export_int8_onnx_model(beast_cpu, model_int8_dir / "packguard_v7_2_beast_int8.onnx", export_mode="quad")
    titan_info = export_int8_onnx_model(titan_cpu, model_int8_dir / "packguard_v7_2_titan_int8.onnx", export_mode="quad")
    print(f"  ONNX Sizes: scout={scout_info['size_mb']} MB | beast={beast_info['size_mb']} MB | titan={titan_info['size_mb']} MB", flush=True)
    del scout_cpu, beast_cpu, titan_cpu; gc.collect()

    # Stage E: Expanded Prototype Bank + OOF MIL + 3-Tier Calibration
    cal_payload = build_v72_banks_and_calibrate(
        out_model_dir=model_int8_dir,
        mil_bags=mil_bags,
        dev_val_pkgs=dev_val_pkgs,
        beast_ckpt_path=beast_v72_p,
        titan_ckpt_path=titan_v72_p,
        device=device,
        target_specificity=args.target_specificity,
    )
    cal_payload["scout_onnx"] = scout_info
    cal_payload["beast_onnx"] = beast_info
    cal_payload["titan_onnx"] = titan_info
    (model_int8_dir / "best_threshold.json").write_text(json.dumps(cal_payload, indent=2), encoding="utf-8")

    # Live CPU Cascade verification on dev_val, fresh_unseen_audit, fresh_heldout_v7_1
    from stage2_filter import PackGuardStage2Model

    live_cascade = PackGuardStage2Model(model_dir=model_int8_dir, threads=min(16, os.cpu_count() or 12), enable_cache=False)
    eval_splits = [
        ("dev_val_cascade", dev_val_pkgs),
        ("fresh_unseen_audit", [json.loads(l) for l in (ds_dir / "fresh_unseen_audit.jsonl").open("r", encoding="utf-8") if l.strip()]),
    ]
    fh_path = ds_dir / "fresh_heldout_v7_1.jsonl"
    if fh_path.is_file():
        eval_splits.append(("fresh_heldout_v7_1", [json.loads(l) for l in fh_path.open("r", encoding="utf-8") if l.strip()]))

    for split_name, pkgs in eval_splits:
        verdicts = live_cascade.predict_records_batch_with_raw(pkgs, batch_size=32)
        yt = np.array([int(p["label"]) for p in pkgs], dtype=np.int64)
        ys = np.array([pr for _, pr, _, _ in verdicts], dtype=np.float64)
        pt_acc = sum(1 for p, (_, _, _, pt) in zip(pkgs, verdicts) if pt == PKG_TYPE_LABELS[int(p.get("pkg_type", 4))]) / max(1, len(pkgs))
        cal_err = compute_ece_and_brier(yt, ys)
        if np.any(yt == 1) and np.any(yt == 0):
            m = evaluate_metrics_at_threshold(yt, ys, live_cascade.threshold)
            print(
                f"[LIVE 3-TIER {split_name}] AUC={m['roc_auc']:.5f} | Recall={m['recall']*100:.2f}% | "
                f"Spec={m['benign_specificity']*100:.2f}% (FP={m['fp']}) | ECE={cal_err['ece']:.4f} | PkgType_Acc={pt_acc*100:.1f}%",
                flush=True,
            )
        else:
            fp_cnt = int(np.sum(ys >= live_cascade.threshold))
            print(
                f"[LIVE 3-TIER {split_name}] Benign Spec={(len(pkgs)-fp_cnt)/max(1,len(pkgs))*100:.2f}% "
                f"(FP={fp_cnt}/{len(pkgs)}) | PkgType_Acc={pt_acc*100:.1f}%",
                flush=True,
            )

    (out_dir / "training_report.json").write_text(
        json.dumps({"version": "v7.2", "completed_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "scout": scout_info, "beast": beast_info, "titan": titan_info, "calibration": cal_payload}, indent=2),
        encoding="utf-8",
    )
    print("\n[PackGuard v7.2] 3-TIER TRAINING + DORA/RSLORA + ONNX EXPORT COMPLETE!", flush=True)


if __name__ == "__main__":
    main()
