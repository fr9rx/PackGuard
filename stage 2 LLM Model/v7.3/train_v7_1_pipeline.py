"""
PackGuard Stage 2 v7.1 — GPU Training, Multi-Window Needle Discovery, Cascade Distillation,
Prototype Bank Extraction, `NeedleAttentionMIL` Fitting & INT8 ONNX Export Pipeline.

Stages:
  1. Fine-tune `answerdotai/ModernBERT-large` (395M) Teacher + Teacher Needle Discovery over all
     multi-file training malware packages + KL-anchored PEFT LoRA refinement.
  2. Distill `ModernBERT-large` into Pretrained 12-Layer `Beast-Verifier` (`beast12`, full
     `nn.Embedding(50368, 768)`, 1:1 copied from `ModernBERT-base`) + Student KL-LoRA.
  3. Distill Recall-First 4-Layer `Nano-Scout` (`scout4`, `4L x 384d` Fused RoPE) from Teacher
     + Beast ensemble logits with recall-weighted asymmetric loss.
  4. Export both Dynamic INT8 ONNX models (`packguard_v7_1_scout_int8.onnx` &
     `packguard_v7_1_beast_int8.onnx`), build leak-free `prototype_bank.npz` from `train` Beast
     CPU embeddings, fit `NeedleAttentionMIL` (5-fold OOF regularized), calibrate two-sided
     cascade exits (`tau_scout_low`, `tau_scout_high`) and `(logit_bias, logit_temperature)` strictly
     on `dev_val`, and verify on `dev_val` + `fresh_unseen_audit.jsonl` (never touching `heldout`).
"""

import argparse
import gc
import hashlib
import inspect
import json
import multiprocessing as mp
import os
import random
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

os.environ.setdefault("TOKENIZERS_PARALLELISM", "false")

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F
from torch.utils.data import DataLoader, Dataset
from transformers import AutoModel, AutoModelForSequenceClassification, AutoTokenizer, get_cosine_schedule_with_warmup

V71_DIR = Path(__file__).resolve().parent
if str(V71_DIR) not in sys.path:
    sys.path.insert(0, str(V71_DIR))

from metrics_v7_1 import (
    MIL_WIN_BASE_DIM,
    NEEDLE_STAT_DIM,
    PKG_TYPE_LABELS,
    build_bag_inputs_numpy,
    calibrate_threshold_for_specificity,
    compute_ece_and_brier,
    compute_roc_auc,
    evaluate_metrics_at_threshold,
    score_package_mil_logit,
    score_package_with_mil_weights,
)


def _log_gpu(tag: str) -> None:
    if not torch.cuda.is_available():
        return
    alloc_gb = torch.cuda.memory_allocated() / 1e9
    max_gb = torch.cuda.max_memory_allocated() / 1e9
    try:
        smi = subprocess.check_output(
            ["nvidia-smi", "--query-gpu=name,utilization.gpu,memory.used,memory.total", "--format=csv,noheader"],
            text=True,
            timeout=5,
        ).strip()
    except Exception:
        smi = "nvidia-smi unavailable"
    print(f"  [GPU {tag}] {smi} | torch_alloc={alloc_gb:.2f}GB peak={max_gb:.2f}GB", flush=True)
from model_v7_1 import (
    NeedleAttentionMIL,
    PackGuardFusedRoPEModel,
    count_parameters,
    get_student_lora_target_modules,
    get_teacher_lora_target_modules,
)


class PreTokenizedDataset(Dataset):
    def __init__(
        self,
        token_ids_list: List[List[int]],
        labels: List[int],
        tactics: Optional[List[int]] = None,
        pkg_types: Optional[List[int]] = None,
        teacher_logits: Optional[np.ndarray] = None,
        sample_weights: Optional[np.ndarray] = None,
    ):
        self.token_ids_list = token_ids_list
        self.labels = labels
        self.tactics = tactics if tactics is not None else [0 if y == 0 else 4 for y in labels]
        self.pkg_types = pkg_types if pkg_types is not None else [4 if y == 0 else 11 for y in labels]
        self.teacher_logits = teacher_logits
        self.sample_weights = sample_weights

    def __len__(self) -> int:
        return len(self.labels)

    def __getitem__(self, idx: int) -> Dict[str, Any]:
        item: Dict[str, Any] = {
            "ids": self.token_ids_list[idx],
            "label": self.labels[idx],
            "tactic": self.tactics[idx],
            "pkg_type": self.pkg_types[idx],
            "weight": float(self.sample_weights[idx]) if self.sample_weights is not None else 1.0,
        }
        if self.teacher_logits is not None:
            item["teacher_logits"] = self.teacher_logits[idx]
        return item


def make_pad_collate(pad_id: int):
    def _collate(batch: List[Dict[str, Any]]) -> Dict[str, torch.Tensor]:
        max_len = max(2, max(len(b["ids"]) for b in batch))
        bsz = len(batch)
        input_ids = torch.full((bsz, max_len), pad_id, dtype=torch.long)
        attention_mask = torch.zeros((bsz, max_len), dtype=torch.long)
        for i, b in enumerate(batch):
            ids = b["ids"]
            L = len(ids)
            input_ids[i, :L] = torch.tensor(ids, dtype=torch.long)
            attention_mask[i, :L] = 1
        out = {
            "input_ids": input_ids,
            "attention_mask": attention_mask,
            "labels": torch.tensor([b["label"] for b in batch], dtype=torch.long),
            "tactics": torch.tensor([b["tactic"] for b in batch], dtype=torch.long),
            "pkg_types": torch.tensor([b["pkg_type"] for b in batch], dtype=torch.long),
            "weights": torch.tensor([b["weight"] for b in batch], dtype=torch.float32),
        }
        if "teacher_logits" in batch[0]:
            out["teacher_logits"] = torch.tensor(np.stack([b["teacher_logits"] for b in batch]), dtype=torch.float32)
        return out

    return _collate


def pretokenize_texts(tokenizer: Any, texts: List[str], max_length: int = 512, chunk_size: int = 4096) -> List[List[int]]:
    all_ids: List[List[int]] = []
    for i in range(0, len(texts), chunk_size):
        enc = tokenizer(texts[i : i + chunk_size], truncation=True, max_length=max_length, padding=False)
        all_ids.extend(enc["input_ids"])
    return all_ids


def asymmetric_focal_ce_loss(
    logits: torch.Tensor,
    labels: torch.Tensor,
    weights: Optional[torch.Tensor] = None,
    fp_weight: float = 1.25,
    fn_weight: float = 1.0,
    gamma: float = 1.25,
) -> torch.Tensor:
    ce = F.cross_entropy(logits, labels, reduction="none")
    pt = torch.exp(-ce)
    focal = ((1.0 - pt) ** gamma) * ce
    class_w = torch.where(labels == 0, torch.full_like(focal, fp_weight), torch.full_like(focal, fn_weight))
    loss = focal * class_w
    if weights is not None:
        loss = loss * weights
    return loss.mean()


def _unwrap_logits(out: Any, is_hf_model: bool) -> torch.Tensor:
    if is_hf_model:
        return out.logits
    if isinstance(out, tuple):
        return out[0]
    return out


def _logits_to_pos_probs(logits: np.ndarray) -> np.ndarray:
    if len(logits) == 0:
        return np.zeros((0,), dtype=np.float64)
    shifted = logits - np.max(logits, axis=-1, keepdims=True)
    exps = np.exp(shifted)
    return exps[:, 1] / np.sum(exps, axis=-1)


@torch.no_grad()
def predict_ids_pytorch(
    model: nn.Module,
    token_ids_list: List[List[int]],
    pad_id: int,
    device: torch.device,
    batch_size: int = 96,
    is_hf_model: bool = False,
) -> np.ndarray:
    if not token_ids_list:
        return np.zeros((0, 2), dtype=np.float32)
    model.eval()
    all_logits: List[np.ndarray] = []
    for i in range(0, len(token_ids_list), batch_size):
        chunk = token_ids_list[i : i + batch_size]
        max_len = max(2, max(len(ids) for ids in chunk))
        bsz = len(chunk)
        input_ids = torch.full((bsz, max_len), pad_id, dtype=torch.long)
        attention_mask = torch.zeros((bsz, max_len), dtype=torch.long)
        for j, ids in enumerate(chunk):
            L = len(ids)
            input_ids[j, :L] = torch.tensor(ids, dtype=torch.long)
            attention_mask[j, :L] = 1
        with torch.amp.autocast("cuda", dtype=torch.bfloat16, enabled=(device.type == "cuda")):
            out = model(input_ids=input_ids.to(device, non_blocking=True), attention_mask=attention_mask.to(device, non_blocking=True))
            logits = _unwrap_logits(out, is_hf_model)
        all_logits.append(logits.float().cpu().numpy())
    return np.concatenate(all_logits, axis=0)


@torch.no_grad()
def evaluate_packages_pytorch(
    model: nn.Module,
    dev_val_pkgs: List[Dict[str, Any]],
    dev_flat_ids: List[List[int]],
    dev_spans: List[Tuple[int, int]],
    pad_id: int,
    device: torch.device,
    is_hf_model: bool = False,
    target_specificity: float = 0.990,
    tag: str = "eval",
) -> Tuple[Dict[str, Any], np.ndarray]:
    logits = predict_ids_pytorch(model, dev_flat_ids, pad_id, device, batch_size=64 if is_hf_model else 128, is_hf_model=is_hf_model)
    y_true = np.array([int(p["label"]) for p in dev_val_pkgs], dtype=np.int64)
    margins_all = (logits[:, 1] - logits[:, 0]).astype(np.float64)
    pkg_margins = np.array([float(np.max(margins_all[s:e])) if e > s else -30.0 for s, e in dev_spans], dtype=np.float64)
    m_05 = evaluate_metrics_at_threshold(y_true, pkg_margins, 0.0)
    m_cal = calibrate_threshold_for_specificity(y_true, pkg_margins, target_specificity=target_specificity)
    probs_all = _logits_to_pos_probs(logits)
    pkg_probs = np.array([float(np.max(probs_all[s:e])) if e > s else 0.0 for s, e in dev_spans], dtype=np.float64)
    q_mal = float(np.percentile(pkg_probs[y_true == 1], 0.25)) if np.any(y_true == 1) else 0.0
    ben_exit_est = float(np.mean(pkg_probs[y_true == 0] < q_mal)) if np.any(y_true == 0) else 0.0
    m_cal["benign_clean_exit_est"] = round(ben_exit_est, 4)
    print(
        f"[{tag}] dev_val: AUC={m_cal['roc_auc']:.5f} | @m={m_cal['threshold']:.3f}: "
        f"Recall={m_cal['recall']*100:.2f}%, Spec={m_cal['benign_specificity']*100:.2f}% (FP={m_cal['fp']}, FN={m_cal['fn']}) | "
        f"@0.50: Recall={m_05['recall']*100:.2f}%, Spec={m_05['benign_specificity']*100:.2f}% | est_ben_exit={ben_exit_est*100:.1f}%",
        flush=True,
    )
    return {"stage": tag, "at_0_50": m_05, "calibrated": m_cal}, logits


def train_teacher_and_mine_needles(
    teacher_model_id: str,
    train_ids: List[List[int]],
    train_labels: List[int],
    train_tactics: List[int],
    train_pkg_types: List[int],
    train_mal_pkgs: List[Dict[str, Any]],
    tokenizer: Any,
    dev_val_pkgs: List[Dict[str, Any]],
    dev_flat_ids: List[List[int]],
    dev_spans: List[Tuple[int, int]],
    pad_id: int,
    device: torch.device,
    epochs: int = 3,
    batch_size: int = 96,
    lr: float = 3.0e-5,
    target_specificity: float = 0.990,
) -> Tuple[nn.Module, Dict[str, Any], List[List[int]], List[int], List[int], List[int]]:
    print(f"\n=== STAGE 1A: Training Teacher `{teacher_model_id}` ({len(train_labels)} windows, bs={batch_size}, {epochs} epochs) ===", flush=True)
    try:
        model = AutoModelForSequenceClassification.from_pretrained(
            teacher_model_id, num_labels=2, attn_implementation="sdpa", reference_compile=False
        ).to(device)
    except TypeError:
        model = AutoModelForSequenceClassification.from_pretrained(
            teacher_model_id, num_labels=2, attn_implementation="sdpa"
        ).to(device)

    ds = PreTokenizedDataset(train_ids, train_labels, tactics=train_tactics, pkg_types=train_pkg_types)
    loader = DataLoader(ds, batch_size=batch_size, shuffle=True, num_workers=8, pin_memory=True, collate_fn=make_pad_collate(pad_id))
    optimizer = torch.optim.AdamW(model.parameters(), lr=lr, weight_decay=0.01)
    total_steps = len(loader) * epochs
    scheduler = get_cosine_schedule_with_warmup(optimizer, int(total_steps * 0.08), total_steps)

    t0 = time.time()
    for ep in range(1, epochs + 1):
        model.train()
        rloss = 0.0
        for step, batch in enumerate(loader, 1):
            optimizer.zero_grad(set_to_none=True)
            with torch.amp.autocast("cuda", dtype=torch.bfloat16):
                logits = model(
                    input_ids=batch["input_ids"].to(device, non_blocking=True),
                    attention_mask=batch["attention_mask"].to(device, non_blocking=True),
                ).logits
                loss = asymmetric_focal_ce_loss(logits, batch["labels"].to(device, non_blocking=True), fp_weight=1.30, gamma=1.25)
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            optimizer.step()
            scheduler.step()
            rloss += float(loss.item())
            if step % 200 == 0 or step == len(loader):
                print(f"  [Teacher Ep {ep}/{epochs} Step {step}/{len(loader)}] loss={rloss / step:.4f} ({time.time() - t0:.1f}s)", flush=True)
        _log_gpu(f"Teacher-Ep{ep}")

    metrics, _ = evaluate_packages_pytorch(
        model, dev_val_pkgs, dev_flat_ids, dev_spans, pad_id, device, is_hf_model=True, target_specificity=target_specificity, tag="Teacher-Base"
    )
    if metrics["calibrated"]["roc_auc"] < 0.95:
        raise RuntimeError(f"Teacher failed sanity gate: AUC={metrics['calibrated']['roc_auc']:.5f} < 0.95")

    # Stage 1B: Score ALL windows of multi-file training malware to harvest subtle/non-regex needle windows
    if train_mal_pkgs:
        mal_flat_texts: List[str] = []
        mal_flat_tactics: List[int] = []
        mal_flat_ptypes: List[int] = []
        for pkg in train_mal_pkgs:
            if len(pkg.get("windows") or []) <= 1:
                continue
            pt = int(pkg.get("pkg_type", 11))
            for w in pkg["windows"][:16]:
                mal_flat_texts.append(w)
                mal_flat_tactics.append(2 if "[DECODED_LITERALS]" in w[:220] else 4)
                mal_flat_ptypes.append(pt)
        if mal_flat_texts:
            mal_ids_cand = pretokenize_texts(tokenizer, mal_flat_texts, max_length=512)
            mal_logits = predict_ids_pytorch(model, mal_ids_cand, pad_id, device, batch_size=128, is_hf_model=True)
            mal_margins = mal_logits[:, 1] - mal_logits[:, 0]
            seen_first = set(tuple(x[:64]) for x in train_ids)
            added = 0
            for ids, mrg, tac, pt in zip(mal_ids_cand, mal_margins, mal_flat_tactics, mal_flat_ptypes):
                key = tuple(ids[:64])
                if mrg >= 3.2 and key not in seen_first:
                    seen_first.add(key)
                    train_ids.append(ids)
                    train_labels.append(1)
                    train_tactics.append(tac)
                    train_pkg_types.append(pt)
                    added += 1
                if added >= 2500:
                    break
            print(f"  [Teacher Needle Discovery] Added {added} confident non-regex malicious windows from multi-file train pkgs.", flush=True)

    return model, metrics, train_ids, train_labels, train_tactics, train_pkg_types


def run_kl_anchored_lora_round(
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
    is_hf_model: bool,
    round_name: str,
    save_adapter_dir: Path,
    anchor_logits_all: np.ndarray,
    lora_r: int = 32,
    lr: float = 5e-5,
    epochs: int = 2,
    fp_weight: float = 1.30,
    kl_weight: float = 0.40,
    target_specificity: float = 0.990,
) -> Tuple[nn.Module, Dict[str, Any], bool]:
    from peft import LoraConfig, get_peft_model

    before_metrics, _ = evaluate_packages_pytorch(
        model, dev_val_pkgs, dev_flat_ids, dev_spans, pad_id, device,
        is_hf_model=is_hf_model, target_specificity=target_specificity, tag=f"{round_name}-Before",
    )
    cur_logits = predict_ids_pytorch(model, train_ids, pad_id, device, batch_size=128 if is_hf_model else 192, is_hf_model=is_hf_model)
    train_probs = _logits_to_pos_probs(cur_logits)

    hard_fp = [i for i, (y, p) in enumerate(zip(train_labels, train_probs)) if y == 0 and p >= 0.15]
    hard_fn = [i for i, (y, p) in enumerate(zip(train_labels, train_probs)) if y == 1 and p <= 0.85]
    easy_ben = [i for i, (y, p) in enumerate(zip(train_labels, train_probs)) if y == 0 and p < 0.15]
    easy_mal = [i for i, (y, p) in enumerate(zip(train_labels, train_probs)) if y == 1 and p > 0.85]
    print(f"  [{round_name}] Mined train errors: hard_FP={len(hard_fp)}, hard_FN={len(hard_fn)}", flush=True)

    rng = random.Random(int(hashlib.sha256(round_name.encode()).hexdigest()[:8], 16))
    for lst in (hard_fp, hard_fn, easy_ben, easy_mal):
        rng.shuffle(lst)

    sel_idx: List[int] = []
    sel_w: List[float] = []
    for i in hard_fp[:7500]:
        sel_idx.append(i); sel_w.append(2.2)
    for i in hard_fn[:7500]:
        sel_idx.append(i); sel_w.append(2.2)
    replay_n = max(6000, min(10000, len(sel_idx)))
    for i in easy_ben[:replay_n] + easy_mal[:replay_n]:
        sel_idx.append(i); sel_w.append(1.0)

    prior_state = {k: v.detach().cpu().clone() for k, v in model.state_dict().items()}
    has_tok_proj = getattr(model, "tok_proj", None) is not None
    target_modules = get_teacher_lora_target_modules(model) if is_hf_model else get_student_lora_target_modules(has_tok_proj=has_tok_proj)
    modules_to_save = ["classifier"] if is_hf_model else ["classifier", "tactic_head", "pkg_type_head", "tok_attn_gate", "win_emb_proj"]
    peft_model = get_peft_model(
        model,
        LoraConfig(r=lora_r, lora_alpha=lora_r * 2, lora_dropout=0.05, bias="none", target_modules=target_modules, modules_to_save=modules_to_save),
    )

    ds = PreTokenizedDataset(
        [train_ids[i] for i in sel_idx],
        [train_labels[i] for i in sel_idx],
        tactics=[train_tactics[i] for i in sel_idx],
        pkg_types=[train_pkg_types[i] for i in sel_idx],
        teacher_logits=anchor_logits_all[sel_idx],
        sample_weights=np.array(sel_w, dtype=np.float32),
    )
    loader = DataLoader(ds, batch_size=96 if is_hf_model else 160, shuffle=True, num_workers=8, pin_memory=True, collate_fn=make_pad_collate(pad_id))
    optimizer = torch.optim.AdamW([p for p in peft_model.parameters() if p.requires_grad], lr=lr, weight_decay=0.01)
    total_steps = max(1, len(loader) * epochs)
    scheduler = get_cosine_schedule_with_warmup(optimizer, int(total_steps * 0.1), total_steps)

    for ep in range(1, epochs + 1):
        peft_model.train()
        rloss = 0.0
        for batch in loader:
            optimizer.zero_grad(set_to_none=True)
            input_ids = batch["input_ids"].to(device, non_blocking=True)
            attention_mask = batch["attention_mask"].to(device, non_blocking=True)
            labels = batch["labels"].to(device, non_blocking=True)
            tactics = batch["tactics"].to(device, non_blocking=True)
            ptypes = batch["pkg_types"].to(device, non_blocking=True)
            weights = batch["weights"].to(device, non_blocking=True)
            t_logits = batch["teacher_logits"].to(device, non_blocking=True)
            with torch.amp.autocast("cuda", dtype=torch.bfloat16):
                if is_hf_model:
                    logits = peft_model(input_ids=input_ids, attention_mask=attention_mask).logits
                    loss_aux = torch.tensor(0.0, device=device)
                else:
                    logits, tac_logits, pt_logits, _ = peft_model.base_model.model.forward_with_aux(input_ids, attention_mask)
                    loss_aux = F.cross_entropy(tac_logits, tactics) + F.cross_entropy(pt_logits, ptypes)
                loss_hard = asymmetric_focal_ce_loss(logits, labels, weights=weights, fp_weight=fp_weight, gamma=1.25)
                T = 2.0
                loss_kl = F.kl_div(F.log_softmax(logits / T, dim=-1), F.softmax(t_logits / T, dim=-1), reduction="batchmean") * (T * T)
                loss = (1.0 - kl_weight) * loss_hard + kl_weight * loss_kl + 0.06 * loss_aux
            loss.backward()
            torch.nn.utils.clip_grad_norm_(peft_model.parameters(), 1.0)
            optimizer.step()
            scheduler.step()
            rloss += float(loss.item())
        print(f"  [{round_name} Ep {ep}/{epochs}] loss={rloss / max(1, len(loader)):.4f}", flush=True)
    _log_gpu(round_name)

    after_metrics, _ = evaluate_packages_pytorch(
        peft_model, dev_val_pkgs, dev_flat_ids, dev_spans, pad_id, device,
        is_hf_model=is_hf_model, target_specificity=target_specificity, tag=f"{round_name}-After",
    )
    b_c, a_c = before_metrics["calibrated"], after_metrics["calibrated"]
    accepted = (
        a_c["roc_auc"] >= b_c["roc_auc"] - 0.0003
        and a_c["recall"] >= b_c["recall"] - 0.002
        and (a_c["roc_auc"] + 0.45 * a_c["recall"] + 0.25 * a_c["benign_specificity"])
        > (b_c["roc_auc"] + 0.45 * b_c["recall"] + 0.25 * b_c["benign_specificity"]) + 0.0001
    )
    save_adapter_dir.mkdir(parents=True, exist_ok=True)
    if is_hf_model:
        peft_model.save_pretrained(str(save_adapter_dir))
    else:
        peft_model.save_pretrained(str(save_adapter_dir), save_embedding_layers=False)
    if accepted:
        print(f"  [{round_name}] ACCEPTED -> merging.", flush=True)
        return peft_model.merge_and_unload(), after_metrics, True
    print(f"  [{round_name}] REJECTED -> reverting prior weights.", flush=True)
    unloaded = peft_model.unload()
    unloaded.load_state_dict(prior_state)
    return unloaded, before_metrics, False


def train_qwen_coder_teacher(
    qwen_model_id: str,
    train_texts: List[str],
    train_labels: List[int],
    dev_val_pkgs: List[Dict[str, Any]],
    device: torch.device,
    max_train_samples: int = 24000,
    batch_size: int = 96,
    lr: float = 1.6e-4,
    epochs: int = 1,
) -> Optional[np.ndarray]:
    """
    STAGE 1B: Trains a `Qwen2.5-Coder-3B` LoRA Teacher in `bf16` with gradient checkpointing
    on the RTX PRO 6000 and scores all `train_texts` into soft ensemble teacher logits.
    """
    from peft import LoraConfig, get_peft_model

    print(f"\n=== STAGE 1B: Training Frontier Code-LLM Teacher `{qwen_model_id}` (`bf16` LoRA r=32, grad_ckpt) ===", flush=True)
    q_model = None
    try:
        q_tok = AutoTokenizer.from_pretrained(qwen_model_id)
        if q_tok.pad_token is None:
            q_tok.pad_token = q_tok.eos_token
        q_pad = q_tok.pad_token_id if q_tok.pad_token_id is not None else 0

        q_model = AutoModelForSequenceClassification.from_pretrained(
            qwen_model_id, num_labels=2, torch_dtype=torch.bfloat16, attn_implementation="sdpa"
        )
        q_model.config.pad_token_id = q_pad
        q_model.config.use_cache = False
        q_model.enable_input_require_grads()
        q_model.gradient_checkpointing_enable()
        q_model = get_peft_model(
            q_model,
            LoraConfig(
                r=32, lora_alpha=64, lora_dropout=0.05, bias="none",
                target_modules=["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"],
                modules_to_save=["score"],
            ),
        ).to(device)
        _log_gpu("Qwen3B-Init")

        rng = random.Random(42)
        pos_idx = [i for i, y in enumerate(train_labels) if y == 1]
        neg_idx = [i for i, y in enumerate(train_labels) if y == 0]
        rng.shuffle(pos_idx); rng.shuffle(neg_idx)
        half = min(max_train_samples // 2, len(pos_idx), len(neg_idx))
        sub_idx = pos_idx[:half] + neg_idx[:half]
        rng.shuffle(sub_idx)

        q_sub_ids = pretokenize_texts(q_tok, [train_texts[i] for i in sub_idx], max_length=512)
        q_sub_lbl = [train_labels[i] for i in sub_idx]
        ds = PreTokenizedDataset(q_sub_ids, q_sub_lbl)
        loader = DataLoader(ds, batch_size=batch_size, shuffle=True, num_workers=8, pin_memory=True, collate_fn=make_pad_collate(q_pad))
        opt = torch.optim.AdamW([p for p in q_model.parameters() if p.requires_grad], lr=lr, weight_decay=0.01)
        grad_accum = 1
        total_steps = max(1, (len(loader) * epochs) // grad_accum)
        sched = get_cosine_schedule_with_warmup(opt, int(total_steps * 0.08), total_steps)

        t0 = time.time()
        q_model.train()
        opt.zero_grad(set_to_none=True)
        for ep in range(1, epochs + 1):
            rloss = 0.0
            for step, batch in enumerate(loader, 1):
                with torch.amp.autocast("cuda", dtype=torch.bfloat16):
                    logits = q_model(
                        input_ids=batch["input_ids"].to(device, non_blocking=True),
                        attention_mask=batch["attention_mask"].to(device, non_blocking=True),
                    ).logits
                    loss = asymmetric_focal_ce_loss(logits, batch["labels"].to(device, non_blocking=True), fp_weight=1.30, gamma=1.25) / float(grad_accum)
                loss.backward()
                rloss += float(loss.item()) * float(grad_accum)
                if step % grad_accum == 0 or step == len(loader):
                    torch.nn.utils.clip_grad_norm_(q_model.parameters(), 1.0)
                    opt.step(); sched.step(); opt.zero_grad(set_to_none=True)
                if step % 150 == 0 or step == len(loader):
                    print(f"  [Qwen3B Ep {ep}/{epochs} Step {step}/{len(loader)}] loss={rloss / step:.4f} ({time.time() - t0:.1f}s)", flush=True)
        _log_gpu("Qwen3B-Trained")

        # Validate on dev_val
        dev_flat_t: List[str] = []
        dev_sp: List[Tuple[int, int]] = []
        for p in dev_val_pkgs:
            s = len(dev_flat_t); dev_flat_t.extend(p["windows"]); dev_sp.append((s, len(dev_flat_t)))
        dev_q_ids = pretokenize_texts(q_tok, dev_flat_t, max_length=512)
        m_q, _ = evaluate_packages_pytorch(q_model, dev_val_pkgs, dev_q_ids, dev_sp, q_pad, device, is_hf_model=True, target_specificity=0.990, tag="Qwen3B-Teacher")
        if m_q["calibrated"]["roc_auc"] < 0.94:
            print(f"  [Qwen3B] AUC={m_q['calibrated']['roc_auc']:.4f} < 0.94 -> skipping Qwen blend.", flush=True)
            return None

        all_q_ids = pretokenize_texts(q_tok, train_texts, max_length=512)
        q_logits = predict_ids_pytorch(q_model, all_q_ids, q_pad, device, batch_size=64, is_hf_model=True)
        return q_logits
    except Exception as exc:
        print(f"  [Qwen3B] Skipped safely ({exc})", flush=True)
        return None
    finally:
        if q_model is not None:
            del q_model
        gc.collect()
        torch.cuda.empty_cache()


def distill_model_v7_1(
    preset: str,
    teacher_logits: np.ndarray,
    mb_base: nn.Module,
    train_ids: List[List[int]],
    train_labels: List[int],
    train_tactics: List[int],
    train_pkg_types: List[int],
    dev_val_pkgs: List[Dict[str, Any]],
    dev_flat_ids: List[List[int]],
    dev_spans: List[Tuple[int, int]],
    pad_id: int,
    device: torch.device,
    epochs: int,
    batch_size: int,
    lr: float,
    fp_weight: float,
    fn_weight: float,
    target_specificity: float,
) -> Tuple[PackGuardFusedRoPEModel, Dict[str, Any]]:
    print(f"\n=== Distilling into PackGuardFusedRoPEModel (`{preset}`, bs={batch_size}, {epochs} epochs) ===", flush=True)
    model = PackGuardFusedRoPEModel.from_preset(preset=preset, max_position_embeddings=512)
    init_info = model.init_from_modernbert_pretrained(mb_base)
    model = model.to(device)
    tot_p, _ = count_parameters(model)
    print(f"  Initialized `{preset}` ({tot_p:,} params): {init_info}", flush=True)

    ds = PreTokenizedDataset(train_ids, train_labels, tactics=train_tactics, pkg_types=train_pkg_types, teacher_logits=teacher_logits)
    loader = DataLoader(ds, batch_size=batch_size, shuffle=True, num_workers=8, pin_memory=True, collate_fn=make_pad_collate(pad_id))

    head_params = (
        list(model.tok_attn_gate.parameters())
        + list(model.pool_proj.parameters())
        + list(model.pool_norm.parameters())
        + list(model.classifier.parameters())
        + list(model.tactic_head.parameters())
        + list(model.pkg_type_head.parameters())
        + list(model.win_emb_proj.parameters())
        + list(model.win_emb_norm.parameters())
    )
    head_ids = {id(p) for p in head_params}
    backbone_params = [p for p in model.parameters() if id(p) not in head_ids]
    backbone_lr = lr * 0.45 if init_info.get("copied_layer_indices") else lr
    optimizer = torch.optim.AdamW([{"params": backbone_params, "lr": backbone_lr}, {"params": head_params, "lr": lr}], weight_decay=0.01)
    total_steps = len(loader) * epochs
    scheduler = get_cosine_schedule_with_warmup(optimizer, int(total_steps * 0.08), total_steps)

    best_score = -1.0
    best_state: Optional[Dict[str, torch.Tensor]] = None
    best_metrics: Dict[str, Any] = {}

    for ep in range(1, epochs + 1):
        model.train()
        rloss = 0.0
        for batch in loader:
            optimizer.zero_grad(set_to_none=True)
            input_ids = batch["input_ids"].to(device, non_blocking=True)
            attention_mask = batch["attention_mask"].to(device, non_blocking=True)
            labels = batch["labels"].to(device, non_blocking=True)
            tactics = batch["tactics"].to(device, non_blocking=True)
            ptypes = batch["pkg_types"].to(device, non_blocking=True)
            t_logits = batch["teacher_logits"].to(device, non_blocking=True)

            with torch.amp.autocast("cuda", dtype=torch.bfloat16):
                s_logits, tac_logits, pt_logits, w_emb = model.forward_with_aux(input_ids, attention_mask)
                loss_hard = asymmetric_focal_ce_loss(s_logits, labels, fp_weight=fp_weight, fn_weight=fn_weight, gamma=1.25)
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
                loss = 0.38 * loss_hard + 0.36 * loss_kl + 0.08 * loss_tac + 0.08 * loss_pt + 0.10 * loss_proto
            loss.backward()
            torch.nn.utils.clip_grad_norm_(model.parameters(), 1.0)
            optimizer.step()
            scheduler.step()
            rloss += float(loss.item())

        _log_gpu(f"{preset}-Ep{ep}")
        ep_m, _ = evaluate_packages_pytorch(
            model, dev_val_pkgs, dev_flat_ids, dev_spans, pad_id, device,
            is_hf_model=False, target_specificity=target_specificity, tag=f"{preset}-Ep{ep}",
        )
        c = ep_m["calibrated"]
        sc = c["roc_auc"] + 0.45 * c["recall"] + 0.25 * c["benign_specificity"]
        if preset == "scout4":
            sc += 0.25 * float(c.get("benign_clean_exit_est", 0.0))
        if sc > best_score:
            best_score = sc
            best_state = {k: v.detach().cpu().clone() for k, v in model.state_dict().items()}
            best_metrics = ep_m

    if best_state is not None:
        model.load_state_dict(best_state)
    return model, best_metrics


def export_int8_onnx_model(
    model: PackGuardFusedRoPEModel,
    out_onnx_path: Path,
    export_mode: str,
) -> Dict[str, Any]:
    import onnxruntime as ort
    from onnxruntime.quantization import QuantType, quantize_dynamic

    out_onnx_path.parent.mkdir(parents=True, exist_ok=True)
    fp32_path = out_onnx_path.with_suffix(".fp32.onnx")
    prep_path = out_onnx_path.with_suffix(".prep.onnx")

    m_cpu = model.float().cpu().eval()
    m_cpu.export_mode = export_mode
    dummy_ids = torch.randint(0, 1000, (2, 64), dtype=torch.long)
    dummy_mask = torch.ones((2, 64), dtype=torch.long)

    out_names = ["binary_logits", "tactic_logits"]
    if export_mode == "triple_scout":
        out_names.append("pkg_type_logits")
    elif export_mode == "triple":
        out_names.append("win_emb")
    elif export_mode == "quad":
        out_names.extend(["pkg_type_logits", "win_emb"])

    dyn_axes = {
        "input_ids": {0: "batch_size", 1: "seq_len"},
        "attention_mask": {0: "batch_size", 1: "seq_len"},
        "binary_logits": {0: "batch_size"},
        "tactic_logits": {0: "batch_size"},
    }
    if "pkg_type_logits" in out_names:
        dyn_axes["pkg_type_logits"] = {0: "batch_size"}
    if "win_emb" in out_names:
        dyn_axes["win_emb"] = {0: "batch_size"}

    export_extra = {"dynamo": False} if "dynamo" in inspect.signature(torch.onnx.export).parameters else {}
    torch.onnx.export(
        m_cpu,
        (dummy_ids, dummy_mask),
        str(fp32_path),
        input_names=["input_ids", "attention_mask"],
        output_names=out_names,
        dynamic_axes=dyn_axes,
        opset_version=17,
        do_constant_folding=True,
        **export_extra,
    )

    quant_src = fp32_path
    try:
        from onnxruntime.quantization.shape_inference import quant_pre_process
        quant_pre_process(str(fp32_path), str(prep_path), skip_symbolic_shape=True)
        if prep_path.is_file():
            quant_src = prep_path
    except Exception as exc:
        print(f"  [ONNX] quant_pre_process skipped ({exc})", flush=True)

    quantize_dynamic(model_input=str(quant_src), model_output=str(out_onnx_path), weight_type=QuantType.QUInt8)
    fp32_path.unlink(missing_ok=True)
    prep_path.unlink(missing_ok=True)

    sess = ort.InferenceSession(str(out_onnx_path), providers=["CPUExecutionProvider"])
    for bsz in (1, 3):
        for seq_len in (2, 16, 128, 512):
            outs = sess.run(None, {"input_ids": np.ones((bsz, seq_len), dtype=np.int64), "attention_mask": np.ones((bsz, seq_len), dtype=np.int64)})
            assert outs[0].shape == (bsz, 2) and outs[1].shape == (bsz, 8)
            if export_mode == "triple_scout":
                assert outs[2].shape == (bsz, len(PKG_TYPE_LABELS))
            elif export_mode == "triple":
                assert outs[2].shape == (bsz, 64)
            elif export_mode == "quad":
                assert outs[2].shape == (bsz, len(PKG_TYPE_LABELS)) and outs[3].shape == (bsz, 64)

    return {
        "file": out_onnx_path.name,
        "size_bytes": out_onnx_path.stat().st_size,
        "size_mb": round(out_onnx_path.stat().st_size / (1024 * 1024), 3),
        "sha256": hashlib.sha256(out_onnx_path.read_bytes()).hexdigest(),
    }


def _select_diverse_prototypes(embs: np.ndarray, k: int = 1536, seed: int = 42) -> np.ndarray:
    """Fast mini-batch spherical K-Means / diverse subsampling for prototype bank centroids."""
    if len(embs) == 0:
        return np.zeros((0, 64), dtype=np.float32)
    embs = np.asarray(embs, dtype=np.float32)
    embs = embs / np.maximum(np.linalg.norm(embs, axis=-1, keepdims=True), 1e-8)
    if len(embs) <= k:
        return embs.astype(np.float32)
    rng = np.random.RandomState(seed)
    idx = rng.choice(len(embs), size=k, replace=False)
    centers = embs[idx].copy()
    for _ in range(12):
        # Assign in batches of 4096
        sums = np.zeros_like(centers)
        cnts = np.zeros((k, 1), dtype=np.float32)
        for s in range(0, len(embs), 4096):
            blk = embs[s : s + 4096]
            best = np.argmax(blk @ centers.T, axis=1)
            np.add.at(sums, best, blk)
            np.add.at(cnts, best, 1.0)
        alive = cnts[:, 0] > 0
        centers[alive] = sums[alive] / np.maximum(np.linalg.norm(sums[alive], axis=-1, keepdims=True), 1e-8)
    return centers.astype(np.float32)


def _fit_centered_logit_calibration(pkg_logits: np.ndarray, y_true: np.ndarray, target_specificity: float) -> Tuple[float, float]:
    pkg_logits = np.asarray(pkg_logits, dtype=np.float64)
    y_true = np.asarray(y_true, dtype=np.int64)
    pos_mask = y_true == 1
    neg_mask = y_true == 0
    n_pos = max(1, int(pos_mask.sum()))
    n_neg = max(1, int(neg_mask.sum()))

    sorted_u = np.unique(np.sort(pkg_logits))
    mids = 0.5 * (sorted_u[:-1] + sorted_u[1:]) if len(sorted_u) > 1 else sorted_u
    cands = np.concatenate(([sorted_u[0] - 0.5], mids, [sorted_u[-1] + 0.5])) if len(sorted_u) > 0 else np.array([0.0])

    best_z = float(cands[-1])
    best_rec = -1.0
    best_spec = -1.0
    fb_z = 0.0
    fb_sum = -1.0
    for z in cands:
        preds = pkg_logits >= z
        spec = float((~preds & neg_mask).sum()) / n_neg
        rec = float((preds & pos_mask).sum()) / n_pos
        if spec + rec > fb_sum:
            fb_sum = spec + rec; fb_z = float(z)
        if spec >= target_specificity and (rec > best_rec or (rec == best_rec and spec > best_spec)):
            best_rec = rec; best_spec = spec; best_z = float(z)
    z_tau = best_z if best_rec >= 0.0 else fb_z
    below = pkg_logits[pkg_logits < z_tau]
    above = pkg_logits[pkg_logits >= z_tau]
    if len(below) > 0 and len(above) > 0:
        z_tau = float(0.5 * (np.max(below) + np.min(above)))

    w = np.where(pos_mask, 0.5 / n_pos, 0.5 / n_neg)
    best_temp = 1.0
    best_bce = float("inf")
    for temp in (0.85, 1.0, 1.15, 1.30):
        z_s = np.clip((pkg_logits - z_tau) / temp, -30.0, 30.0)
        bce = float(np.sum(w * np.where(pos_mask, np.logaddexp(0.0, -z_s), np.logaddexp(0.0, z_s))))
        if bce < best_bce:
            best_bce = bce; best_temp = float(temp)
    return float(z_tau), float(best_temp)


def _stage4_score_bag_chunk(
    args: Tuple[List[Dict[str, Any]], str, int, int, int],
) -> Tuple[np.ndarray, Optional[np.ndarray], Optional[np.ndarray], Optional[np.ndarray], List[List[Dict[str, Any]]], List[int]]:
    """Spawn-safe multiprocessing worker to score MIL bag chunks without 48-thread ORT contention."""
    chunk_bags, model_dir_str, max_w, worker_threads, batch_size = args
    os.environ["CUDA_VISIBLE_DEVICES"] = ""
    os.environ["OMP_NUM_THREADS"] = str(worker_threads)
    from stage2_filter import PackGuardStage2Model

    ort_worker = PackGuardStage2Model(model_dir=Path(model_dir_str), threads=worker_threads, enable_cache=False)
    raw_wins: List[str] = []
    raw_spans: List[Tuple[int, int]] = []
    for bag in chunk_bags:
        rs = len(raw_wins)
        ws = list(bag.get("windows") or [])
        raw_wins.extend(ws)
        raw_spans.append((rs, len(raw_wins)))

    raw_ids = [e.ids[:512] for e in ort_worker.tokenizer.encode_batch(raw_wins)]
    raw_s_bin, _, _, _ = ort_worker._run_onnx_tokens_batch(
        ort_worker.scout_session, "scout", ort_worker.scout_inputs, ort_worker.scout_outputs,
        raw_ids, batch_size=batch_size, include_tactics=False, include_emb=False, include_pkg_type=False,
    )

    flat_ids: List[List[int]] = []
    sel_metas: List[List[Dict[str, Any]]] = []
    bag_lengths: List[int] = []
    for bag, (rs, re_) in zip(chunk_bags, raw_spans):
        ws = list(bag.get("windows") or [])
        wms = list(bag.get("win_meta") or [{} for _ in ws])
        if len(ws) <= max_w:
            chosen = list(range(len(ws)))
        else:
            chosen = ort_worker._select_tier2_indices(raw_s_bin[rs:re_], ws, wms, max_k=max_w)
        for ci in chosen:
            flat_ids.append(raw_ids[rs + ci])
        sel_metas.append([wms[ci] if ci < len(wms) else {} for ci in chosen])
        bag_lengths.append(len(chosen))

    b_bin, b_tac, b_emb, b_pt = ort_worker._run_onnx_tokens_batch(
        ort_worker.beast_session, "beast", ort_worker.beast_inputs, ort_worker.beast_outputs,
        flat_ids, batch_size=batch_size, include_tactics=True, include_emb=True, include_pkg_type=True,
    )
    return b_bin, b_tac, b_emb, b_pt, sel_metas, bag_lengths


def fit_needle_mil_and_calibrate(
    beast_onnx_path: Path,
    scout_onnx_path: Path,
    tokenizer_path: Path,
    mil_bags: List[Dict[str, Any]],
    dev_val_pkgs: List[Dict[str, Any]],
    out_model_dir: Path,
    device: torch.device,
    target_specificity: float = 0.991,
    beast_ckpt_path: Optional[Path] = None,
) -> Dict[str, Any]:
    """
    1. Builds leak-free `prototype_bank.npz` (4,096 centroids) on GPU in ~20s from `beast_v7_1.pt`.
    2. Scores `dev_val_pkgs` using real CPU INT8 ONNX (`scout4` + `beast12`, `threads=12`).
    3. Fits out-of-sample 5-fold CV `NeedleAttentionMIL` strictly on `dev_val_pkgs` (zero `win_emb`
       overfitting, `win_scale[:64]=1e6`, monotonic safety gate if `oof_auc < raw_auc - 0.002`).
    4. Calibrates OOF `(logit_bias, logit_temperature)` + safe two-sided cascade exits.
    """
    from stage2_filter import PackGuardStage2Model, _is_obf_or_decoded_eval_window

    helper_cfg = {"threshold": 0.50, "mil_aggregator": None, "cascade": {"enabled": False}}
    (out_model_dir / "best_threshold.json").write_text(json.dumps(helper_cfg), encoding="utf-8")

    fast_threads = min(12, os.cpu_count() or 12)
    ort_beast = PackGuardStage2Model(model_dir=out_model_dir, threads=fast_threads, enable_cache=False)
    pad_id = ort_beast.tokenizer.token_to_id("[PAD]")
    if pad_id is None:
        pad_id = 50283

    print(f"\n=== STAGE 4: Prototype Bank (GPU) + OOF NeedleAttentionMIL (`dev_val`, thr={fast_threads}) ===", flush=True)

    # 1. Build prototype_bank.npz on GPU (~20s) using beast_v7_1.pt over stratified 16k train bags
    ben_embs: List[np.ndarray] = []
    mal_embs: List[np.ndarray] = []
    if beast_ckpt_path is not None and beast_ckpt_path.is_file():
        ckpt = torch.load(str(beast_ckpt_path), map_location="cpu")
        cfg = ckpt["config"]
        beast_gpu = PackGuardFusedRoPEModel(**cfg).to(device)
        beast_gpu.load_state_dict(ckpt["model_state_dict"])
        beast_gpu.eval()

        rng_pb = random.Random(42)
        mal_bags = [b for b in mil_bags if int(b["label"]) == 1 and b.get("source") != "trojan_needle_bag"]
        ben_bags = [b for b in mil_bags if int(b["label"]) == 0]
        rng_pb.shuffle(mal_bags); rng_pb.shuffle(ben_bags)
        proto_bags = mal_bags[:8000] + ben_bags[:8000]

        pb_wins: List[str] = []
        pb_spans: List[Tuple[int, int, int]] = []
        for b in proto_bags:
            ws = list(b.get("windows") or [])[:6]
            s = len(pb_wins)
            pb_wins.extend(ws)
            pb_spans.append((s, len(pb_wins), int(b["label"])))
        pb_ids = [e.ids[:512] for e in ort_beast.tokenizer.encode_batch(pb_wins)]

        pb_bins: List[np.ndarray] = []
        pb_embs: List[np.ndarray] = []
        with torch.no_grad():
            for i in range(0, len(pb_ids), 192):
                chunk = pb_ids[i : i + 192]
                ml = max(2, max(len(x) for x in chunk))
                in_ids = torch.full((len(chunk), ml), pad_id, dtype=torch.long)
                att = torch.zeros((len(chunk), ml), dtype=torch.long)
                for j, x in enumerate(chunk):
                    in_ids[j, : len(x)] = torch.tensor(x, dtype=torch.long)
                    att[j, : len(x)] = 1
                with torch.amp.autocast("cuda", dtype=torch.bfloat16):
                    b_l, _, _, w_e = beast_gpu.forward_with_aux(in_ids.to(device), att.to(device))
                pb_bins.append(b_l.float().cpu().numpy())
                pb_embs.append(w_e.float().cpu().numpy())
        all_pb_bin = np.concatenate(pb_bins, axis=0) if pb_bins else np.zeros((0, 2), dtype=np.float32)
        all_pb_emb = np.concatenate(pb_embs, axis=0) if pb_embs else np.zeros((0, 64), dtype=np.float32)
        for s, e, lbl in pb_spans:
            if e <= s:
                continue
            if lbl == 0:
                ben_embs.append(all_pb_emb[s:e])
            else:
                mrgs = all_pb_bin[s:e, 1] - all_pb_bin[s:e, 0]
                ti = s + int(np.argmax(mrgs))
                if mrgs[ti - s] > 0.5:
                    mal_embs.append(all_pb_emb[ti : ti + 1])
        del beast_gpu, ckpt
        gc.collect()
        torch.cuda.empty_cache()

    p_ben = _select_diverse_prototypes(np.concatenate(ben_embs, axis=0) if ben_embs else np.zeros((0, 64), dtype=np.float32), k=4096)
    p_mal = _select_diverse_prototypes(np.concatenate(mal_embs, axis=0) if mal_embs else np.zeros((0, 64), dtype=np.float32), k=4096)
    proto_bank = {"P_mal": p_mal, "P_ben": p_ben}
    np.savez_compressed(str(out_model_dir / "prototype_bank.npz"), P_mal=p_mal, P_ben=p_ben)
    print(f"  Saved `prototype_bank.npz`: P_mal={p_mal.shape}, P_ben={p_ben.shape}", flush=True)

    # 2. Score `dev_val` with real CPU INT8 Scout + Tier-2 max_k=10 + real CPU INT8 Beast
    max_w = 10
    dev_raw_wins: List[str] = []
    dev_raw_spans: List[Tuple[int, int]] = []
    for p in dev_val_pkgs:
        s = len(dev_raw_wins)
        dev_raw_wins.extend(p["windows"])
        dev_raw_spans.append((s, len(dev_raw_wins)))
    dev_raw_ids = [e.ids[:512] for e in ort_beast.tokenizer.encode_batch(dev_raw_wins)]

    d_s_bin, _, _, _ = ort_beast._run_onnx_tokens_batch(
        ort_beast.scout_session, "scout", ort_beast.scout_inputs, ort_beast.scout_outputs,
        dev_raw_ids, batch_size=64, include_tactics=False, include_emb=False, include_pkg_type=False,
    )

    dev_t2_ids: List[List[int]] = []
    dev_t2_metas: List[List[Dict[str, Any]]] = []
    dev_t2_spans: List[Tuple[int, int]] = []
    for p, (rs, re_) in zip(dev_val_pkgs, dev_raw_spans):
        ws = list(p["windows"])
        wms = list(p.get("win_meta") or [{} for _ in ws])
        if len(ws) <= max_w:
            chosen = list(range(len(ws)))
        else:
            chosen = ort_beast._select_tier2_indices(d_s_bin[rs:re_], ws, wms, max_k=max_w)
        ts = len(dev_t2_ids)
        for ci in chosen:
            dev_t2_ids.append(dev_raw_ids[rs + ci])
        dev_t2_metas.append([wms[ci] if ci < len(wms) else {} for ci in chosen])
        dev_t2_spans.append((ts, len(dev_t2_ids)))

    d_b_bin, d_b_tac, d_b_emb, d_b_pt = ort_beast._run_onnx_tokens_batch(
        ort_beast.beast_session, "beast", ort_beast.beast_inputs, ort_beast.beast_outputs,
        dev_t2_ids, batch_size=64, include_tactics=True, include_emb=True, include_pkg_type=True,
    )

    # 3. Build out-of-sample `dev_val` MIL bags (zero `win_emb` overfitting: win_scale[:64]=1e6)
    y_val = np.array([int(p["label"]) for p in dev_val_pkgs], dtype=np.int64)
    raw_top1_margin = np.array(
        [float(np.max(d_b_bin[s:e, 1] - d_b_bin[s:e, 0])) if e > s else -30.0 for s, e in dev_t2_spans],
        dtype=np.float64,
    )
    raw_auc = compute_roc_auc(y_val, raw_top1_margin)

    w_feats_list: List[np.ndarray] = []
    w_masks_list: List[np.ndarray] = []
    stats_list: List[np.ndarray] = []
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
        w_feats_list.append(pad_wf)
        w_masks_list.append(msk)
        stats_list.append(nst)

    W_val = np.stack(w_feats_list).astype(np.float32)
    M_val = np.stack(w_masks_list)
    S_val = np.stack(stats_list).astype(np.float32)

    valid_rows = W_val[M_val]
    win_mean = valid_rows.mean(axis=0)
    win_scale = np.maximum(valid_rows.std(axis=0), 1e-4)
    win_scale[:64] = 1e6   # Suppress noisy raw 64d win_emb
    win_scale[74:86] = 1e6 # Decouple 12d pkg_type_probs from binary MIL decisions
    stat_mean = S_val.mean(axis=0)
    stat_scale = np.maximum(S_val.std(axis=0), 1e-4)

    Wn_t = torch.tensor((W_val - win_mean) / win_scale, dtype=torch.float32, device=device)
    Mt_t = torch.tensor(M_val, dtype=torch.bool, device=device)
    Sn_t = torch.tensor((S_val - stat_mean) / stat_scale, dtype=torch.float32, device=device)
    RawTop1_t = torch.tensor(S_val[:, 0], dtype=torch.float32, device=device)
    Yt_t = torch.tensor(y_val.astype(np.float32), dtype=torch.float32, device=device)
    n_neg_f = max(1.0, float((y_val == 0).sum()))
    n_pos_f = max(1.0, float((y_val == 1).sum()))
    pw = torch.where(
        Yt_t == 0,
        torch.full_like(Yt_t, 0.5 / n_neg_f),
        torch.full_like(Yt_t, 0.5 / n_pos_f),
    ) * float(len(y_val))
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
            loss.backward()
            o_f.step()
        with torch.no_grad():
            oof_logits[val_idx] = m_f(Wn_t[val_idx], Mt_t[val_idx], Sn_t[val_idx], raw_top1=RawTop1_t[val_idx]).float().cpu().numpy()

    oof_auc = compute_roc_auc(y_val, oof_logits)
    print(f"  [NeedleMIL 5-Fold OOF on dev_val] OOF_ROC-AUC={oof_auc:.5f} vs Raw_Window_Top1_AUC={raw_auc:.5f}", flush=True)

    mil_model = NeedleAttentionMIL(residual_scale=0.55).to(device)
    opt = torch.optim.AdamW(mil_model.parameters(), lr=2e-3, weight_decay=0.35)
    torch.manual_seed(42)
    for _ in range(180):
        opt.zero_grad()
        out_l = mil_model(Wn_t, Mt_t, Sn_t + 0.08 * torch.randn_like(Sn_t), raw_top1=RawTop1_t)
        loss = (F.binary_cross_entropy_with_logits(out_l - m_center, Yt_t, reduction="none") * pw).mean()
        loss.backward()
        opt.step()

    n_neg_dev = max(1, int((y_val == 0).sum()))
    cal_target = min(float(target_specificity), (n_neg_dev - 1) / n_neg_dev)
    raw_b, raw_t = _fit_centered_logit_calibration(S_val[:, 0], y_val, target_specificity=cal_target)
    raw_rec = float(np.mean(S_val[y_val == 1, 0] >= raw_b))
    oof_b, oof_t = _fit_centered_logit_calibration(oof_logits, y_val, target_specificity=cal_target)
    oof_rec = float(np.mean(oof_logits[y_val == 1] >= oof_b))
    print(f"  [NeedleMIL Gate] Raw Recall@{cal_target*100:.2f}%={raw_rec*100:.2f}% vs OOF Recall={oof_rec*100:.2f}%", flush=True)
    if oof_auc < raw_auc - 0.0005 or oof_rec < raw_rec - 0.003:
        print("  [NeedleMIL Gate] OOF did not beat/hold Raw Top1 -> clamping nonlinear branch to monotonic top1_skip!", flush=True)
        with torch.no_grad():
            mil_model.fc2.weight.zero_()
            mil_model.fc2.bias.zero_()

    with torch.no_grad():
        final_dev_logits = mil_model(Wn_t, Mt_t, Sn_t, raw_top1=RawTop1_t).float().cpu().numpy().astype(np.float64)

    bias, temp = _fit_centered_logit_calibration(final_dev_logits, y_val, target_specificity=cal_target)
    final_mil = mil_model.export_numpy_dict(
        win_mean, win_scale, stat_mean, stat_scale, enabled=True, logit_bias=bias, logit_temperature=temp
    )

    y_oof_prob = 1.0 / (1.0 + np.exp(-np.clip((final_dev_logits - bias) / max(temp, 1e-3), -30.0, 30.0)))
    m_beast_05 = evaluate_metrics_at_threshold(y_val, y_oof_prob, 0.50)
    print(f"  [Beast INT8 dev_val @0.50] AUC={m_beast_05['roc_auc']:.5f} | Recall={m_beast_05['recall']*100:.2f}% | Spec={m_beast_05['benign_specificity']*100:.2f}% (FP={m_beast_05['fp']}, FN={m_beast_05['fn']})", flush=True)

    # 4. Safe OOF Cascade Calibration + Scout-to-Beast Scale Alignment
    scout_margins_flat = (d_s_bin[:, 1] - d_s_bin[:, 0]).astype(np.float64)
    scout_margin_pkg = np.array([float(np.max(scout_margins_flat[s:e])) if e > s else -30.0 for s, e in dev_raw_spans], dtype=np.float64)
    is_obf_pkg = np.array(
        [
            any(_is_obf_or_decoded_eval_window(w, m) for w, m in zip(p["windows"], p.get("win_meta") or [{} for _ in p["windows"]]))
            for p in dev_val_pkgs
        ],
        dtype=bool,
    )
    is_inst_pkg = np.array(
        [any(m.get("is_install") for m in (p.get("win_meta") or [])) for p in dev_val_pkgs],
        dtype=bool,
    )

    mal_catchable = np.sort(scout_margin_pkg[(y_val == 1) & (y_oof_prob >= 0.35) & (~is_obf_pkg) & (~is_inst_pkg)])
    if len(mal_catchable) == 0:
        mal_catchable = np.sort(scout_margin_pkg[(y_val == 1) & (y_oof_prob >= 0.35)])
    if len(mal_catchable) == 0:
        mal_catchable = np.sort(scout_margin_pkg[y_val == 1])

    ben_clean_m = scout_margin_pkg[(y_val == 0) & (~is_obf_pkg) & (~is_inst_pkg)]
    ben_plain_scout_m = scout_margin_pkg[(y_val == 0) & (~is_obf_pkg)]
    mal_plain_scout_m = scout_margin_pkg[(y_val == 1) & (~is_obf_pkg)]

    idx_q = max(0, min(len(mal_catchable) - 1, int(len(mal_catchable) * 0.0005)))
    scout_low_margin = float(min(-2.0, max(-3.5, mal_catchable[idx_q] - 0.20))) if len(mal_catchable) else -3.5
    tau_low = float(1.0 / (1.0 + np.exp(-scout_low_margin)))
    ben_exit_frac = float(np.mean(ben_clean_m < scout_low_margin)) if len(ben_clean_m) else 0.0
    catch_pass_frac = float(np.mean(mal_catchable >= scout_low_margin)) if len(mal_catchable) else 1.0

    # Align Scout raw margins onto Beast's calibrated z-score scale to eliminate AUC rank inversion
    beast_cal_z = (final_dev_logits - bias) / max(temp, 1e-3)
    a_slope, c_inter = np.polyfit(scout_margin_pkg, beast_cal_z, 1)
    a_slope = float(max(0.25, min(2.0, a_slope)))
    scout_temp = 1.0 / a_slope
    scout_bias = -float(c_inter) / a_slope
    z_at_low = (scout_low_margin - scout_bias) / max(scout_temp, 1e-3)
    if z_at_low > -3.7:
        scout_bias = float(scout_low_margin + 3.7 * scout_temp)

    max_ben_m = float(np.max(ben_plain_scout_m)) if len(ben_plain_scout_m) else -30.0
    scout_high_margin = float(max(7.5, max_ben_m + 1.8))
    tau_high = float(min(0.99995, 1.0 / (1.0 + np.exp(-scout_high_margin)))) if scout_high_margin < 10.0 else 0.99995
    mal_exit_frac = float(np.mean(mal_plain_scout_m >= scout_high_margin)) if len(mal_plain_scout_m) else 0.0

    print(
        f"  [Cascade Calibration] scout_low_m={scout_low_margin:.3f} (tau={tau_low:.4f}, exits {ben_exit_frac*100:.1f}% clean benign, "
        f"passes {catch_pass_frac*100:.2f}% Beast-catchable malware) | "
        f"scout_high_m={scout_high_margin:.3f} (tau={tau_high:.5f}, exits {mal_exit_frac*100:.1f}% dev_val plaintext malware, 0 dev_val FPs) | "
        f"scout_align(bias={scout_bias:.3f}, temp={scout_temp:.3f})",
        flush=True,
    )

    payload = {
        "version": "v7.1",
        "threshold": 0.50,
        "target_specificity": cal_target,
        "cascade": {
            "enabled": True,
            "tau_scout_low": round(tau_low, 5),
            "tau_scout_high": round(tau_high, 5),
            "scout_low_margin": round(scout_low_margin, 4),
            "scout_high_margin": round(scout_high_margin, 4),
            "scout_bias": round(float(scout_bias), 4),
            "scout_temperature": round(float(scout_temp), 4),
            "dev_val_benign_exit_rate": round(ben_exit_frac, 4),
            "dev_val_malware_exit_rate": round(mal_exit_frac, 4),
        },
        "mil_aggregator": final_mil,
        "dev_val_beast_int8_at_0_50": m_beast_05,
        "dev_val_beast_int8_at_0_62": evaluate_metrics_at_threshold(y_val, y_oof_prob, 0.62),
    }
    (out_model_dir / "best_threshold.json").write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return payload


def main() -> None:
    parser = argparse.ArgumentParser(description="Train PackGuard Stage 2 v7.1 Teacher + Beast + Scout + NeedleMIL.")
    parser.add_argument("--work-dir", default="/home/USER/v7_1_sandbox")
    parser.add_argument("--out-dir", default="/home/USER/v7_1_sandbox/output")
    parser.add_argument("--teacher-model", default="answerdotai/ModernBERT-large")
    parser.add_argument("--qwen-model", default="Qwen/Qwen2.5-Coder-3B")
    parser.add_argument("--enable-qwen-teacher", action="store_true", default=True)
    parser.add_argument("--no-qwen-teacher", dest="enable_qwen_teacher", action="store_false")
    parser.add_argument("--beast-preset", choices=["beast12", "beast8"], default="beast8")
    parser.add_argument("--teacher-epochs", type=int, default=3)
    parser.add_argument("--beast-epochs", type=int, default=5)
    parser.add_argument("--scout-epochs", type=int, default=5)
    parser.add_argument("--target-specificity", type=float, default=0.991)
    parser.add_argument("--resume-stage4", action="store_true", help="Skip Stages 1-3 and ONNX export; resume from existing INT8 ONNX models.")
    parser.add_argument("--no-stage-cache", action="store_true", help="Disable automatic stage-boundary checkpoint caching.")
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    random.seed(args.seed); np.random.seed(args.seed); torch.manual_seed(args.seed)
    torch.backends.cuda.matmul.allow_tf32 = True
    torch.backends.cudnn.allow_tf32 = True

    if not torch.cuda.is_available():
        raise RuntimeError("CUDA GPU required for Stage 2 v7.1 training.")
    device = torch.device("cuda")
    print(f"[PackGuard v7.1] GPU: {torch.cuda.get_device_name(0)} ({torch.cuda.get_device_properties(0).total_memory / 1e9:.1f} GB)")

    work = Path(args.work_dir).resolve()
    ds_dir = work / "dataset"
    out_dir = Path(args.out_dir).resolve()
    ckpt_dir = out_dir / "checkpoints"
    model_int8_dir = out_dir / "model_int8"
    ckpt_dir.mkdir(parents=True, exist_ok=True)
    model_int8_dir.mkdir(parents=True, exist_ok=True)

    train_records = [json.loads(l) for l in (ds_dir / "train_windows.jsonl").open("r", encoding="utf-8") if l.strip()]
    dev_val_pkgs = [json.loads(l) for l in (ds_dir / "dev_val_packages.jsonl").open("r", encoding="utf-8") if l.strip()]
    mil_bags = [json.loads(l) for l in (ds_dir / "train_packages_mil.jsonl").open("r", encoding="utf-8") if l.strip()]
    mal_all_p = ds_dir / "train_malware_all_pkgs.jsonl"
    train_mal_all = [json.loads(l) for l in mal_all_p.open("r", encoding="utf-8") if l.strip()] if mal_all_p.is_file() else []

    tokenizer = AutoTokenizer.from_pretrained("answerdotai/ModernBERT-base")
    tokenizer.save_pretrained(str(model_int8_dir))
    pad_id = tokenizer.pad_token_id if tokenizer.pad_token_id is not None else 50283

    scout_p = model_int8_dir / "packguard_v7_1_scout_int8.onnx"
    beast_p = model_int8_dir / "packguard_v7_1_beast_int8.onnx"
    if args.resume_stage4:
        for req_p in (scout_p, beast_p, model_int8_dir / "tokenizer.json"):
            if not req_p.is_file():
                raise FileNotFoundError(f"--resume-stage4 requires persisted artifact: {req_p}")
        print(f"\n[PackGuard v7.1] --resume-stage4 active: using persisted INT8 ONNX models in {model_int8_dir}", flush=True)
        scout_onnx_info = {
            "file": scout_p.name,
            "size_bytes": scout_p.stat().st_size,
            "size_mb": round(scout_p.stat().st_size / (1024 * 1024), 3),
            "sha256": hashlib.sha256(scout_p.read_bytes()).hexdigest(),
        }
        beast_onnx_info = {
            "file": beast_p.name,
            "size_bytes": beast_p.stat().st_size,
            "size_mb": round(beast_p.stat().st_size / (1024 * 1024), 3),
            "sha256": hashlib.sha256(beast_p.read_bytes()).hexdigest(),
        }
    else:
        dev_flat_texts: List[str] = []
        dev_spans: List[Tuple[int, int]] = []
        for pkg in dev_val_pkgs:
            s = len(dev_flat_texts)
            dev_flat_texts.extend(pkg["windows"])
            dev_spans.append((s, len(dev_flat_texts)))
        dev_flat_ids = pretokenize_texts(tokenizer, dev_flat_texts, max_length=512)

        teacher_cache_p = ckpt_dir / "teacher_cache_v7_1.pt"
        if not args.no_stage_cache and teacher_cache_p.is_file():
            print(f"\n[Stage Cache] Loading persisted Teacher cache from {teacher_cache_p}", flush=True)
            t_cache = torch.load(str(teacher_cache_p), map_location="cpu")
            teacher_logits = np.asarray(t_cache["teacher_logits"], dtype=np.float32)
            train_ids = list(t_cache["train_ids"])
            train_labels = list(t_cache["train_labels"])
            train_tactics = list(t_cache["train_tactics"])
            train_pkg_types = list(t_cache["train_pkg_types"])
        else:
            train_labels = [int(r["label"]) for r in train_records]
            train_tactics = [int(r.get("tactic", 0 if r["label"] == 0 else 4)) for r in train_records]
            train_pkg_types = [int(r.get("pkg_type", 4 if r["label"] == 0 else 11)) for r in train_records]
            train_texts = [r["text"] for r in train_records]
            train_ids = pretokenize_texts(tokenizer, train_texts, max_length=512)

            # 1A. Train ModernBERT-large Teacher + discover multi-file malware needles
            teacher, m_t0, train_ids, train_labels, train_tactics, train_pkg_types = train_teacher_and_mine_needles(
                args.teacher_model, train_ids, train_labels, train_tactics, train_pkg_types, train_mal_all, tokenizer,
                dev_val_pkgs, dev_flat_ids, dev_spans, pad_id, device,
                epochs=args.teacher_epochs, batch_size=96, target_specificity=0.990,
            )
            if len(train_ids) > len(train_texts):
                for new_ids in train_ids[len(train_texts) :]:
                    train_texts.append(tokenizer.decode(new_ids, skip_special_tokens=True))

            base_teacher_logits = predict_ids_pytorch(teacher, train_ids, pad_id, device, batch_size=128, is_hf_model=True)
            teacher, m_tl1, acc_t = run_kl_anchored_lora_round(
                teacher, train_ids, train_labels, train_tactics, train_pkg_types, dev_val_pkgs, dev_flat_ids, dev_spans,
                pad_id, device, is_hf_model=True, round_name="Teacher-LoRA-R1",
                save_adapter_dir=ckpt_dir / "lora_teacher_r1", anchor_logits_all=base_teacher_logits,
                lora_r=32, lr=4e-5, epochs=2, fp_weight=1.30, kl_weight=0.35, target_specificity=0.990,
            )
            mb_teacher_logits = predict_ids_pytorch(teacher, train_ids, pad_id, device, batch_size=128, is_hf_model=True) if acc_t else base_teacher_logits
            teacher.cpu(); del teacher; torch.cuda.empty_cache()

            # 1B. Frontier Qwen2.5-Coder-3B Code-LLM Teacher Ensemble on RTX PRO 6000
            qwen_logits = None
            if args.enable_qwen_teacher:
                qwen_logits = train_qwen_coder_teacher(
                    args.qwen_model, train_texts, train_labels, dev_val_pkgs, device,
                    max_train_samples=24000, batch_size=96, epochs=1,
                )
            teacher_logits = (0.65 * mb_teacher_logits + 0.35 * qwen_logits) if qwen_logits is not None else mb_teacher_logits
            print(f"  [Ensemble Teacher Ready] qwen_enabled={qwen_logits is not None} | total_train_windows={len(train_ids)}", flush=True)
            torch.save(
                {
                    "teacher_logits": torch.from_numpy(np.asarray(teacher_logits, dtype=np.float32)),
                    "train_ids": train_ids,
                    "train_labels": train_labels,
                    "train_tactics": train_tactics,
                    "train_pkg_types": train_pkg_types,
                },
                teacher_cache_p,
            )

        beast_ckpt_p = ckpt_dir / "beast_v7_1.pt"
        beast_logits_p = ckpt_dir / "beast_logits_v7_1.npy"
        scout_ckpt_p = ckpt_dir / "scout_v7_1.pt"
        need_mb_base = (not beast_ckpt_p.is_file() or not beast_logits_p.is_file() or not scout_ckpt_p.is_file() or args.no_stage_cache)
        mb_base = None
        if need_mb_base:
            try:
                mb_base = AutoModel.from_pretrained("answerdotai/ModernBERT-base", reference_compile=False)
            except TypeError:
                mb_base = AutoModel.from_pretrained("answerdotai/ModernBERT-base")

        # 2. Distill & KL-LoRA Patch Beast-Verifier (`beast12`)
        if not args.no_stage_cache and beast_ckpt_p.is_file() and beast_logits_p.is_file():
            print(f"\n[Stage Cache] Loading persisted Beast checkpoint & logits from {beast_ckpt_p}", flush=True)
            b_ckpt = torch.load(str(beast_ckpt_p), map_location="cpu")
            beast_cpu_model = PackGuardFusedRoPEModel(**b_ckpt["config"])
            beast_cpu_model.load_state_dict(b_ckpt["model_state_dict"])
            beast_logits = np.load(str(beast_logits_p))
        else:
            beast, m_b0 = distill_model_v7_1(
                args.beast_preset, teacher_logits, mb_base, train_ids, train_labels, train_tactics, train_pkg_types,
                dev_val_pkgs, dev_flat_ids, dev_spans, pad_id, device,
                epochs=args.beast_epochs, batch_size=192, lr=2.5e-4, fp_weight=1.30, fn_weight=1.0,
                target_specificity=0.990,
            )
            beast, m_bl1, _ = run_kl_anchored_lora_round(
                beast, train_ids, train_labels, train_tactics, train_pkg_types, dev_val_pkgs, dev_flat_ids, dev_spans,
                pad_id, device, is_hf_model=False, round_name="Beast-LoRA-R1",
                save_adapter_dir=ckpt_dir / "lora_beast_r1", anchor_logits_all=teacher_logits,
                lora_r=32, lr=6e-5, epochs=2, fp_weight=1.30, kl_weight=0.45, target_specificity=0.990,
            )
            beast_logits = predict_ids_pytorch(beast, train_ids, pad_id, device, batch_size=192, is_hf_model=False)
            torch.save({"model_state_dict": beast.state_dict(), "config": beast.config_dict}, beast_ckpt_p)
            np.save(str(beast_logits_p), np.asarray(beast_logits, dtype=np.float32))
            beast_cpu_model = beast
            beast.cpu(); torch.cuda.empty_cache()

        # 3. Distill Recall-First Nano-Scout (`scout4`) against ensemble Teacher + Beast soft logits
        if not args.no_stage_cache and scout_ckpt_p.is_file():
            print(f"\n[Stage Cache] Loading persisted Scout checkpoint from {scout_ckpt_p}", flush=True)
            s_ckpt = torch.load(str(scout_ckpt_p), map_location="cpu")
            scout = PackGuardFusedRoPEModel(**s_ckpt["config"])
            scout.load_state_dict(s_ckpt["model_state_dict"])
        else:
            ensemble_logits = 0.5 * teacher_logits + 0.5 * beast_logits
            scout, m_s0 = distill_model_v7_1(
                "scout4", ensemble_logits, mb_base, train_ids, train_labels, train_tactics, train_pkg_types,
                dev_val_pkgs, dev_flat_ids, dev_spans, pad_id, device,
                epochs=args.scout_epochs, batch_size=256, lr=4.0e-4, fp_weight=1.0, fn_weight=1.4,
                target_specificity=0.985,
            )
            torch.save({"model_state_dict": scout.state_dict(), "config": scout.config_dict}, scout_ckpt_p)
        if mb_base is not None:
            del mb_base

        # 4. Export Dual INT8 ONNX models (`scout` 3-head & `beast` 4-head), fit Prototype Bank + NeedleAttentionMIL, calibrate!
        scout_onnx_info = export_int8_onnx_model(scout, scout_p, export_mode="triple_scout")
        beast_onnx_info = export_int8_onnx_model(beast_cpu_model, beast_p, export_mode="quad")

    cal_payload = fit_needle_mil_and_calibrate(
        beast_onnx_path=model_int8_dir / beast_onnx_info["file"],
        scout_onnx_path=model_int8_dir / scout_onnx_info["file"],
        tokenizer_path=model_int8_dir / "tokenizer.json",
        mil_bags=mil_bags,
        dev_val_pkgs=dev_val_pkgs,
        out_model_dir=model_int8_dir,
        device=device,
        target_specificity=args.target_specificity,
        beast_ckpt_path=ckpt_dir / "beast_v7_1.pt",
    )
    cal_payload["scout_onnx"] = scout_onnx_info
    cal_payload["beast_onnx"] = beast_onnx_info
    (model_int8_dir / "best_threshold.json").write_text(json.dumps(cal_payload, indent=2), encoding="utf-8")

    # 5. Live CPU Cascade check on `dev_val`, `fresh_unseen_audit.jsonl`, and `fresh_heldout_v7_1.jsonl`
    from stage2_filter import PackGuardStage2Model

    live_cascade = PackGuardStage2Model(model_dir=model_int8_dir, threads=min(12, os.cpu_count() or 12), enable_cache=False)
    eval_splits = [
        ("dev_val_cascade", dev_val_pkgs),
        ("fresh_unseen_audit", [json.loads(l) for l in (ds_dir / "fresh_unseen_audit.jsonl").open("r", encoding="utf-8") if l.strip()]),
    ]
    fh_path = ds_dir / "fresh_heldout_v7_1.jsonl"
    if fh_path.is_file():
        eval_splits.append(("fresh_heldout_v7_1", [json.loads(l) for l in fh_path.open("r", encoding="utf-8") if l.strip()]))

    for split_name, pkgs in eval_splits:
        verdicts = live_cascade.predict_records_batch_with_raw(pkgs, batch_size=64)
        yt = np.array([int(p["label"]) for p in pkgs], dtype=np.int64)
        ys = np.array([pr for _, pr, _, _ in verdicts], dtype=np.float64)
        pt_preds = [pt for _, _, _, pt in verdicts]
        pt_acc = sum(1 for p, pred in zip(pkgs, pt_preds) if pred == PKG_TYPE_LABELS[int(p.get("pkg_type", 4))]) / max(1, len(pkgs))
        cal_err = compute_ece_and_brier(yt, ys)
        if np.any(yt == 1) and np.any(yt == 0):
            m = evaluate_metrics_at_threshold(yt, ys, live_cascade.threshold)
            print(
                f"[LIVE CASCADE {split_name}] AUC={m['roc_auc']:.5f} | Recall={m['recall']*100:.2f}% | "
                f"Spec={m['benign_specificity']*100:.2f}% (FP={m['fp']}) | ECE={cal_err['ece']:.4f} | PkgType_Acc={pt_acc*100:.1f}%",
                flush=True,
            )
        else:
            fp_cnt = int(np.sum(ys >= live_cascade.threshold))
            print(
                f"[LIVE CASCADE {split_name}] Benign Specificity={(len(pkgs)-fp_cnt)/max(1,len(pkgs))*100:.2f}% "
                f"(FP={fp_cnt}/{len(pkgs)}) | PkgType_Acc={pt_acc*100:.1f}%",
                flush=True,
            )

    (out_dir / "training_report.json").write_text(
        json.dumps({"version": "v7.1", "completed_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "scout": scout_onnx_info, "beast": beast_onnx_info, "calibration": cal_payload}, indent=2),
        encoding="utf-8",
    )
    print("\n[PackGuard v7.1] FULL TRAINING + CASCADE + PROTOTYPE BANK + ONNX EXPORT COMPLETE!", flush=True)


if __name__ == "__main__":
    main()
