#!/usr/bin/env python3
"""
PackGuard Stage 2 v8 — Stage 1: Frontier Two-Teacher Ensemble on RTX PRO 6000 (96 GB).

Trains:
  1. Teacher 1 (`answerdotai/ModernBERT-large`, 395M) — full bf16 fine-tune + consistency loss
  2. Teacher 2 (`Qwen/Qwen2.5-Coder-1.5B`) — bf16 SDPA + LoRA (r=32, alpha=64) + masked mean pool
Then optimizes ensemble weights on `dev_val_v8` and caches soft teacher logits for all training windows.
"""

import argparse
import gc
import json
import math
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

os.environ.setdefault("TOKENIZERS_PARALLELISM", "true")

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F
from torch.utils.data import DataLoader, Dataset, Sampler
from transformers import (
    AutoModel,
    AutoModelForSequenceClassification,
    AutoTokenizer,
    get_cosine_schedule_with_warmup,
)

V8_DIR = Path(__file__).resolve().parent
if str(V8_DIR) not in sys.path:
    sys.path.insert(0, str(V8_DIR))

from metrics_v8 import compute_roc_auc, evaluate_metrics_at_threshold


def _log_gpu(tag: str) -> None:
    if not torch.cuda.is_available():
        return
    alloc_gb = torch.cuda.memory_allocated() / 1e9
    peak_gb = torch.cuda.max_memory_allocated() / 1e9
    try:
        smi = subprocess.check_output(
            ["nvidia-smi", "--query-gpu=name,utilization.gpu,memory.used,memory.total", "--format=csv,noheader"],
            text=True,
            timeout=5,
        ).strip()
    except Exception:
        smi = "nvidia-smi unavailable"
    print(f"  [GPU {tag}] {smi} | alloc={alloc_gb:.2f}GB peak={peak_gb:.2f}GB", flush=True)


def _logits_to_pos_probs(logits: np.ndarray) -> np.ndarray:
    shifted = logits - np.max(logits, axis=-1, keepdims=True)
    exps = np.exp(shifted)
    return (exps[:, 1] / np.maximum(np.sum(exps, axis=-1), 1e-12)).astype(np.float64)


def _asymmetric_focal_ce(
    logits: torch.Tensor,
    labels: torch.Tensor,
    weights: torch.Tensor,
    fp_weight: float = 1.35,
    fn_weight: float = 1.0,
    gamma: float = 1.25,
) -> torch.Tensor:
    ce = F.cross_entropy(logits, labels, reduction="none")
    pt = torch.exp(-ce)
    focal = ((1.0 - pt) ** gamma) * ce
    cw = torch.where(labels == 0, torch.full_like(focal, fp_weight), torch.full_like(focal, fn_weight))
    return (focal * cw * weights).mean()


def _js_divergence(logits_a: torch.Tensor, logits_b: torch.Tensor) -> torch.Tensor:
    pa = F.softmax(logits_a.float(), dim=-1)
    pb = F.softmax(logits_b.float(), dim=-1)
    m = (0.5 * (pa + pb)).clamp(min=1e-7)
    kl_a = torch.sum(pa * (torch.log(pa.clamp(min=1e-7)) - torch.log(m)), dim=-1)
    kl_b = torch.sum(pb * (torch.log(pb.clamp(min=1e-7)) - torch.log(m)), dim=-1)
    return (0.5 * (kl_a + kl_b)).mean()


class PairedWindowDataset(Dataset):
    def __init__(self, ids: List[List[int]], labels: List[int], weights: List[float], pair_map: Dict[int, int]):
        self.ids = ids
        self.labels = labels
        self.weights = weights
        self.pair_map = pair_map

    def __len__(self) -> int:
        return len(self.ids)

    def __getitem__(self, idx: int) -> Dict[str, Any]:
        p_idx = self.pair_map.get(idx)
        return {
            "ids": self.ids[idx],
            "label": self.labels[idx],
            "weight": self.weights[idx],
            "pair_ids": self.ids[p_idx] if p_idx is not None else None,
        }


def _make_collate(pad_id: int):
    def _collate(batch: List[Dict[str, Any]]) -> Dict[str, Any]:
        max_l = max(2, max(len(x["ids"]) for x in batch))
        bsz = len(batch)
        in_ids = torch.full((bsz, max_l), pad_id, dtype=torch.long)
        att = torch.zeros((bsz, max_l), dtype=torch.long)
        for i, x in enumerate(batch):
            seq = x["ids"][:max_l]
            in_ids[i, : len(seq)] = torch.tensor(seq, dtype=torch.long)
            att[i, : len(seq)] = 1

        pair_pos = [i for i, x in enumerate(batch) if x["pair_ids"] is not None]
        if pair_pos:
            max_lp = max(2, max(len(batch[i]["pair_ids"]) for i in pair_pos))
            p_ids = torch.full((len(pair_pos), max_lp), pad_id, dtype=torch.long)
            p_att = torch.zeros((len(pair_pos), max_lp), dtype=torch.long)
            for row, bi in enumerate(pair_pos):
                seq = batch[bi]["pair_ids"][:max_lp]
                p_ids[row, : len(seq)] = torch.tensor(seq, dtype=torch.long)
                p_att[row, : len(seq)] = 1
        else:
            p_ids, p_att = None, None

        return {
            "input_ids": in_ids,
            "attention_mask": att,
            "labels": torch.tensor([x["label"] for x in batch], dtype=torch.long),
            "weights": torch.tensor([x["weight"] for x in batch], dtype=torch.float32),
            "pair_pos": torch.tensor(pair_pos, dtype=torch.long) if pair_pos else None,
            "pair_ids": p_ids,
            "pair_att": p_att,
        }

    return _collate


class LengthBucketBatchSampler(Sampler[List[int]]):
    def __init__(self, lengths: List[int], batch_size: int, seed: int = 42):
        self.lengths = lengths
        self.batch_size = batch_size
        self.seed = seed
        self.epoch = 0

    def set_epoch(self, epoch: int) -> None:
        self.epoch = epoch

    def __iter__(self):
        rng = np.random.default_rng(self.seed + self.epoch)
        n = len(self.lengths)
        perm = rng.permutation(n)
        mega = max(self.batch_size, 50 * self.batch_size)
        batches: List[List[int]] = []
        for s in range(0, n, mega):
            chunk = perm[s : s + mega].tolist()
            chunk.sort(key=lambda idx: self.lengths[idx])
            for b in range(0, len(chunk), self.batch_size):
                batches.append(chunk[b : b + self.batch_size])
        order = rng.permutation(len(batches))
        for bi in order:
            yield batches[int(bi)]

    def __len__(self) -> int:
        return (len(self.lengths) + self.batch_size - 1) // self.batch_size


class QwenSeqClassifier(nn.Module):
    def __init__(self, base_model: nn.Module, hidden_size: int):
        super().__init__()
        self.base = base_model
        self.head = nn.Linear(hidden_size, 2)

    def forward(self, input_ids: torch.Tensor, attention_mask: torch.Tensor) -> torch.Tensor:
        out = self.base(input_ids=input_ids, attention_mask=attention_mask, use_cache=False, return_dict=True)
        h = out.last_hidden_state.float()
        mask = attention_mask.unsqueeze(-1).float()
        pooled = (h * mask).sum(dim=1) / mask.sum(dim=1).clamp(min=1.0)
        return self.head(pooled.to(dtype=self.head.weight.dtype))


@torch.no_grad()
def _predict_logits_batched(
    forward_fn,
    ids_list: List[List[int]],
    pad_id: int,
    device: torch.device,
    batch_size: int = 96,
) -> np.ndarray:
    n = len(ids_list)
    if n == 0:
        return np.zeros((0, 2), dtype=np.float32)
    out = np.empty((n, 2), dtype=np.float32)
    order = sorted(range(n), key=lambda i: len(ids_list[i]))
    for start in range(0, n, batch_size):
        b_idx = order[start : start + batch_size]
        max_l = max(2, max(len(ids_list[i]) for i in b_idx))
        in_ids = torch.full((len(b_idx), max_l), pad_id, dtype=torch.long, device=device)
        att = torch.zeros((len(b_idx), max_l), dtype=torch.long, device=device)
        for row, orig_i in enumerate(b_idx):
            seq = ids_list[orig_i][:max_l]
            in_ids[row, : len(seq)] = torch.tensor(seq, dtype=torch.long, device=device)
            att[row, : len(seq)] = 1
        with torch.amp.autocast("cuda", dtype=torch.bfloat16):
            lg = forward_fn(in_ids, att).float().cpu().numpy()
        for row, orig_i in enumerate(b_idx):
            out[orig_i] = lg[row]
    return out


def _eval_packages_from_win_logits(pkgs: List[Dict[str, Any]], win_logits: np.ndarray, spans: List[Tuple[int, int]]) -> Tuple[np.ndarray, np.ndarray]:
    y = np.array([int(p["label"]) for p in pkgs], dtype=np.int64)
    p_scores = np.zeros((len(pkgs),), dtype=np.float64)
    probs = _logits_to_pos_probs(win_logits)
    for i, (s, e) in enumerate(spans):
        if e > s:
            p_scores[i] = float(np.max(probs[s:e]))
    return y, p_scores


def _flatten_pkgs_ids(pkgs: List[Dict[str, Any]], tok_converter=None) -> Tuple[List[List[int]], List[Tuple[int, int]]]:
    flat: List[List[int]] = []
    spans: List[Tuple[int, int]] = []
    for p in pkgs:
        s = len(flat)
        for wm in p["win_meta"]:
            ids = wm["token_ids"][:512]
            flat.append(ids if tok_converter is None else tok_converter(ids))
        spans.append((s, len(flat)))
    return flat, spans


def _score_suite(
    tag: str,
    forward_fn,
    dev_clean: List[Dict[str, Any]],
    dev_aug: Dict[str, List[Dict[str, Any]]],
    pad_id: int,
    device: torch.device,
    tok_converter=None,
    batch_size: int = 96,
) -> Dict[str, Any]:
    c_ids, c_spans = _flatten_pkgs_ids(dev_clean, tok_converter)
    c_lg = _predict_logits_batched(forward_fn, c_ids, pad_id, device, batch_size=batch_size)
    yc, pc = _eval_packages_from_win_logits(dev_clean, c_lg, c_spans)
    clean_m = evaluate_metrics_at_threshold(yc, pc, 0.50)
    tau_995 = float(np.quantile(pc[yc == 0], 0.995)) if np.any(yc == 0) else 0.50
    clean_995 = evaluate_metrics_at_threshold(yc, pc, tau_995)

    aug_rates: Dict[str, float] = {}
    aug_rates_995: Dict[str, float] = {}
    a_lg_map: Dict[str, Tuple[np.ndarray, List[Tuple[int, int]]]] = {}
    for k, plist in dev_aug.items():
        a_ids, a_spans = _flatten_pkgs_ids(plist, tok_converter)
        a_lg = _predict_logits_batched(forward_fn, a_ids, pad_id, device, batch_size=batch_size)
        a_lg_map[k] = (a_lg, a_spans)
        _, pa = _eval_packages_from_win_logits(plist, a_lg, a_spans)
        aug_rates[k] = round(float(np.mean(pa >= 0.50)) * 100.0, 2)
        aug_rates_995[k] = round(float(np.mean(pa >= tau_995)) * 100.0, 2)

    print(
        f"  [{tag}] clean_AUC={clean_m['roc_auc']:.5f} spec@0.5={clean_m['benign_specificity']*100:.2f}% "
        f"rec@0.5={clean_m['recall']*100:.2f}% | t2_ben={aug_rates.get('t2_ben', 0):.1f}% "
        f"ox_ben={aug_rates.get('ox_ben', 0):.1f}% hex_ben={aug_rates.get('eval_hex_ben', 0):.1f}% "
        f"stub={aug_rates.get('stub_ben', 0):.1f}% | hybrid={aug_rates.get('hybrid_mal', 0):.1f}% "
        f"t2_mal={aug_rates.get('t2_mal', 0):.1f}% split={aug_rates.get('split_mal', 0):.1f}% hook={aug_rates.get('hook_mal', 0):.1f}%",
        flush=True,
    )
    print(
        f"  [{tag} @99.5% tau={tau_995:.4f}] spec={clean_995['benign_specificity']*100:.2f}% "
        f"rec={clean_995['recall']*100:.2f}% | t2_ben={aug_rates_995.get('t2_ben', 0):.1f}% "
        f"ox_ben={aug_rates_995.get('ox_ben', 0):.1f}% hex_ben={aug_rates_995.get('eval_hex_ben', 0):.1f}% "
        f"stub={aug_rates_995.get('stub_ben', 0):.1f}% | hybrid={aug_rates_995.get('hybrid_mal', 0):.1f}% "
        f"t2_mal={aug_rates_995.get('t2_mal', 0):.1f}% split={aug_rates_995.get('split_mal', 0):.1f}% hook={aug_rates_995.get('hook_mal', 0):.1f}%",
        flush=True,
    )
    return {
        "clean": clean_m,
        "clean_995": clean_995,
        "tau_995": tau_995,
        "aug": aug_rates,
        "aug_995": aug_rates_995,
        "c_lg": c_lg,
        "c_spans": c_spans,
        "a_lg_map": a_lg_map,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Stage 1: Train ModernBERT-large + Qwen2.5-Coder-1.5B Teachers.")
    parser.add_argument("--dataset", default="/home/USER/v8_sandbox/checkpoints/dataset_v8.pt")
    parser.add_argument("--ckpt-dir", default="/home/USER/v8_sandbox/checkpoints")
    parser.add_argument("--t1-epochs", type=int, default=3)
    parser.add_argument("--t2-epochs", type=int, default=2)
    args = parser.parse_args()

    torch.backends.cuda.matmul.allow_tf32 = True
    torch.backends.cudnn.allow_tf32 = True
    device = torch.device("cuda" if torch.cuda.is_available() else "cpu")
    ckpt_dir = Path(args.ckpt_dir)
    ckpt_dir.mkdir(parents=True, exist_ok=True)

    ens_path = ckpt_dir / "teacher_ensemble_logits.pt"
    if ens_path.is_file():
        print(f"[Stage 1] Reusing existing {ens_path}", flush=True)
        return

    print(f"[Stage 1] Loading {args.dataset} on {device}...", flush=True)
    ds = torch.load(args.dataset, map_location="cpu", weights_only=False)
    tw = ds["train_windows"]
    dev_clean = ds["dev_val_clean"]
    dev_aug = ds["dev_val_aug"]

    pair_map: Dict[int, int] = {}
    for a, b in tw["pair_links"]:
        pair_map[int(a)] = int(b)

    mb_tok = AutoTokenizer.from_pretrained("answerdotai/ModernBERT-base")
    mb_pad = int(mb_tok.pad_token_id if mb_tok.pad_token_id is not None else 50283)

    # ---------------- TEACHER 1: ModernBERT-large (395M, FP32 master weights + bf16 autocast) ----------------
    t1_ckpt = ckpt_dir / "teacher1_modernbert_large.pt"
    try:
        t1_model = AutoModelForSequenceClassification.from_pretrained(
            "answerdotai/ModernBERT-large", num_labels=2,
            attn_implementation="sdpa", reference_compile=False,
        ).to(device)
    except TypeError:
        t1_model = AutoModelForSequenceClassification.from_pretrained(
            "answerdotai/ModernBERT-large", num_labels=2,
            attn_implementation="sdpa",
        ).to(device)

    if t1_ckpt.is_file():
        print(f"[Teacher 1] Loading checkpoint {t1_ckpt}", flush=True)
        t1_model.load_state_dict(torch.load(t1_ckpt, map_location=device, weights_only=True))
    else:
        print("[Teacher 1] Training ModernBERT-large (395M) in bf16...", flush=True)
        tr_ds1 = PairedWindowDataset(tw["ids"], tw["labels"], tw["weights"], pair_map)
        loader1 = DataLoader(tr_ds1, batch_size=64, shuffle=True, num_workers=4, pin_memory=True, collate_fn=_make_collate(mb_pad))
        opt1 = torch.optim.AdamW(t1_model.parameters(), lr=3.0e-5, weight_decay=0.02)
        tot_steps1 = max(1, len(loader1) * args.t1_epochs)
        sched1 = get_cosine_schedule_with_warmup(opt1, int(0.08 * tot_steps1), tot_steps1)

        best_score1 = -1.0
        for ep in range(1, args.t1_epochs + 1):
            t1_model.train()
            ep_loss = 0.0
            for step, batch in enumerate(loader1):
                opt1.zero_grad(set_to_none=True)
                in_ids = batch["input_ids"].to(device, non_blocking=True)
                att = batch["attention_mask"].to(device, non_blocking=True)
                y = batch["labels"].to(device, non_blocking=True)
                w = batch["weights"].to(device, non_blocking=True)
                with torch.amp.autocast("cuda", dtype=torch.bfloat16):
                    lg = t1_model(input_ids=in_ids, attention_mask=att).logits
                    loss = _asymmetric_focal_ce(lg.float(), y, w)
                    if batch["pair_ids"] is not None:
                        p_ids = batch["pair_ids"].to(device, non_blocking=True)
                        p_att = batch["pair_att"].to(device, non_blocking=True)
                        p_lg = t1_model(input_ids=p_ids, attention_mask=p_att).logits
                        loss = loss + 0.35 * _js_divergence(lg[batch["pair_pos"].to(device)], p_lg)
                loss.backward()
                ep_loss += float(loss.item())
                torch.nn.utils.clip_grad_norm_(t1_model.parameters(), 1.0)
                opt1.step()
                sched1.step()
                if (step + 1) % 250 == 0:
                    _log_gpu(f"T1 ep{ep} st{step+1}")

            t1_model.eval()
            res1 = _score_suite(
                f"Teacher1 ep{ep}", lambda ii, am: t1_model(input_ids=ii, attention_mask=am).logits,
                dev_clean, dev_aug, mb_pad, device
            )
            if ep == 1 and (
                res1["clean"]["roc_auc"] < 0.960
                or res1["aug"]["stub_ben"] > 10.0
                or res1["aug"]["eval_hex_ben"] > 12.0
                or res1["aug"]["hybrid_mal"] < 96.0
            ):
                raise RuntimeError(
                    f"Teacher1 Epoch 1 Sanity Gate FAILED: clean_AUC={res1['clean']['roc_auc']:.5f}, "
                    f"stub={res1['aug']['stub_ben']}%, hex_ben={res1['aug']['eval_hex_ben']}%, hybrid={res1['aug']['hybrid_mal']}%"
                )
            sc = (
                res1["clean"]["roc_auc"]
                - 0.0015 * (res1["aug"]["t2_ben"] + res1["aug"]["ox_ben"] + res1["aug"]["eval_hex_ben"] + res1["aug"]["stub_ben"])
                + 0.002 * res1["aug"]["hybrid_mal"]
            )
            if sc > best_score1:
                best_score1 = sc
                torch.save(t1_model.state_dict(), t1_ckpt)
            print(f"  [Teacher 1 ep{ep}] avg_loss={ep_loss / max(1, len(loader1)):.4f} composite={sc:.5f}", flush=True)

        t1_model.load_state_dict(torch.load(t1_ckpt, map_location=device, weights_only=True))

    t1_model.eval()
    t1_val = _score_suite("Teacher1 FINAL", lambda ii, am: t1_model(input_ids=ii, attention_mask=am).logits, dev_clean, dev_aug, mb_pad, device)

    # Optional Stage 1B: Teacher Needle Discovery on multi-file training malware
    mal_cands = ds.get("mal_needle_cands") or []
    if mal_cands and not t1_ckpt.with_name("needle_mined_done.flag").exists():
        cand_lg = _predict_logits_batched(lambda ii, am: t1_model(input_ids=ii, attention_mask=am).logits, mal_cands, mb_pad, device, batch_size=96)
        cand_m = cand_lg[:, 1] - cand_lg[:, 0]
        seen_first = set(tuple(x[:64]) for x in tw["ids"])
        added = 0
        for c_ids, mrg in zip(mal_cands, cand_m):
            k = tuple(c_ids[:64])
            if mrg >= 3.2 and k not in seen_first:
                seen_first.add(k)
                tw["ids"].append(c_ids)
                tw["labels"].append(1)
                tw["tactics"].append(4)
                tw["pkg_types"].append(11)
                tw["weights"].append(1.1)
                added += 1
            if added >= 2500:
                break
        print(f"  [Teacher 1B Needle Discovery] Added {added} confident multi-file malware windows.", flush=True)

    t1_train_logits = _predict_logits_batched(lambda ii, am: t1_model(input_ids=ii, attention_mask=am).logits, tw["ids"], mb_pad, device, batch_size=96)
    del t1_model
    gc.collect()
    torch.cuda.empty_cache()

    # ---------------- TEACHER 2: Qwen2.5-Coder-1.5B + LoRA ----------------
    from peft import LoraConfig, TaskType, get_peft_model

    print("[Teacher 2] Tokenizing windows for Qwen/Qwen2.5-Coder-1.5B...", flush=True)
    q_tok = AutoTokenizer.from_pretrained("Qwen/Qwen2.5-Coder-1.5B", trust_remote_code=False)
    q_tok.padding_side = "right"
    if q_tok.pad_token_id is None:
        q_tok.pad_token = q_tok.eos_token
    q_pad = int(q_tok.pad_token_id)

    def _mb_ids_to_q_ids(ids_list: List[List[int]]) -> List[List[int]]:
        texts = mb_tok.batch_decode(ids_list, skip_special_tokens=True)
        out: List[List[int]] = []
        for s in range(0, len(texts), 2048):
            enc = q_tok(texts[s : s + 2048], truncation=True, max_length=512, padding=False)
            out.extend(enc["input_ids"])
        return out

    q_train_ids = _mb_ids_to_q_ids(tw["ids"])
    q_cache: Dict[Tuple[int, ...], List[int]] = {}

    def _q_convert_one(mb_ids: List[int]) -> List[int]:
        k = tuple(mb_ids)
        v = q_cache.get(k)
        if v is None:
            txt = mb_tok.decode(mb_ids, skip_special_tokens=True)
            v = q_tok(txt, truncation=True, max_length=512, padding=False)["input_ids"]
            q_cache[k] = v
        return v

    q_base = AutoModel.from_pretrained(
        "Qwen/Qwen2.5-Coder-1.5B", torch_dtype=torch.bfloat16, attn_implementation="sdpa"
    )
    q_base.gradient_checkpointing_enable(gradient_checkpointing_kwargs={"use_reentrant": False})
    q_base.enable_input_require_grads()
    lora_cfg = LoraConfig(
        r=32,
        lora_alpha=64,
        lora_dropout=0.05,
        bias="none",
        target_modules=["q_proj", "k_proj", "v_proj", "o_proj", "gate_proj", "up_proj", "down_proj"],
    )
    q_peft = get_peft_model(q_base, lora_cfg)
    t2_model = QwenSeqClassifier(q_peft, int(q_base.config.hidden_size)).to(device=device, dtype=torch.bfloat16)
    for p in t2_model.parameters():
        if p.requires_grad:
            p.data = p.data.float()

    t2_ckpt = ckpt_dir / "teacher2_qwen_coder_1_5b.pt"
    if t2_ckpt.is_file():
        print(f"[Teacher 2] Loading checkpoint {t2_ckpt}", flush=True)
        t2_model.load_state_dict(torch.load(t2_ckpt, map_location=device, weights_only=True))
    else:
        print("[Teacher 2] Training Qwen2.5-Coder-1.5B LoRA in bf16 (grad_ckpt=True, bucketed bs=64, accum=1)...", flush=True)
        grad_accum2 = 1
        tr_ds2 = PairedWindowDataset(q_train_ids, tw["labels"], tw["weights"], pair_map)
        sampler2 = LengthBucketBatchSampler([len(x) for x in q_train_ids], batch_size=64, seed=42)
        loader2 = DataLoader(tr_ds2, batch_sampler=sampler2, num_workers=8, pin_memory=True, collate_fn=_make_collate(q_pad))
        opt2 = torch.optim.AdamW([p for p in t2_model.parameters() if p.requires_grad], lr=1.2e-4, weight_decay=0.01)
        tot_steps2 = max(1, (len(loader2) * args.t2_epochs) // grad_accum2)
        sched2 = get_cosine_schedule_with_warmup(opt2, int(0.08 * tot_steps2), tot_steps2)

        best_score2 = -1.0
        for ep in range(1, args.t2_epochs + 1):
            sampler2.set_epoch(ep)
            t2_model.train()
            ep_loss = 0.0
            opt2.zero_grad(set_to_none=True)
            for step, batch in enumerate(loader2):
                in_ids = batch["input_ids"].to(device, non_blocking=True)
                att = batch["attention_mask"].to(device, non_blocking=True)
                y = batch["labels"].to(device, non_blocking=True)
                w = batch["weights"].to(device, non_blocking=True)
                with torch.amp.autocast("cuda", dtype=torch.bfloat16):
                    lg = t2_model(in_ids, att)
                    loss = _asymmetric_focal_ce(lg.float(), y, w)
                    if batch["pair_ids"] is not None:
                        p_ids = batch["pair_ids"].to(device, non_blocking=True)
                        p_att = batch["pair_att"].to(device, non_blocking=True)
                        p_lg = t2_model(p_ids, p_att)
                        loss = loss + 0.35 * _js_divergence(lg[batch["pair_pos"].to(device)], p_lg)
                    (loss / float(grad_accum2)).backward()
                ep_loss += float(loss.item())
                if (step + 1) % grad_accum2 == 0 or (step + 1) == len(loader2):
                    torch.nn.utils.clip_grad_norm_(t2_model.parameters(), 1.0)
                    opt2.step()
                    sched2.step()
                    opt2.zero_grad(set_to_none=True)
                if (step + 1) % 250 == 0:
                    _log_gpu(f"T2 ep{ep} st{step+1}")

            t2_model.eval()
            res2 = _score_suite(
                f"Teacher2 ep{ep}", t2_model, dev_clean, dev_aug, q_pad, device, tok_converter=_q_convert_one, batch_size=128
            )
            sc = (
                res2["clean"]["roc_auc"]
                - 0.0015 * (res2["aug"]["t2_ben"] + res2["aug"]["ox_ben"] + res2["aug"]["eval_hex_ben"] + res2["aug"]["stub_ben"])
                + 0.002 * res2["aug"]["hybrid_mal"]
            )
            if sc > best_score2:
                best_score2 = sc
                torch.save(t2_model.state_dict(), t2_ckpt)
            print(f"  [Teacher 2 ep{ep}] avg_loss={ep_loss / max(1, len(loader2)):.4f} composite={sc:.5f}", flush=True)

        t2_model.load_state_dict(torch.load(t2_ckpt, map_location=device, weights_only=True))

    t2_model.eval()
    t2_val = _score_suite(
        "Teacher2 FINAL", t2_model, dev_clean, dev_aug, q_pad, device, tok_converter=_q_convert_one, batch_size=128
    )
    t2_train_logits = _predict_logits_batched(t2_model, q_train_ids, q_pad, device, batch_size=128)

    # ---------------- ENSEMBLE OPTIMIZATION ----------------
    best_w, best_auc = 0.5, -1.0
    for w_q in (0.0, 0.25, 0.40, 0.50, 0.60, 0.75):
        blend = (1.0 - w_q) * t1_val["c_lg"] + w_q * t2_val["c_lg"]
        yc, pc = _eval_packages_from_win_logits(dev_clean, blend, t1_val["c_spans"])
        m = evaluate_metrics_at_threshold(yc, pc, 0.50)
        print(f"  [Ensemble w_qwen={w_q:.2f}] clean_AUC={m['roc_auc']:.5f} spec@0.5={m['benign_specificity']*100:.2f}% rec@0.5={m['recall']*100:.2f}%", flush=True)
        if m["roc_auc"] > best_auc:
            best_auc = m["roc_auc"]
            best_w = w_q

    best_blend = (1.0 - best_w) * t1_val["c_lg"] + best_w * t2_val["c_lg"]
    yc_ens, pc_ens = _eval_packages_from_win_logits(dev_clean, best_blend, t1_val["c_spans"])
    ens_clean_050 = evaluate_metrics_at_threshold(yc_ens, pc_ens, 0.50)
    ens_tau_995 = float(np.quantile(pc_ens[yc_ens == 0], 0.995)) if np.any(yc_ens == 0) else 0.50
    ens_clean_995 = evaluate_metrics_at_threshold(yc_ens, pc_ens, ens_tau_995)
    ens_aug_995: Dict[str, float] = {}
    for k, plist in dev_aug.items():
        lg1, sp1 = t1_val["a_lg_map"][k]
        lg2, _ = t2_val["a_lg_map"][k]
        ab = (1.0 - best_w) * lg1 + best_w * lg2
        _, pa = _eval_packages_from_win_logits(plist, ab, sp1)
        ens_aug_995[k] = round(float(np.mean(pa >= ens_tau_995)) * 100.0, 2)
    print(
        f"  [Ensemble FINAL @99.5% tau={ens_tau_995:.4f}] clean_AUC={ens_clean_995['roc_auc']:.5f} "
        f"spec={ens_clean_995['benign_specificity']*100:.2f}% rec={ens_clean_995['recall']*100:.2f}% | "
        f"t2_ben={ens_aug_995.get('t2_ben', 0):.1f}% ox_ben={ens_aug_995.get('ox_ben', 0):.1f}% "
        f"hex_ben={ens_aug_995.get('eval_hex_ben', 0):.1f}% stub={ens_aug_995.get('stub_ben', 0):.1f}% | "
        f"hybrid={ens_aug_995.get('hybrid_mal', 0):.1f}% t2_mal={ens_aug_995.get('t2_mal', 0):.1f}% "
        f"split={ens_aug_995.get('split_mal', 0):.1f}% hook={ens_aug_995.get('hook_mal', 0):.1f}%",
        flush=True,
    )

    ens_logits = ((1.0 - best_w) * t1_train_logits + best_w * t2_train_logits).astype(np.float32)
    torch.save(
        {
            "teacher_logits": ens_logits,
            "train_windows": tw,
            "w_qwen": best_w,
            "t1_clean": t1_val["clean"],
            "t1_aug": t1_val["aug"],
            "t2_clean": t2_val["clean"],
            "t2_aug": t2_val["aug"],
            "ensemble_clean_auc": best_auc,
            "ens_clean_at_050": ens_clean_050,
            "ens_clean_at_995": ens_clean_995,
            "ens_aug_at_995": ens_aug_995,
            "ens_tau_995": ens_tau_995,
        },
        ens_path,
    )
    print(f"[Stage 1] Saved {ens_path} | w_qwen={best_w:.2f} | ensemble_clean_AUC={best_auc:.5f}", flush=True)


if __name__ == "__main__":
    main()
