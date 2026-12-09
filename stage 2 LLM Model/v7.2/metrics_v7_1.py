"""
PackGuard Stage 2 v7.1 — Pure-NumPy Evaluation, Neural Prototype Bank Cosine Lookup,
`NeedleAttentionMIL` Inference, and Cascade Calibration Metrics.
Zero PyTorch / Transformers dependencies for fast CPU-only deployment.
"""

import math
from typing import Any, Dict, List, Optional, Sequence, Tuple

import numpy as np

TACTIC_LABELS = (
    "benign",
    "install_hook_exec",
    "obfuscated_loader",
    "credential_stealer",
    "env_network_exfil",
    "browser_skimmer",
    "reverse_shell_dropper",
    "crypto_miner",
)

PKG_TYPE_LABELS = (
    "cli_tool",
    "web_frontend_ui",
    "backend_api_server",
    "build_bundler_tool",
    "utility_library",
    "data_parser_db",
    "crypto_web3",
    "native_system_fs",
    "auth_security",
    "testing_linter",
    "sdk_api_client",
    "installer_loader",
)

NEEDLE_STAT_DIM = 8
MIL_WIN_BASE_DIM = 92  # win_emb(64) + bin_logits(2) + tac_probs(8) + pkg_type_probs(12) + proto_feats(5) + is_install(1)


def risk_level_from_prob(prob: float) -> str:
    p = float(prob)
    if p < 0.15:
        return "SAFE"
    if p < 0.40:
        return "LOW"
    if p < 0.65:
        return "MODERATE"
    if p < 0.88:
        return "HIGH"
    return "CRITICAL"


def compute_ece_and_brier(y_true: np.ndarray, y_prob: np.ndarray, n_bins: int = 15) -> Dict[str, float]:
    y_t = np.asarray(y_true, dtype=np.float64)
    y_p = np.clip(np.asarray(y_prob, dtype=np.float64), 0.0, 1.0)
    if len(y_t) == 0:
        return {"ece": 0.0, "brier": 0.0}
    brier = float(np.mean((y_p - y_t) ** 2))
    edges = np.linspace(0.0, 1.0, n_bins + 1)
    ece = 0.0
    n = len(y_t)
    for b in range(n_bins):
        lo, hi = edges[b], edges[b + 1]
        mask = (y_p >= lo) & (y_p <= hi if b == n_bins - 1 else y_p < hi)
        if np.any(mask):
            ece += (float(np.sum(mask)) / n) * abs(float(np.mean(y_t[mask])) - float(np.mean(y_p[mask])))
    return {"ece": round(ece, 5), "brier": round(brier, 5)}


def compute_roc_auc(y_true: np.ndarray, y_score: np.ndarray) -> float:
    y_true = np.asarray(y_true, dtype=np.int64)
    y_score = np.asarray(y_score, dtype=np.float64)
    pos = y_true == 1
    neg = y_true == 0
    n_pos = int(pos.sum())
    n_neg = int(neg.sum())
    if n_pos == 0 or n_neg == 0:
        return 0.5
    order = np.argsort(y_score)
    ranks = np.empty_like(order, dtype=np.float64)
    sorted_scores = y_score[order]
    i = 0
    n = len(sorted_scores)
    while i < n:
        j = i + 1
        while j < n and sorted_scores[j] == sorted_scores[i]:
            j += 1
        ranks[order[i:j]] = 0.5 * (i + j - 1) + 1.0
        i = j
    sum_pos_ranks = ranks[pos].sum()
    return float((sum_pos_ranks - n_pos * (n_pos + 1) / 2.0) / (n_pos * n_neg))


def evaluate_metrics_at_threshold(y_true: np.ndarray, y_score: np.ndarray, threshold: float) -> Dict[str, Any]:
    y_true = np.asarray(y_true, dtype=np.int64)
    y_score = np.asarray(y_score, dtype=np.float64)
    preds = (y_score >= threshold).astype(np.int64)
    tp = int(((preds == 1) & (y_true == 1)).sum())
    fn = int(((preds == 0) & (y_true == 1)).sum())
    tn = int(((preds == 0) & (y_true == 0)).sum())
    fp = int(((preds == 1) & (y_true == 0)).sum())

    recall = tp / max(1, tp + fn)
    specificity = tn / max(1, tn + fp)
    fpr = fp / max(1, tn + fp)
    precision = tp / max(1, tp + fp)
    f1 = 2.0 * precision * recall / max(1e-9, precision + recall)
    auc = compute_roc_auc(y_true, y_score)

    return {
        "threshold": round(float(threshold), 4),
        "roc_auc": round(auc, 5),
        "recall": round(recall, 5),
        "benign_specificity": round(specificity, 5),
        "fpr": round(fpr, 5),
        "precision": round(precision, 5),
        "f1": round(f1, 5),
        "tp": tp,
        "fn": fn,
        "tn": tn,
        "fp": fp,
        "benign_median_prob": round(float(np.median(y_score[y_true == 0])), 5) if (y_true == 0).any() else 0.0,
        "malware_median_prob": round(float(np.median(y_score[y_true == 1])), 5) if (y_true == 1).any() else 0.0,
    }


def calibrate_threshold_for_specificity(
    y_true: np.ndarray,
    y_score: np.ndarray,
    target_specificity: float = 0.991,
) -> Dict[str, Any]:
    """Sweeps exact negative-tail quantiles + continuous candidates so specificity >= target is always found."""
    y_true = np.asarray(y_true, dtype=np.int64)
    y_score = np.asarray(y_score, dtype=np.float64)
    neg_scores = y_score[y_true == 0]
    cands: List[float] = []
    if float(np.min(y_score)) >= 0.0 and float(np.max(y_score)) <= 1.0:
        cands.extend(np.linspace(0.05, 0.95, 91).tolist())
    if len(neg_scores) > 0:
        neg_sorted = np.unique(np.sort(neg_scores))
        start_i = max(0, int(len(neg_sorted) * max(0.0, target_specificity - 0.03)) - 4)
        for v in neg_sorted[start_i:]:
            cands.append(float(v) + 1e-6)
        cands.append(float(neg_sorted[-1]) + 1e-4)
    else:
        cands.append(0.5)

    best: Optional[Dict[str, Any]] = None
    best_fallback: Optional[Dict[str, Any]] = None
    for tau in sorted(set(cands)):
        m = evaluate_metrics_at_threshold(y_true, y_score, float(tau))
        if best_fallback is None or (m["benign_specificity"] + m["recall"]) > (
            best_fallback["benign_specificity"] + best_fallback["recall"]
        ):
            best_fallback = m
        if m["benign_specificity"] >= target_specificity:
            if best is None or m["recall"] > best["recall"] or (
                m["recall"] == best["recall"] and m["benign_specificity"] > best["benign_specificity"]
            ):
                best = m
    return best if best is not None else best_fallback


def compute_prototype_similarity_features(
    win_emb: Optional[np.ndarray],
    proto_bank: Optional[Dict[str, np.ndarray]],
) -> np.ndarray:
    """
    Computes 5 pure-neural cosine prototype similarity features per window in `< 0.05 ms`:
      `[max_cos_mal, top3_cos_mal, max_cos_ben, top3_cos_ben, max_cos_mal - max_cos_ben]`.
    Expects L2-normalized `[W, 64]` `win_emb` and L2-normalized bank centroids `P_mal`, `P_ben`.
    """
    n_w = 0 if win_emb is None else len(win_emb)
    if win_emb is None or n_w == 0 or not proto_bank:
        return np.zeros((max(1, n_w), 5), dtype=np.float32)

    emb = np.asarray(win_emb, dtype=np.float32)
    norms = np.linalg.norm(emb, axis=-1, keepdims=True)
    emb = emb / np.maximum(norms, 1e-8)

    p_mal = proto_bank.get("P_mal")
    p_ben = proto_bank.get("P_ben")
    out = np.zeros((n_w, 5), dtype=np.float32)

    if p_mal is not None and len(p_mal) > 0:
        sim_m = emb @ p_mal.T  # [W, M]
        top3_k = min(3, sim_m.shape[1])
        part_m = np.partition(sim_m, -top3_k, axis=1)[:, -top3_k:]
        out[:, 0] = np.max(part_m, axis=1)
        out[:, 1] = np.mean(part_m, axis=1)

    if p_ben is not None and len(p_ben) > 0:
        sim_b = emb @ p_ben.T  # [W, B]
        top3_k = min(3, sim_b.shape[1])
        part_b = np.partition(sim_b, -top3_k, axis=1)[:, -top3_k:]
        out[:, 2] = np.max(part_b, axis=1)
        out[:, 3] = np.mean(part_b, axis=1)

    out[:, 4] = out[:, 0] - out[:, 2]
    return out


def build_bag_inputs_numpy(
    win_logits: np.ndarray,
    win_meta: Optional[Sequence[Dict[str, Any]]] = None,
    tac_logits: Optional[np.ndarray] = None,
    win_emb: Optional[np.ndarray] = None,
    proto_bank: Optional[Dict[str, np.ndarray]] = None,
    pkg_type_logits: Optional[np.ndarray] = None,
) -> Tuple[np.ndarray, np.ndarray]:
    """
    Constructs `(win_feats [W, 92], needle_stats [8])` for `NeedleAttentionMIL` with
    zero regex rules, behavior-vs-package-type coupling, and zero benign-sibling dilution.
    """
    w = len(win_logits)
    if w == 0:
        return np.zeros((1, MIL_WIN_BASE_DIM), dtype=np.float32), np.zeros((NEEDLE_STAT_DIM,), dtype=np.float32)

    margins = (win_logits[:, 1] - win_logits[:, 0]).astype(np.float64)
    if tac_logits is not None and len(tac_logits) == w and tac_logits.shape[1] >= 8:
        t_shift = tac_logits[:, :8].astype(np.float64) - np.max(tac_logits[:, :8], axis=-1, keepdims=True)
        t_exp = np.exp(t_shift)
        tac_probs = (t_exp / np.maximum(np.sum(t_exp, axis=-1, keepdims=True), 1e-12)).astype(np.float32)
    else:
        tac_probs = np.zeros((w, 8), dtype=np.float32)

    n_pt = len(PKG_TYPE_LABELS)
    if pkg_type_logits is not None and len(pkg_type_logits) == w and pkg_type_logits.shape[1] >= n_pt:
        p_shift = pkg_type_logits[:, :n_pt].astype(np.float64) - np.max(pkg_type_logits[:, :n_pt], axis=-1, keepdims=True)
        p_exp = np.exp(p_shift)
        pkg_type_probs = (p_exp / np.maximum(np.sum(p_exp, axis=-1, keepdims=True), 1e-12)).astype(np.float32)
    else:
        pkg_type_probs = np.zeros((w, n_pt), dtype=np.float32)

    if win_emb is not None and len(win_emb) == w and win_emb.shape[1] >= 64:
        emb64 = np.asarray(win_emb[:, :64], dtype=np.float32)
    else:
        emb64 = np.zeros((w, 64), dtype=np.float32)

    proto5 = compute_prototype_similarity_features(emb64, proto_bank)[:w]
    is_inst = np.zeros((w, 1), dtype=np.float32)
    if win_meta:
        for i, m in enumerate(win_meta[:w]):
            if m.get("is_install"):
                is_inst[i, 0] = 1.0

    win_feats = np.concatenate(
        [
            emb64,
            win_logits.astype(np.float32)[:, :2],
            tac_probs,
            pkg_type_probs,
            proto5.astype(np.float32),
            is_inst,
        ],
        axis=1,
    ).astype(np.float32)

    sorted_m = np.sort(margins)[::-1]
    top1_m = float(sorted_m[0])
    top2_m = float(sorted_m[1]) if w >= 2 else top1_m
    top3_m = float(sorted_m[2]) if w >= 3 else top2_m
    lse_m = float(top1_m + 0.5 * math.log(float(np.mean(np.exp(np.clip(2.0 * (margins - top1_m), -30.0, 0.0))))))

    inst_indices = np.where(is_inst[:, 0] > 0.5)[0]
    has_inst = 1.0 if len(inst_indices) > 0 else 0.0
    inst_max_m = float(np.max(margins[inst_indices])) if len(inst_indices) > 0 else 0.0
    max_proto_diff = float(np.max(proto5[:, 4]))
    max_proto_mal = float(np.max(proto5[:, 0]))

    needle_stats = np.array(
        [top1_m, top2_m, top3_m, lse_m, has_inst, inst_max_m, max_proto_diff, max_proto_mal],
        dtype=np.float32,
    )
    return win_feats, needle_stats


def _gelu_tanh(x: np.ndarray) -> np.ndarray:
    return 0.5 * x * (1.0 + np.tanh(0.7978845608 * (x + 0.044715 * (x ** 3))))


def _sigmoid_np(x: np.ndarray) -> np.ndarray:
    x_c = np.clip(x, -30.0, 30.0)
    return 1.0 / (1.0 + np.exp(-x_c))


def score_package_mil_logit(
    win_logits: np.ndarray,
    win_meta: Optional[Sequence[Dict[str, Any]]],
    mil_cfg: Optional[Dict[str, Any]],
    tac_logits: Optional[np.ndarray] = None,
    win_emb: Optional[np.ndarray] = None,
    proto_bank: Optional[Dict[str, np.ndarray]] = None,
    pkg_type_logits: Optional[np.ndarray] = None,
) -> float:
    if len(win_logits) == 0:
        return -30.0

    shifted = win_logits - np.max(win_logits, axis=-1, keepdims=True)
    exps = np.exp(shifted)
    raw_max = float(np.max(exps[:, 1] / np.sum(exps, axis=-1)))

    if mil_cfg and mil_cfg.get("enabled") and mil_cfg.get("type") == "needle_attention_mil_v7_1":
        win_feats, needle_stats = build_bag_inputs_numpy(
            win_logits, win_meta, tac_logits=tac_logits, win_emb=win_emb, proto_bank=proto_bank, pkg_type_logits=pkg_type_logits
        )
        w_mean = np.asarray(mil_cfg["win_mean"], dtype=np.float32)
        w_scale = np.maximum(np.asarray(mil_cfg["win_scale"], dtype=np.float32), 1e-5)
        s_mean = np.asarray(mil_cfg["stat_mean"], dtype=np.float32)
        s_scale = np.maximum(np.asarray(mil_cfg["stat_scale"], dtype=np.float32), 1e-5)

        zn = (win_feats - w_mean) / w_scale
        sn = (needle_stats - s_mean) / s_scale

        h_ctx = np.tanh(zn @ np.asarray(mil_cfg["ctx_w"], dtype=np.float32).T + np.asarray(mil_cfg["ctx_b"], dtype=np.float32))
        g_v = np.tanh(zn @ np.asarray(mil_cfg["attn_v_w"], dtype=np.float32).T + np.asarray(mil_cfg["attn_v_b"], dtype=np.float32))
        g_u = _sigmoid_np(zn @ np.asarray(mil_cfg["attn_u_w"], dtype=np.float32).T + np.asarray(mil_cfg["attn_u_b"], dtype=np.float32))
        a_logits = (g_v * g_u) @ np.asarray(mil_cfg["attn_w_w"], dtype=np.float32).T + np.asarray(mil_cfg["attn_w_b"], dtype=np.float32)
        a_logits = a_logits.squeeze(-1)
        a_exp = np.exp(a_logits - np.max(a_logits))
        attn = a_exp / np.maximum(np.sum(a_exp), 1e-12)
        bag_ctx = np.sum(attn[:, None] * h_ctx, axis=0)

        joint = np.concatenate([bag_ctx, sn], axis=0)
        h1 = _gelu_tanh(joint @ np.asarray(mil_cfg["fc1_w"], dtype=np.float32).T + np.asarray(mil_cfg["fc1_b"], dtype=np.float32))
        out = h1 @ np.asarray(mil_cfg["fc2_w"], dtype=np.float32).T + np.asarray(mil_cfg["fc2_b"], dtype=np.float32)
        if mil_cfg.get("raw_top1_anchor"):
            skip_w = max(0.85, float(mil_cfg.get("top1_skip", 1.0)))
            res_scale = float(mil_cfg.get("residual_scale", 1.35))
            return float(skip_w * float(needle_stats[0]) + res_scale * math.tanh(float(out[0])))
        skip_w = max(0.0, float(mil_cfg.get("top1_skip", 0.0)))
        return float(out[0]) + skip_w * float(sn[0])

    p_clip = min(1.0 - 1e-6, max(1e-6, raw_max))
    return float(math.log(p_clip / (1.0 - p_clip)))


def score_package_with_mil_weights(
    win_logits: np.ndarray,
    win_meta: Optional[Sequence[Dict[str, Any]]],
    mil_cfg: Optional[Dict[str, Any]],
    tac_logits: Optional[np.ndarray] = None,
    win_emb: Optional[np.ndarray] = None,
    proto_bank: Optional[Dict[str, np.ndarray]] = None,
    pkg_type_logits: Optional[np.ndarray] = None,
) -> float:
    if len(win_logits) == 0:
        return 0.0
    if not mil_cfg:
        shifted = win_logits - np.max(win_logits, axis=-1, keepdims=True)
        exps = np.exp(shifted)
        return float(np.max(exps[:, 1] / np.sum(exps, axis=-1)))

    logit = score_package_mil_logit(
        win_logits, win_meta, mil_cfg, tac_logits=tac_logits, win_emb=win_emb, proto_bank=proto_bank, pkg_type_logits=pkg_type_logits
    )
    bias = float(mil_cfg.get("logit_bias", 0.0))
    temp = max(float(mil_cfg.get("logit_temperature", 1.0)), 1e-3)
    cal_logit = max(-30.0, min(30.0, (logit - bias) / temp))
    return float(1.0 / (1.0 + math.exp(-cal_logit)))
