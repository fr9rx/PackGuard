# Changelog: PackGuard Stage 2 `v7.1` → `v7.2`

## Summary of Changes

1. **Tier-3 `Titan-Judge` (`titan28`, 398M `ModernBERT-large`, `385.61 MB` INT8 ONNX):**
   - Added full `28L x 1024d` `ModernBERT-large` architecture (`16` heads, `GeGLU 2624`) to `model_v7_1.py` with exact alternating global (`theta=160000`) and local sliding-window (`theta=10000`, `local_attention=128`) RoPE attention (`0.000195` max diff vs Hugging Face reference).
   - Distilled on CUDA using fused `F.scaled_dot_product_attention` (SDPA) from cached `teacher_cache_v7_1.pt` dual-teacher soft logits (`ModernBERT-large + Qwen2.5-Coder-3B`) without repeating scratch teacher training, plus `rsLoRA` (`r=64, alpha=16`) hard-mining gate and class-balanced `pkg_type_head` refinement.
   - Escalates **only** borderline Tier-2 packages (`0.10 <= p_t2 <= 0.90`, top `3` windows) via 5-fold OOF L2 logistic fusion (`stage2_filter.py`).
2. **Dense `float16` Dual Prototype Bank & Larger In-RAM Window Cache:**
   - Expanded `prototype_bank.npz` from `4,096` centroids (`1.85 MB`) to `P_mal=(6500, 64)`, `P_ben=(32768, 64)`, `T_mal=(6494, 64)`, `T_ben=(32768, 64)` (`8.64 MB` compressed `float16`).
   - Increased `DEFAULT_MAX_WINDOWS` (`64 -> 96`), `max_k_beast` (`10 -> 12`), and LRU cache `cache_max_entries` (`32,000 -> 128,000`), keeping 3-tier isolated 3-thread `VmHWM` at **`743.52 MB`** (`< 3.0 GB` ceiling).
3. **High-End `DoRA + rsLoRA` (`r=64, alpha=16`) & Balanced `pkg_type_head` Pass (`patch_v7_2_pipeline.py`):**
   - Ran strict `dev_val`-gated KL-anchored `DoRA + rsLoRA` hard-mining rounds strictly on `train_ids` (zero held-out test leakage) plus frozen-backbone inverse-sqrt class-weighted `pkg_type_head` refinement, lifting `fresh_heldout_v7_1` `pkg_type_top1_acc_pct` from `39.57% → 42.29%`.
4. **General AST De-obfuscation Additions (`ast_deobfuscator.py`):**
   - Added support for legacy `new Buffer("...", "base64"|"hex")` and 2-element `["a", "b"].join("")` array concatenation, verified with 2 new self-test probes (`22/22 passed`).

## Measured Delta (`v7.1` → `v7.2`)

- **Benign Specificity (`2,549` pkgs @ `0.50`):** `99.14%` (`22` FPs) → **`99.61%` (`10` FPs)** (`54.5%` fewer false positives; `100.00%` / `0` FPs at `tau=0.80` with `73.31%` recall vs `57.70%` in `v7.1 @ 0.90`).
- **Transformed-Benign Stress Test (`n=500` × 7):** `0.4%–0.6%` → **`0.0%` on 6 of 7 transforms** (`unchanged`, `t2_full_rename`, `t3_320_pg_pad`, `t3_320_neutral`, `t4_eval_b64`, `ox_identifiers`) and **`0.4%` (`2/500`)** on `t1_reformat`.
- **`fresh_unseen_audit` (`1,495` pkgs):** `98.73%` (`19` FPs) → **`99.46%` (`8` FPs)**; install hooks `99.33%` (`2/300`) → **`99.67%` (`1/300`)**.
- **`fresh_heldout_v7_1` (`1,731` pkgs):** `0.99075` → **`0.99157` ROC-AUC**, `98.73%` → **`99.47%` specificity**, `0.92857` → **`0.94828` F1**, `ECE 0.02981 → 0.02416`.
- **Single-Pkg 3-Thread Latency:** `benign_median_ms` `574.85 ms → 556.67 ms`; `mixed_median_ms` `77.22 ms → 194.26 ms` (due to `140/600` borderline packages escalating to `Titan-Judge`).
