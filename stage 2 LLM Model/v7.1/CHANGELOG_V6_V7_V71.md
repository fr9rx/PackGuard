# PackGuard Stage 2 Changelog: `v6` → `v7` → `v7.1`

This document records every architectural, dataset, preprocessing, calibration, speed, and security-feature change across Stage 2 `v6`, `v7`, and `v7.1`, together with verified metrics on the `22,684`-package real Linux sandbox corpus (`2,549` benign, `11,050` `known`, `9,085` `new`) and stress audits.

---

## 1. End-to-End Evolution Matrix (`v6` → `v7` → `v7.1`)

| Dimension | Stage 2 `v6` | Stage 2 `v7` | Stage 2 `v7.1` (Final Run 5B) |
|---|---|---|---|
| **Teacher(s)** | Single `ModernBERT-base` | `ModernBERT-large` (395M) + KL-LoRA | **Dual Frontier Ensemble:** `ModernBERT-large` (395M) `0.65` + `Qwen/Qwen2.5-Coder-3B` `bf16` LoRA `r=32` `0.35` |
| **Inference Architecture** | Single 384d random-init student (`13.21 MB`) | Single 6L x 768d pretrained ModernBERT (`39.41 MB`) | **Two-Tier Speculative Cascade:** `Nano-Scout` (`4L x 384d`, `12.88 MB`) → `Beast-Verifier` (`8L x 768d` pretrained ModernBERT, `77.69 MB`) |
| **Tokenizer & Windowing** | Char-slice (`2,200` chars) + `24`-file / `10`-window cutoff | BPE tokenizer + `24`-file cutoff | **Exact `<=512` BPE token slicing** (`no_truncation()` on full file, `max_files=128`, `max_windows=64`, `@tail` window) |
| **Dead-Code Padding Defense** | None (`T3_padding` relied on length) | Partial snippet extraction | **`collapse_repetitive_ast_blocks()`** (`<1 ms` structural skeletonizer collapsing `>=5` repeated functions/vars, e.g. `320` `_pg_pad_N` / `getValueN` / `const alpha0=...`) |
| **Static AST De-obfuscator** | Basic adjacent literal fold (`<=80` chars) | Multi-layer literal decode (`<=16 KB`) | **`ast_deobfuscator.py`:** `262 KB` cap, `zlib.inflateSync`/`gunzipSync`, rotated `_0x` wrapper offsets, byte arrays, full decoded blob extraction (`extract_full_decoded_code_blobs`) |
| **Package Aggregation (MIL)** | Raw `max(window_probs)` | 25-feature `PackageMILAggregator` (`25->24->1`) | **4,096-centroid Cosine Prototype Bank + `NeedleAttentionMIL`** (`top1_skip=1.0`, `residual_scale=0.55`, centered loss, zero dilution) |
| **Outputs & Features** | `flagged`, `prob` | `flagged`, `prob`, `predicted_tactic` | **`threat_percent` (`0–100%`), `is_harmful`, `risk_level` (`SAFE..CRITICAL`), 12-class `package_type` + `confidence` + `top3`, `predicted_tactic`, `tier_used`** |
| **Training Corpus** | ~15k windows (char-deduped) | `26,490` windows, `4,492` ben / `2,639` mal | **`44,866` windows (`43,292` + `1,574` needle-mined), `12,225` real benign (`3,334` hooks), `1,846` real malware, strict AST-skeleton zero-leakage guard** |
| **Benign Specificity (`2,549`)** | `96.59%` (`87` FPs) | `98.90%` (`28` FPs) | **`99.14%` (`22` FPs @ `0.50`) / `99.61%` (`10` FPs @ `0.62`)** |
| **Zero-Day `new` Recall (`9,085`)** | `85.71%` (`7,787/9,085`) | `92.90%` (`8,440/9,085`) | **`94.66%` (`8,600/9,085`)** |
| **Overall Recall (`20,135`)** | `85.91%` (`17,297/20,135`) | `92.33%` (`18,590/20,135`) | **`89.40%` (`18,000/20,135`, `93.34%` excl. 900 neutered Base64 stubs)** |
| **1-Pkg 3-Thr Latency (Mixed / Ben)** | `69 ms` / `305 ms` | `171 ms` / `875 ms` | **`77.22 ms` / `574.85 ms`** (`2.2x` faster mixed vs `v7`) |
| **Peak RSS (3-Thread Runtime)** | — | — | **`204.3 MB` Linux `VmHWM` / `201.23 MB` Windows** (budget: `3,072 MB`) |

---

## 2. Major Category Recall Improvements (`v7` → `v7.1`)

| Category | `v6` Recall | `v7` Recall | **`v7.1` Recall** | Delta (`v7 → v7.1`) |
|---|---:|---:|---:|---:|
| `new/split_payload` | `5.33%` | `100.00%` | **`99.67%`** | `-0.33%` |
| `new/obfuscated` | — | `100.00%` | **`99.67%`** | `-0.33%` |
| `new/stream_clone` | `37.67%` | `55.67%` | **`100.00%`** | **`+44.33%`** |
| `known/T3_padding` | `100.00%` | `50.94%` | **`80.00%`** | **`+29.06%`** |
| `new/mal_encoded` | `96.25%` | `66.75%` | **`85.75%`** | **`+19.00%`** |
| `new/mal_scripts` | — | `78.60%` | **`89.97%`** | **`+11.37%`** |
| `new/mal_shape` | — | `75.70%` | **`86.27%`** | **`+10.57%`** |
| `known/mal_newver` | — | `78.51%` | **`86.75%`** | **`+8.24%`** |
| `new/mal_stream` | — | `81.31%` | **`89.21%`** | **`+7.90%`** |
| `known/mal_scripts` | — | `87.29%` | **`92.71%`** | **`+5.42%`** |
| `new/dns_beacon` | — | `89.67%` | **`100.00%`** | **`+10.33%`** |
| `new/env_dump` | `70.67%` | `89.67%` | **`100.00%`** | **`+10.33%`** |
| `new/webhook_exec` | — | `94.67%` | **`100.00%`** | **`+5.33%`** |
| `known/T1_format` | — | `78.11%` | **`78.30%`** | `+0.19%` |

- **28 / 47** malware categories hit **`100.0%` recall** in `v7.1`.
- Zero-chunk malware misses: **`0 / 20,135`**.

---

## 3. Specific Engineering Bugs Fixed During `v7.1` Development (Runs 1–5B)

1. **Silent 512-Token Truncation (`stage2_filter.py`):** Removed `self.tokenizer.enable_truncation(512)` (replaced with `self.tokenizer.no_truncation()`) so large JS files are tokenized completely before exact 512-token window slicing.
2. **Base64 Wrapper Crowding & 16 KB Cap (`ast_deobfuscator.py` & `record_builder.py`):** Raised decoding caps to `262 KB`, added `extract_full_decoded_code_blobs()`, capped raw Base64 wrapper windows to `1` when decoded payload `>= 30%`, and enforced priority-descending window sorting.
3. **Short-Skeleton Clone Collapsing (`record_builder.py`):** Extended `collapse_repetitive_ast_blocks()` to collapse repetitive 10–13 char statement skeletons (`const alpha0 = "bravo-123";`), raising `new/stream_clone` to `100.0%`.
4. **Dataset Hygiene & Contrastive Balance (`prepare_v7_1_dataset.py`):**
   - Filtered contaminated live-npm packages (`test-preinstall-echo`, `executeFileInBackground` / troll stubs) and excluded zero-security-density PoC stubs (`console.log("hello")`) from `train_mal_real`.
   - Balanced `sendBeacon` 1:1 and added `http://`+`https://` `preinstall` + `// [PACKAGE_META]` `high_major_99+` contrastive pairs.
   - Removed `devDependencies` from package-type inference so `testing_linter` doesn't poison runtime packages, and decoupled `pkg_type_probs` (`win_scale[74:86]=1e6`) from binary MIL.
5. **Non-Saturating MIL & Scout-to-Beast Calibration (`train_v7_1_pipeline.py`):**
   - Centered `RawTop1_t` by `m_center` during MIL training with balanced inverse-class weights and `residual_scale=0.55`, preventing `tanh` saturation and eliminating OOF-vs-live drift.
   - Added linear regression alignment (`scout_bias=3.722, scout_temperature=1.365`) so Tier-1 Scout benign exits share Beast's calibrated probability scale (`MIL ROC-AUC 0.98038 > window-only 0.97841`).
6. **True Linux `VmHWM` RSS Measurement (`eval_v7_1_sandbox.py`):** Replaced inherited `ru_maxrss` with `/proc/self/status` `VmHWM` (`204.3 MB` verified vs `201.23 MB` Windows `PeakWorkingSet64`).
