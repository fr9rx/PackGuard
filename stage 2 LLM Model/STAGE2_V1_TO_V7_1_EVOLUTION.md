# PackGuard Stage 2 Complete Evolution Guide (`v1` → `v7.1`)

> **Every Architecture Change, Bug Fix, Audit Flaw Resolution & Benchmark Comparison from `v1` to `v7.1`** — written clearly so anyone reviewing the repository can understand what changed in each generation, why it broke or underperformed, how it was fixed, and how the numbers compare.

---

## 1. Plain-English Primer (How Stage 2 Works & Key Terms)

In PackGuard's two-stage pipeline, **Stage 1** scans npm packages using fast compression/hash heuristics (`LZJD`/`NCD`) and flags suspicious candidates. **Stage 2** is the **neural code-understanding filter** that reads the actual JavaScript, TypeScript, shell scripts, and `package.json` install hooks on CPU to separate **true supply-chain malware** from **legitimate developer utilities** (like `husky`, `axios`, or `node-gyp`).

| Term | Plain-English Meaning |
|---|---|
| **BPE Tokenizer (`tokenizer.json`)** | Splits source code into sub-word integer IDs using ModernBERT's vocabulary (`50,368` tokens). Using the exact same tokenizer in training and inference (`tokenizers` Rust library) prevents silent token-ID mismatches. |
| **Sliding Windows (`<= 512` tokens)** | A Transformer can only read `512` tokens at a time. Stage 2 splits large packages into overlapping `512`-token windows across up to `128` files (`max_windows = 64`, including `@tail` slices) so malware hidden deep in a package is still seen. |
| **Static AST De-obfuscation** | Without executing untrusted code, `ast_deobfuscator.py` safely folds split strings (`"child_" + "process"`), decodes Base64/Hex/`zlib` buffers, resolves `_0x` string-array lookups, and decodes XOR/charCode arrays so the neural network sees the hidden payload. |
| **Dead-Code Clone Collapsing** | Attackers pad malware with hundreds of identical dummy functions (e.g., 320 `_pg_pad_N` or `getValueN` functions) to push the real payload out of context. `collapse_repetitive_ast_blocks()` normalizes code shapes and collapses `>= 5` identical repeats down to `2` examples in `< 1 ms`. |
| **Teacher-Student Distillation & LoRA** | We train massive GPU "Teacher" models (`ModernBERT-large` 395M + `Qwen2.5-Coder-3B`) on an RTX PRO 6000 GPU, then teach smaller CPU-friendly "Student" models to mimic their probability distributions. **LoRA** fine-tunes small low-rank adapter matrices with a KL-divergence anchor to fix errors without forgetting prior malware families. |
| **Speculative Two-Tier Cascade** | Instead of running one heavy model on every package, `v7.1` runs tiny **`Nano-Scout`** (`12.88 MB`, 4 layers) first: confident clean code exits in `2–8 ms`; only grey-zone, install-hook, or obfuscated packages escalate to **`Beast-Verifier`** (`77.69 MB`, 8 pretrained `768d` layers). |
| **Prototype Bank & `NeedleAttentionMIL`** | `prototype_bank.npz` stores `4,096` benign + `4,096` malware embedding centroids for `< 0.05 ms` cosine similarity scoring. `NeedleAttentionMIL` aggregates all windows of a package into one calibrated package probability (`raw_top1` anchor + bounded `0.55 * tanh` residual) so a single benign utility file doesn't trigger a false alarm and a single malicious needle isn't diluted by 50 clean files. |
| **Dynamic INT8 ONNX** | Compresses FP32 neural weights to 8-bit integers (`QUInt8`) for fast CPU-only inference via `onnxruntime` (`CPUExecutionProvider`) with zero PyTorch/GPU dependencies. |

---

## 2. Master Comparison Matrix (`v1` → `v7.1`)

| Dimension / Metric | `v1` (2026-10-28) | `v2` (2026-11-04) | `v3` (2026-11-05) | `v4` (2026-11-07) | `v5` (2026-11-10) | `v6` (2026-11-26) | `v7` (2026-11-28) | **`v7.1` (2026-12-02, Final)** |
|---|---|---|---|---|---|---|---|---|
| **Backbone / Inference Model** | `ModernBERT-base` (22L, `149.6M`) | `ModernBERT-base` (22L, `149.6M`) | `ModernBERT-base` (22L, `149.6M`) | `Nano-V4` (4L, `384d`, `12.17M`) | `Nano-V5` (4L, `384d`, `8.75M`) | `Nano-V6` (6L, `384d`, `13.65M`) | `RoPEStudentV7` (6L `768d` pretrained) | **Cascade: `Nano-Scout` (4L `384d`, `12.9M`) + `Beast-Verifier` (8L `768d` pretrained, `80.6M`)** |
| **ONNX Disk Size** | `254.3 MB` | `254.3 MB` | `~254 MB` | `11.83 MB` | `8.50 MB` | `13.21 MB` | `39.41 MB` | **`12.88 MB` Scout + `77.69 MB` Beast** (`63.75 MB` `.tar.gz`) |
| **Runtime Peak RAM (CPU)** | `> 254 MB` | `~254 MB` | `254.3 MB` | `28.4 MB` | `< 28 MB` | — | — | **`204.3 MB` Linux (`VmHWM`) / `201.23 MB` Windows** (vs `3,072 MB` budget) |
| **Rules / Allowlist Overrides** | Yes | Yes | Yes (caused `76%` of FPs) | Yes | Yes (regex fast-path) | **None (`false`)** | **None (`false`)** | **None (`false`, 100% Pure Neural)** |
| **Tokenizer at Inference** | Real BPE | Real BPE | Real BPE | Hash (`fast_cpu_tokenize`) | Hash (`fast_cpu_tokenize`) | **Real ModernBERT BPE** | **Real ModernBERT BPE** | **Real ModernBERT BPE (`no_truncation()` + exact `<=512` slice)** |
| **ROC-AUC (`22,684` pkgs)** | — | — | `0.886` (final) | — | `0.27–0.39` (network-only) | `0.97768` | **`0.99131`** | **`0.98038`** (`MIL > 0.97841` raw; **`0.99075`** on `fresh_heldout_v7_1`) |
| **Benign Specificity (`2,549`)** | `64.0%` (`36%` FPR) | `99.48%` (val) | `84.7%` (`390` FPs) | — | `72.0%` (`n=500` sample) | `96.59%` (`87` FPs) | `98.90%` (`28` FPs) | **`99.14%` (`22` FPs @ `0.50`) / `99.61%` (`10` FPs @ `0.62`)** |
| **`known` Malware Recall (`11,050`)** | — | — | `79.8%` | — | — | `86.06%` | **`91.86%`** | **`85.07%`**\* (`9,400/11,050`; excl. 600 neutered stubs: `90.0%`) |
| **Zero-Day `new` Recall (`9,085`)** | — | — | `84.7%` | — | — | `85.71%` | `92.90%` | **`94.66%` (`8,600/9,085`)** |
| **Overall Recall (`20,135`)** | — | — | `82.0%` | — | `93.9%` (`n=1,350`, regex) | `85.91%` | **`92.33%`** | **`89.40%`**\* (`93.34%` on `19,235` actual-payload malware) |
| **1-Pkg 3-Thr Latency (Mixed / Benign)** | Slow (`8192`-tok) | `16.35 ms` | `844 ms` | `0.42 ms` (fast-path) | `5 ms` (regex) | `69 ms` / `305 ms` | `171 ms` / `875 ms` | **`77.22 ms` / `574.85 ms`** (`2.2×` faster mixed vs `v7`) |
| **Outputs & Explainability** | Binary | Binary | Binary | Binary + 4 MITRE | Binary + 4 MITRE | Binary | Binary + 8 Tactics | **Binary + Calibrated `threat_percent` + 5 `risk_level` + 12-Class `package_type` + 8 Tactics + `tier_used`** |

---

## 3. Version-by-Version Evolution: What Changed, What Broke & How It Was Fixed

### `v1` — Baseline `ModernBERT-base` Classifier (2026-10-28, PR `#16`–`#17`)
- **Built:** Fine-tuned `ModernBERT-base` (`149.6M` params, `8,192` context) on `900` packages (`765` train / `135` val) on a Tesla T4 GPU; exported to `254.3 MB` INT8 ONNX.
- **What Broke:** `100%` val accuracy hid a **36% real-world false-alarm rate** because prompts leaked `Stage1 Min NCD: {score}` (synthetic malware had low NCD `0.015–0.185` vs benign `0.30–0.94`). Zero obfuscation (`T1–T4`) coverage and very slow `8,192`-token CPU inference.

### `v2` — Leak-Free Formatting, 48-Core Harvest & Bias Baking (2026-11-04, PR `#20`–`#27`)
- **Fixes from `v1`:**
  - Stripped Stage 1 NCD numbers and package names in `text_formatter.py`; unified `package.json` + `install_scripts.txt` into `// [INSTALL_SCRIPTS]`.
  - Replaced smallest-byte file sorting (which fed harmless 75-byte TypeScript `__esModule` shims as `label=1`) with suspicion-ranked 8 KiB chunk selection.
  - Scaled corpus to `13,000` raw packages (`47,315` examples, `1,844` hard-benign npm packages) and calibrated `tau = 0.70` directly into `classifier.bias`, cutting val FPR from `36%` → `0.52%`.
- **Remaining Gaps:** Single `1,024`-token window missed backdoors past byte `3,200`; `T2` identifier mangling dropped standalone `T2` recall to `56.3%` test / `68.0%` val; flagged `timezone-name-offsets@1.0.2`.

### `v3` — `T2` De-Anonymizer, Multi-Window Pooling & `STAGE2_V3_FLAWS.md` (2026-11-05, PR `#28`)
- **Fixes from `v2`:** Added head/middle/tail sliding-window pooling and length-based `T2` module de-anonymization (`len=13` → `child_process`, `len=5` → `https`), eliminating `20/20` Stage 1 `v6` false alarms.
- **Audit Flaws Discovered ([`docs/STAGE2_V3_FLAWS.md`](../docs/STAGE2_V3_FLAWS.md)):**
  1. **Rule-layer overrides caused 76% of benign FPs (`390/2,549 = 15.3%` FPR)** and hid evasive malware (`0%` on `stream_clone` and `credential_harvest`).
  2. **Filename-header shortcut (`dist/foo.js` vs `dist__foo.js`)** caused `79.5%` FPR on flattened held-out zips.
  3. **Low coverage (`47%` of benign code) & `844 ms` median latency** on 3 vCPUs (vs `16.5 ms` claimed).
  4. **Validation leakage** across package variants.

### `v4` — `Nano-INT8` SVD Distillation & MITRE Attribution (2026-11-07, PR `#29`)
- **Fixes from `v3`:** Compressed `149.6M` → `12.17M` params (`11.83 MB` ONNX) via **Rank-128 SVD** embeddings + 4L `384d` Student, added `ast_deobfuscator.py` (`T5–T8`), and 4 MITRE ATT&CK heads.
- **Bugs Uncovered:** Shell/DOM exfiltration gap (`88.49%` on `T1/T3/T4`), over-broad `T2` early-return guard (`68.35%` on `T2`), static `[1, 256, 6, 64]` ONNX reshape forcing padding on short files, and missing `T9–T12` unfolding.

### `v5` — `< 8.5 MB` Dynamic ONNX & `STAGE2_V5_FLAWS.md` (2026-11-10, PR `#30`)
- **Fixes from `v4`:** Rank-80 SVD (`8.75M` params, `8.498 MB` ONNX), dynamic `(batch_size, seq_len)` attention axes, and `T9–T12` polyglot/WASM/stego/time-bomb unfolding.
- **Audit Flaws Discovered ([`docs/STAGE2_V5_FLAWS.md`](../docs/STAGE2_V5_FLAWS.md)):**
  1. **Broken neural network (`AUC = 0.27–0.39`):** Inference used FNV-1a hash tokenization (`fast_cpu_tokenize()`) instead of ModernBERT BPE, while training read an unshuffled head of the corpus.
  2. **Regex short-circuiting:** `is_v5_false_alarm_benign()` and fast-path rules decided ~80% of packages, flagging `git rev-parse`, `.me`/`.pro` URLs, and `while (true)`, causing `28.0%` benign FPR (`140/500`).

### `v6` — Pure Neural Redesign (2026-11-26, PR `#32`)
- **Fixes from `v3`/`v5`:**
  - Removed **every** regex verdict override and allowlist (`rules_override: false`).
  - Enforced real ModernBERT BPE tokenization (`tokenizer.json`), unified `record_builder.py`, path-neutral headers (`// [JS_CODE]`), and zero-leakage name/fingerprint deduplication.
  - Raised network-only ROC-AUC from `0.27–0.39` → **`0.97768`** and benign specificity on `2,549` packages to **`96.59%` (`87` FPs)** at `69 ms` median latency.
- **Gaps Identified in `v6`:**
  - `87` FPs (`3.41%` FPR) still too noisy; `384d` random-init student collapsed on `known/encoded_loader` (`1.17%`), `new/split_payload` (`5.33%`), `new/eval_decode` (`19.33%`), `new/stream_clone` (`37.67%`), `known/T2_rename` (`48.49%`), and `new/crypto_miner` (`64.67%`).
  - `_pg_pad_` padding shortcut (`100%` FP on padded benign) and `T4_eval_b64` (`95.2%` FP) / `_0x` (`45.2%` FP) shortcuts.

### `v7` — Pretrained RoPE Student, Static AST Folder & 25-Feature MIL (2026-11-28, PR `#33` & `docs/STAGE2_V7_FLAWS.md`)
- **Fixes from `v6`:**
  - Transferred 6 pretrained `768d` layers + Rank-160 SVD embeddings from `ModernBERT-base`, distilled from `ModernBERT-large` (395M) + KL-anchored LoRA (`39.41 MB` INT8).
  - Upgraded `ast_deobfuscator.py` (folding multi-variable splits, `_0x` tables, XOR/URI/reversed Base64) and added a 25-feature `PackageMILAggregator`.
  - Pushed ROC-AUC to **`0.99131`**, overall recall to **`92.33%`** (`new` `92.90%`), benign specificity to **`98.90%` (`28` FPs)**, and fixed `split_payload` (`100%`), `crypto_miner` (`100%`), and `T2_rename` (`94.0%`).
- **Remaining Flaws Found in [`docs/STAGE2_V7_FLAWS.md`](../docs/STAGE2_V7_FLAWS.md):**
  1. **Benign Transform Shortcuts:** `T2` full renaming (`identifiers + strings + numbers`) flagged **`73.4%` (`367/500`)** of benign packages, `T4 eval(Buffer.from(..., 'base64'))` flagged **`99.2%` (`496/500`)**, and `_0x` identifiers flagged **`53.6%` (`268/500`)**.
  2. **MIL Recall Regressions:** `T3_padding` collapsed to **`50.9%`** (320 dead functions pushed payloads out of 12 windows), `stream_clone` **`55.0%`**, `mal_encoded` **`66.5%`**, plus drops in `mal_shape`, `mal_scripts`, `mal_newver`, `mal_stream`, `dns_beacon`, `env_dump`, and `webhook_exec`.
  3. **Speed & Coverage Regressed:** Latency slowed `2.5×` (`69 ms → 171 ms` mixed, `305 ms → 875 ms` benign on 3 vCPUs); `78.9%` of benign packages had windows chopped at 512 tokens (`53.8%` code coverage).
  4. **Untested Real Benign Install Hooks & No Code-Shape Leakage Guard:** `opencollective-postinstall` scored `0.779` (flagged); `138` test code shapes slipped past name/fingerprint checks; held-out set consulted by patches.

---

## 4. How `v7.1` Solves Every `docs/STAGE2_V7_FLAWS.md` Issue (`v6` → `v7` → `v7.1`)

### A. Transformed-Benign Shortcuts Eliminated (`n=500` Stress Test)

| Benign Sample Transform (`n=500`) | `v6` (`0.945`) | `v7` (`0.50`) | **`v7.1` (`0.50`)** | What Changed in `v7.1` |
|---|---:|---:|---:|---|
| Unchanged benign | `3.6%` (`18`) | `1.6%` (`8`) | **`0.4%` (`2`)** | Symmetric real + transformed training (`12,225` real benign) |
| `T1`: `/* reformatted */` + indent | `3.2%` (`16`) | `1.0%` (`5`) | **`0.6%` (`3`)** | Unified `record_builder.py` whitespace normalization |
| `T2`: Full ident + string + number rename | `17.8%` (`89`) | `73.4%` (`367`) | **`0.4%` (`2`)** | **183× fewer FPs:** symmetric `transform_t2_full_obf` on benign & malware |
| `T3`: 320 `_pg_pad_N` dead functions | `100.0%` (`500`) | `1.0%` (`5`) | **`0.4%` (`2`)** | `collapse_repetitive_ast_blocks()` removes padding before inference |
| `T3`: 320 neutral `getValueN` functions | `62.8%` (`314`) | `0.2%` (`1`) | **`0.4%` (`2`)** | Structural skeletonizer (`I`/`S`/`N`) needs zero hardcoded names |
| `T4`: Whole file in `eval(Buffer.from b64)` | `95.2%` (`476`) | `99.2%` (`496`) | **`0.6%` (`3`)** | **165× fewer FPs:** full-blob AST decoder + symmetric benign `T4` pairs |
| `_0x` hex identifiers | `45.2%` (`226`) | `53.6%` (`268`) | **`0.4%` (`2`)** | **134× fewer FPs:** symmetric `javascript-obfuscator` + `_0x` benign pairs |

### B. All 11 `v7` Recall Regressions Recovered & Category Comparison

| Category | `v6` (`0.945`) | `v7` (`0.50`) | **`v7.1` (`0.50`)** | `v7 → v7.1` |
|---|---:|---:|---:|---:|
| `new/stream_clone` | `38.0%` | `55.0%` | **`100.0%`** | **`+45.0%`** |
| `known/T3_padding` | `100.0%` | `50.9%` | **`80.0%`** | **`+29.1%`** |
| `new/mal_encoded` | `96.2%` | `66.5%` | **`85.8%`** | **`+19.3%`** |
| `new/mal_scripts` | `86.3%` | `78.9%` | **`90.0%`** | **`+11.1%`** |
| `new/env_dump` | `70.7%` | `90.3%` | **`100.0%`** | **`+9.7%`** |
| `new/dns_beacon` | `100.0%` | `89.7%` | **`100.0%`** | **`+10.3%`** |
| `new/mal_shape` | `85.9%` | `76.1%` | **`86.3%`** | **`+10.2%`** |
| `new/mal_stream` | `84.4%` | `81.3%` | **`89.2%`** | **`+7.9%`** |
| `known/mal_newver` | `85.7%` | `79.1%` | **`86.8%`** | **`+7.7%`** |
| `new/webhook_exec` | `100.0%` | `94.3%` | **`100.0%`** | **`+5.7%`** |
| `known/mal_scripts` | `89.4%` | `87.7%` | **`92.7%`** | **`+5.0%`** |

> **Why `known/encoded_loader` (`0/600`) & `new/eval_decode` (`46/300`) differ from `v7`:** In `v6`/`v7`, `T4` Base64 wrappers triggered a `99.2%` false-alarm shortcut, so those two synthetic categories got `100%` without the model reading the decoded payload. In `v7.1`, `extract_full_decoded_code_blobs()` unfolded them and revealed they wrap a harmless `"use strict"; module.exports = { fixture, ok: true };` stub (`known/encoded_loader` has no `eval()` at all). Excluding those `900` neutered benign-stub fixtures, `v7.1` catches **`93.34%` (`17,954/19,235`)** of actual-payload malware at **`99.14%` benign specificity**.

### C. Coverage, Speed, Install Hooks, Zero-Leakage & Frozen Validation

1. **Whole-Package BPE Coverage (`53.8% → 80.0%`, 0% mid-window truncation):** Raised limits (`max_files=128`, `max_windows=64`) and replaced character slicing with exact `<= 512` BPE token slicing (`tokenizer.no_truncation()`).
2. **2.2× Faster Latency (`171 ms → 77.22 ms` mixed, `875 ms → 574.85 ms` benign on 3 threads):** Speculative `Nano-Scout` (`4L x 384d`) + `Beast-Verifier` (`8L x 768d`, `max_k=10`) cuts mixed median latency more than in half while using only **`204.3 MB` Linux `VmHWM` / `201.23 MB` Windows Peak Working Set**.
3. **Real Benign Install Hooks Tested (`99.33%` specificity):** Harvested `3,334` real npm packages with lifecycle scripts, audited `300` unseen hook packages (`2/300` FPs = **`99.33%` specificity**), and verified **`0/14`** common hook probes (`opencollective-postinstall` dropped from `0.779` flagged in `v7` → **`0.228` benign**).
4. **AST-Skeleton Leakage Guard + Frozen Held-Out Set:** `compute_ast_skeleton_hashes()` normalizes identifiers/strings/numbers and strips padding stubs—blocking **`2,557`** disguised overlap candidates—and froze a brand-new `1,731`-package `fresh_heldout_v7_1` set (**`0.99075` ROC-AUC, `93.64%` recall, `98.73%` spec, `ECE=0.02981`**).

---

## 5. Internal `v7.1` Engineering Bug-Fix Log (Runs 1 → 5B)

During `v7.1` development on the RTX PRO 6000 VM, five iterative runs caught and resolved critical issues before release:
1. **Silent 512-Token Truncation (`stage2_filter.py`):** `enable_truncation(512)` silently chopped >1.5 KB files before window slicing; fixed via `tokenizer.no_truncation()` (`Run 3`).
2. **Base64 Wrapper Crowding & 16 KB Cap (`ast_deobfuscator.py` & `record_builder.py`):** Raised decode cap to `262 KB`, added `extract_full_decoded_code_blobs()`, capped raw Base64 wrappers to `1` window, and sorted windows by priority descending (`Run 4`).
3. **Short-Skeleton Clone Collapsing (`record_builder.py`):** Extended `collapse_repetitive_ast_blocks()` to collapse repetitive 10–13 char statement skeletons (`const alpha0 = "bravo-123";`), jumping `new/stream_clone` to **`100.0%`** (`Run 4`).
4. **Dataset Hygiene (`prepare_v7_1_dataset.py`):** Filtered live-npm contamination (`test-preinstall-echo`, `executeFileInBackground` dropper `axios-middlware`) and excluded zero-security-density PoC stubs (`console.log("hello")`) from `train_mal_real`; removed `devDependencies` from `infer_pkg_type_id` and decoupled `pkg_type_probs` (`win_scale[74:86]=1e6`) from binary MIL (`Runs 4–5`).
5. **Non-Saturating MIL & Scout-to-Beast Alignment (`train_v7_1_pipeline.py`):** Centered `RawTop1_t` by `m_center` with balanced inverse-class weights and `residual_scale=0.55`, and fit linear `(scout_bias=3.722, scout_temperature=1.365)` so Tier-1 Scout exits align with Beast's probability scale—lifting `MIL ROC-AUC` (`0.98038`) cleanly above `window_only` (`0.97841`) (`Run 5`).
6. **Pretrained `768d` `beast8` + True `VmHWM` RSS (`model_v7_1.py` & `eval_v7_1_sandbox.py`):** Upgraded `beast8` from random-init `512d` to pretrained `768d x 8L` ModernBERT (`copied_layer_indices=[0,3,6,9,12,15,18,21]`, `svd_energy=1.0`) and replaced Linux `fork+exec`-inherited `ru_maxrss` with `/proc/self/status` `VmHWM` (`204.3 MB`) (`Run 5B`).

---

## 6. Quick Start (`v7.1`)

```bash
# Install ONNX Cascade + Prototype Bank + Tokenizer (verified SHA-256)
bash "stage 2 LLM Model/v7.1/install_model.sh"
# Windows: powershell -ExecutionPolicy Bypass -File "stage 2 LLM Model/v7.1/install_model.ps1"

# Verify 5/5 local tests and 20/20 CPU cascade probes
python "stage 2 LLM Model/v7.1/test_v7_1_local.py"
python "stage 2 LLM Model/v7.1/stage2_filter.py" --self-test
```

See [`v7.1/README.md`](v7.1/README.md) for full `results.json` / `audit_report.json` tables and JSON output schema (`threat_percent`, `is_harmful`, `risk_level`, `package_type`, `package_type_top3`, `predicted_tactic`, `tier_used`).

---

## `v7.2`: 3-Tier Speculative Cascade (`Titan-Judge` 398M) & Dense Dual Prototype Bank

- **Why `v7.2` was built:** Put the `3.0 GB` server RAM budget to work with a 3rd heavy-reasoning tier (`Titan-Judge`, `28L x 1024d` `ModernBERT-large` `398M`, `385.61 MB` INT8 ONNX) + a `32,768`-benign / `6,500`-malware dual `float16` prototype bank (`8.64 MB`) + `128,000`-entry LRU window cache, while keeping median speed fast via `Nano-Scout` early exits (`59.9%` `dev_val` clean-benign exit).
- **Zero-leakage `DoRA + rsLoRA` (`r=64, alpha=16`) & balanced `pkg_type_head`:** Patched strictly on `train_ids` with `dev_val` acceptance gates, lifting `fresh_heldout_v7_1` `pkg_type_top1_acc_pct` (`39.57% → 42.29%`), plus legacy `new Buffer` and 2-element array-join de-obfuscation in `ast_deobfuscator.py` (`22/22` self-tests).
- **Measured `22,684`-package sandbox results:**
  - **Benign Specificity (`2,549` pkgs):** **`99.61%` (`10` FPs @ `0.50`)**, **`99.80%` (`5` FPs @ `0.62`)**, **`100.00%` (`0` FPs @ `0.80`)** — cutting `v7.1` false alarms in half.
  - **Transformed-Benign Stress Tests (`n=500` × 7):** **`0.0%` FP** on 6 of 7 transforms (`unchanged`, `t2_full_rename`, `t3_320_pg_pad`, `t3_320_neutral`, `t4_eval_b64`, `ox_identifiers`) and **`0.4%`** on `t1_reformat`.
  - **Unseen Audits:** `fresh_unseen_audit` **`99.46%` specificity** (`8/1495` FPs, **`1/300` install-hook FP**); `fresh_heldout_v7_1` **`0.99157` ROC-AUC**, **`99.47%` specificity**, **`0.94828` F1**, **`ECE = 0.02416`**.
  - **3-Tier Memory (`VmHWM`):** **`743.52 MB`** (`0.73 GB`, `4×` below the `3.0 GB` limit). See [`v7.2/README.md`](v7.2/README.md).


---

### `v7.3` — 3-Stage Funnel, Decoded-Literal Redaction & PR `#38` Hardening (Latest)
- **What Changed:** Built directly to close every gap in `docs/stage2-v7.3-suggestions.md` (PR `#38`): lowered short-stub AST decode thresholds (`120 -> 32`), added `redact_decoded_literals()` (`[DECODED_HEX]` / `[DECODED_B64]`), trained WiSE-FT DoRA `Beast` (`alpha=0.50`) + rsLoRA `Titan` (`alpha=1.00`) on `common.py`-exact `T2_rename`, `_0x`, `javascript-obfuscator`, and `split_payload` augmentations, added guarded Scout benign exit (`scout_max_spread=2.5`) + sequential Tier-3 early-stop (`0.18`/`0.82`), and calibrated `tier3.cal_bias = 1.367277` strictly on full `dev_val_clean` (`2,882` pkgs).
- **Measured Impact (`22,684`-pkg benchmark, AMD EPYC 9B45 + Windows 11 verification):**
  - **Benign Specificity (`0.50`):** **`99.33%`** (`17/2,549` FPs, down from `24` in `v7.2`; `11` FPs @ `0.62`, `4` FPs @ `0.80`).
  - **`common.py` Obfuscated Benign FPs:** **`T2_rename` dropped from `39.2%` to `0.8%` (`4/500`)** (49x reduction), **`_0x` dropped from `4.4%` to `0.2%` (`1/500`)**, and all 7 transforms are `<= 0.8%`.
  - **Harmless Wrapper Stubs:** **`0/1,200`** primary stubs and **`0/3,000`** across all 7 harmless wrapper-stub categories (`89.88%` recall on the `17,135` true non-stub malware packages; `81.34%` on `18,935` excluding only the 3 primary stubs).
  - **Tier Routing & Titan Audit:** `Scout` cleared `17` malware (`0` new), `Titan` escalation dropped from `24.1%` to **`10.95%`**, Titan hard-benign stress audit **`0/50` FPs**, **`10/10`** adversarial probes, **`31/31`** self-test.
  - **Speed & Memory:** `178.00 ms` mixed median, **`655.67 MB`** Windows 3-thread `PeakWorkingSetSize` (`819.47 MB` Linux `VmHWM`). See [`v7.3/README.md`](v7.3/README.md).
