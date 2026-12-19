# PackGuard Stage 2 — `v8` → `v8.1` → `v8.2` Evolution, Bug Fixes & Live 87.9k npm Results

This document records the complete engineering history of **PackGuard Stage 2 `v8`, `v8.1`, and `v8.2`**: why `v8` was designed, every problem and bug encountered in `v8` and `v8.1`, how each was diagnosed and fixed, the final `v8.2` controlled benchmark results, and the **`87,907`-package live npm full-stack benchmark** combining **Stage 1 (`v6` Compressor)** with **Stage 2 (`v8.2`)**.

---

## 1. Why `v8` Was Built (Problems Inherited from `v7.2` / `v7.3`)

In `v7.2` and `v7.3`, Stage 2 achieved strong recall on clean benchmarks but suffered from three major production blockers:
1. **Benign obfuscation / transform false positives:** On whole-package benign transforms (`500` packages each), `v7.2` flagged **`39.2%`** of `t2_rename` benign packages and **`55.4%`** of `t4_eval_hex` benign packages—meaning the model was over-relying on surface obfuscation patterns instead of malicious behavior.
2. **Slow CPU throughput:** Full-benchmark CPU evaluation took hours (`~11.9 hours` in `v7.2`), too slow for large developer `node_modules` scans.
3. **Weak distillation & calibration drift:** Single-teacher distillation left a wide gap between clean validation and adversarial/obfuscated real-world packages.

### `v8` Architecture
- **1.9B Teacher Ensemble (Stage 1 on GPU):** `ModernBERT-large` (`395M`, BF16) + `Qwen2.5-Coder-1.5B` (LoRA, BF16), ensembled at `w_qwen = 0.60` (`clean_AUC = 0.97486`, `spec@0.5 = 97.47%`, `rec@0.5 = 93.46%`, `rec@99.5% = 89.45%`).
- **Fast 3-Tier CPU INT8 ONNX Funnel (Stage 2 Distillation):**
  - **Tier 1 (`scout6`, `28.7M` params):** Ultra-fast triage filter that early-exits clearly benign and clearly malicious packages.
  - **Tier 2 (`beast6`, `70.6M` params + `NeedleAttentionMIL` + Dual Prototype Bank):** Scores top-`6` windows per package with multi-instance learning attention + prototype similarity.
  - **Tier 3 (`judge12` / Titan, `100.7M` params):** Deep judge invoked only on the uncertain probability band `[0.28, 0.72]`.
- **Training improvements:** Leak-free AST-skeleton deduplication against held-out sets, 1:1 paired whole-package transforms (`t1_format`, `t2_rename`, `t3_pad`, `t4_base64`, `t4_eval_hex`, `ox_identifiers`, `js_obf_arr`) with JS-divergence consistency loss, and paired harmless-stub (`label=0`) vs stub+beacon (`label=1`) supervision.

---

## 2. `v8` Results & What We Faced

### What `v8` Fixed Immediately
- **Held-out Benign (`2,549` pkgs):** `99.57%` specificity (`11` FP, `0.43%` FPR)
- **Whole-Package Benign Transforms (`500` each):** `t2_rename` dropped `39.2%` → **`1.4%`**, `t4_eval_hex` dropped `55.4%` → **`0.4%`**, `ox_identifiers` → **`0.6%`**
- **Real Benign Install-Hook Probes (`14` pkgs, incl. `opencollective-postinstall`):** **`0/14` FP**
- **Pure Harmless Stubs (`1,200` pkgs):** **`0/1,200` FP**
- **Fresh Untouched Held-Out (`1,731` real pkgs):** **`93.22%` recall @ `99.60%` specificity**
- **CPU Speed:** **`257.65 ms` median** batched latency (`389.4 ms` mean), **`35/35` self-test passed**

### Problems Faced in `v8`
1. **Over-suppression of obfuscated/padded/multi-stage loaders:**
   - Because synthetic `syn-stub` (`label=0`) included `eval(Buffer.from(...))` + dead-code padding (`320` lines), while `syn-hybrid` (`label=1`) only included beacons with `os.hostname()`/`process.env`/`child_process` (never plain `eval(decoded) + fetch/https`), `v8` suppressed real-looking loader+beacon fixtures:
     - `known/padded_loader`: **`0.17%`** (`1/600`, Titan flagged `0/451`)
     - `new/split_payload`: **`10.0%`** (`30/300`)
     - `new/obfuscated_loader`: **`35.33%`** (`106/300`)
     - `known/multi_stage`: **`49.50%`** (`297/600`, Titan flagged `0/271`)
2. **Missing malicious-pair teacher-logit rectification:**
   - `train_v8_students.py` clamped augmented benign pairs down to clean benign teacher logits (`1,942` pairs), which made benign transforms rock-solid, **but lacked the symmetric clamp for malicious augmented pairs**. When transforms lowered teacher malware confidence, students learned weaker recall on `known/T2_rename` (`61.51%`), `T3_padding` (`73.21%`), and `T4_base64` (`75.09%`).
3. **High calibration penalty & Tier-1 Scout early-exit leaks:**
   - Student raw `spec@0.5` (`90.96%–92.03%`) forced Stage 3 calibration to set `logit_bias = 2.5282`, and `scout_low_margin = -0.775` allowed **`333` `KNOWN` malware packages** to exit early at Tier 1 before Beast or Titan scored them.
4. **Eval script crash bug:**
   - `eval_v8_sandbox.py` line 328 imported `from metrics_v7_1 import score_package_with_mil_weights` instead of `metrics_v8`, crashing during the final Titan stress audit (after `results.json` was written).

---

## 3. `v8.1` Fixes & What We Faced

### Fixes Applied in `v8.1`
1. **Loader + Network Beacon Augmentation (`train_v8_students.py`):** Appended `1,600` synthetic obfuscated/padded/split/reversed `eval(...) + fetch/https/http` loaders (`label=1`, zero test-set strings) paired with `400` pure harmless padded/unpadded stubs (`label=0`, no network/exec/fs).
2. **Symmetric Malicious-Pair Rectification (`train_v8_students.py`):** Rectified **`1,637` malicious transform pairs** and **`449` augmented malware windows** upward (mirroring the `1,942` benign pairs + `259` benign augs).
3. **5-Epoch Distillation & Stronger FP Weighting:** Increased training from 3 → 5 epochs (`0.40 CE + 0.60 KD`, `fp_weight = 1.85 / 1.80 / 1.35`).
4. **Tighter Tier-1 Scout Exit & Forced Re-Export (`export_calibrate_v8.py`):** Added `--force-export` (preventing stale ONNX reuse), tightened Scout leak cap (`0.45% → 0.10%`, `scout_max_spread = 1.5`, `scout_low_margin = -3.250`), and fixed a device bug where `scout` stayed on CPU after ONNX export (`scout = scout.to(device).eval()`).
5. **Eval Crash Fix (`eval_v8_sandbox.py`):** Fixed `metrics_v7_1` → `metrics_v8` so the full Titan Stress Audit, determinism check, and 1-pkg speed test ran to completion.

### `v8.1` Gains vs Problem Faced
- **Gains:**
  - Tier-1 Scout `KNOWN` leaks dropped **`333 → 70`** (`-79%`)
  - `known/padded_loader` jumped `0.17%` → **`24.00%`** (`+23.83%`)
  - `new/obfuscated_loader` jumped `35.33%` → **`60.00%`** (`+24.67%`)
  - **All 7 whole-package benign transforms `< 1%` FP** (`t2_rename` dropped `1.4%` → **`0.4%`**)
  - Full Titan Stress Audit passed (`Hard Benign FP = 0/50`, `Adversarial Probes = 10/10`, `Determinism = 100/100` with `0` flips, `Single-Pkg 3-Thr = 119.99 ms`, `Peak RSS = 417.5 MB`).
- **Problem Faced in `v8.1` (Checkpoint Selector Bug on `beast6`):**
  - Inspecting the Stage 2 log revealed that `beast6` trained strongly across Epochs 2–5 (`clean_AUC = 0.9665`, `rec@0.5 = 93.91%`, `rec@99.5% = 87.22%`, `t2_mal@99.5% = 87.3%`), **but the composite checkpoint selector over-penalized `t2_ben` (`-0.0005`) and saved undertrained Epoch 1** (`rec@0.5 = 88.11%`, `t2_mal@99.5% = 69.3%`, `t2_ben = 1.3%`)!
  - Exporting Epoch 1 `beast6` dragged `known/T2_rename` down to `47.17%` and `Fresh Untouched Held-Out` recall down to `90.68%`.

---

## 4. `v8.2` Final Fix & Complete Benchmark Comparison

### Fixes Applied in `v8.2`
- Fixed the checkpoint selector in `train_v8_students.py` to prioritize `clean_AUC + 0.14 * rec@99.5% + 0.0008 * t2_mal@99.5% + 0.0004 * hybrid + 0.0003 * split` and penalize undertrained Epoch 1 (`ep == 1 and epochs >= 3`).
- Added `--only-beast` to retrain `beast6` (`fp_weight=1.45, fn_weight=1.05`, `0.45 CE + 0.55 KD`, `2,000` loader+beacon windows) in 11 minutes while reusing the trained `v8.1` `judge12` and `scout6`, then re-exported all 3 INT8 ONNX models (`INT8 parity`: `scout6=0.99990`, `beast6=0.99657`, `judge12=0.99524`) and re-ran full Stage 4 evaluation.

### Side-by-Side Comparison (`v7.2` → `v8` → `v8.1` → `v8.2`)

| Metric | `v7.2` | `v8` | `v8.1` (ep1 beast) | **`v8.2` (final)** |
| :--- | ---: | ---: | ---: | ---: |
| **ROC-AUC (Full Sandbox)** | — | `0.8922` | `0.8922` | **`0.9036`** |
| **Fresh Untouched Held-Out (`1,731` real pkgs)** | — | `93.22%` @ `99.60%` | `90.68%` @ `99.26%` | **`94.07%` @ `99.40%`** |
| **Real Malware excl. 7 wrapper stubs (`17,135`)** | — | `88.08%` (`83.61%` K / `93.33%` N) | `87.06%` (`82.27%` K / `92.67%` N) | **`88.53%` (`83.82%` K / `94.05%` N)** |
| **Held-Out Benign Specificity (`2,549`)** | — | `99.57%` (`11` FP) | `99.49%` (`13` FP) | **`99.45%` (`14` FP)** |
| **`known/T2_rename` Recall** | — | `61.51%` | `47.17%` | **`62.45%`** |
| **`known/mal_known` / `mal_newname`** | — | `80.89%` / `83.65%` | `80.06%` / `83.69%` | **`82.01%` / `84.01%`** |
| **`known/payload_hex` / `payload_base64`** | — | `53.58%` / `53.96%` | `52.45%` / `53.21%` | **`54.34%` / `54.72%`** |
| **Whole-Pkg Benign `t2_rename` FP (`500`)** | `39.2%` | `1.4%` | `0.4%` | **`2.4%`** |
| **Whole-Pkg Benign `t4_eval_hex` FP (`500`)** | `55.4%` | `0.4%` | `0.8%` | **`0.4%`** |
| **Whole-Pkg Benign `ox_identifiers` FP (`500`)** | — | `0.6%` | `0.6%` | **`0.4%`** |
| **14 Real Benign Hook Probes / 1,200 Pure Stubs** | — | `0/14` / `0/1,200` | `0/14` / `0/1,200` | **`0/14` / `0/1,200`** |
| **Hard Disguised Mal (Titan Stress, 50 pkgs)** | — | *(crashed)* | `38.0% → 40.0%` | **`42.0% → 44.0%`** (`0` vetoes) |
| **Self-Test / Determinism / Adversarial Probes** | — | `35/35` / — / — | `35/35` / `100/100` / `10/10` | **`35/35` / `100/100` (`0` flips) / `10/10`** |
| **Single-Pkg 3-Thread Median Speed / Peak RAM** | `~11.9 hr` full | `257.7 ms` batched | `119.99 ms` / `417.5 MB` | **`122.62 ms` / `410.6 MB`** |

---

## 5. Full-Stack Live npm Real-World Benchmark (`87,907` Packages)

To validate the complete two-stage PackGuard pipeline on real-world scale, we built `v8/run_live_200k_benchmark.py` and streamed **`87,907` live npm packages** (drawn randomly from `all-the-package-names`, `4.81M` packages) through:
- **Stage 1:** Native C17 `packguard --mode known -p 32 -q 16 -j 48 -B benign_refs malware_refs` (`v6` Compressor on 48 vCPUs)
- **Stage 2:** `v8.2` 3-Tier Funnel (`Scout6 → Beast6+MIL → Judge12/Titan`, BF16 on NVIDIA RTX PRO 6000 GPU, scoring 100% of Stage-1-flagged packages + a 10% random audit sample of unflagged packages)

| Metric | Result |
| :--- | :--- |
| **Total Live npm Packages Scanned** | **`87,907`** (`25` batches in `72.4 min` = `1,214 pkg/min`) |
| **Stage 1 (`v6` Compressor, 48 vCPUs) Alone** | `9,401 / 87,907` flagged (**`10.69%`** / `89.31%` benign), `24.2 ms/pkg` |
| **Full PackGuard (Stage 1 `v6` + Stage 2 `v8.2`)** | **`450 / 87,907`** flagged (**`0.512%`** / **`99.49%` benign specificity**) |
| **Stage 2 False-Alarm Reduction of Stage 1** | **`95.21%`** (`8,951` of `9,401` Stage-1 alerts eliminated as benign) |
| **Stage 2 (`v8.2`) Standalone Audit (Unflagged npm)** | `86 / 7,828` flagged (**`1.10%`** / **`98.90%` benign specificity**) |
| **Stage 2 GPU Throughput (`17,229` pkgs scored)** | `738.3 s` total (`42.8 ms/pkg` across all 3 tiers) |
| **3-Tier Funnel Usage (`17,229` pkgs)** | Tier-1 Scout Benign `3,852` (`22.4%`) · Tier-1 Scout Mal `12` · Tier-2 Fast Benign `1,444` · Tier-2 Beast MIL `10,962` · Tier-3 Titan Judge `959` (`5.57%` escalation) |

### Notable Real-World Live npm Detections (Flagged by BOTH Stage 1 & Stage 2)
- `fdir1@99.99.2` (`S1_score=0.0000`, `S2_prob=0.9965` — `99.99.x` dependency-confusion pattern)
- `ido-sdk-web@99.99.2` (`S1_score=0.0000`, `S2_prob=0.9951` — `99.99.x` dependency-confusion pattern)
- `rs-lookout-sandbox-poc@1.0.1` (`S1_score=0.6448`, `S2_prob=0.9946` — live security sandbox PoC)
- `zomato-sushi@1.0.0` (`0.9977`), `estore-client@5.0.0` (`0.9970`), `fusionjs-docs@1.0.0` (`0.9968`), `css-snap-target-polyfill@1.0.0` (`0.9967`), `bitcore-payment-protocol-terracoin@1.5.0` (`0.9962`), `mw-test-utils@1.0.0` (`0.9961`), `rojo-rbx@1.4.3` (`0.9953`).

---

## 6. Reproducibility & Hardware Environment
- **Server:** GCP `instance-20261104-165505` (`europe-west10-b`), `NVIDIA RTX PRO 6000 Blackwell Server Edition` (`94.97 GB` VRAM, `188` SMs), `AMD EPYC 9B45` (`48` vCPUs), `176 GiB` RAM, `Ubuntu 22.04.5 LTS` (`Linux 6.8.0-1077-gcp`).
- **ML Stack:** `Python 3.10.12`, `PyTorch 2.9.1+cu129`, `CUDA 12.9`, `cuDNN 91002`, `transformers 5.20.2`, `peft 0.21.3`, `onnx 1.23.2`, `onnxruntime 1.23.2`.
- **Full Model Weights & System Evidence Archive:** Backed up on Google Drive (`ISEF2026/PackGuard_Server_Archive`) and published as the `v2.0-model` GitHub Release asset (`packguard-stage2-v8-onnx.tar.gz`) for one-command installation via `v8/install_model.sh` / `v8/install_model.ps1`.
