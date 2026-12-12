# PackGuard Stage 2 `v7.3` — 3-Stage Funnel (`Nano-Scout` + `Beast-Verifier` + `Titan-Judge`)

`v7.3` is a **100% pure-neural (`rules_override: false`), CPU-only (`CPUExecutionProvider`)** npm supply-chain malware classifier built to close the gaps identified in `docs/stage2-v7.3-suggestions.md` (PR `#38`) while keeping memory far below the `3.0 GB` ceiling (`655.67 MB` Windows `PeakWorkingSetSize`, `819.47 MB` Linux 3-thread `VmHWM`).

---

## 1. Key Improvements in `v7.3` vs `v7.2`

| Metric / Audit Gate | `v7.2` (PR `#38` Baseline) | `v7.3` (Measured) |
|---|---|---|
| **Benign Specificity (`0.50`)** | `99.06%` (`24/2,549` FPs) | **`99.33%` (`17/2,549` FPs)** |
| **Benign Specificity (`0.62`)** | `99.33%` (`17/2,549` FPs) | **`99.57%` (`11/2,549` FPs)** |
| **Benign Specificity (`0.70`)** | `99.53%` (`12/2,549` FPs) | **`99.65%` (`9/2,549` FPs)** |
| **Benign Specificity (`0.80`)** | `99.76%` (`6/2,549` FPs) | **`99.84%` (`4/2,549` FPs)** |
| **Self-Test Probes** | `22/22` | **`31/31`** (incl. short hex/b64 stubs, dev-word hook tricks, `common.py` `T2_rename`) |
| **`common.py` `T2_rename` Benign FP** | `39.2%` (`196/500`) | **`0.8%` (`4/500`) — 49x reduction** |
| **`common.py` `_0x` Identifiers FP** | `4.4%` (`22/500`) | **`0.2%` (`1/500`) — 22x reduction** |
| **All 7 `common.py` Benign Transforms** | up to `39.2%` | **`0.2% – 0.8%`** (every transform `< 1.0%`) |
| **Harmless Stub Fixtures (`1,200` primary)** | `1,200/1,200` flagged (`100%` FP) | **`0/1,200` (`0.00%`)** |
| **All 7 Wrapper-Only Stub Categories (`3,000`)** | `3,000/3,000` flagged | **`0/3,000` (`0.00%`)** |
| **`14` Benign Hook Probes (`opencollective` etc.)** | `0/14` | **`0/14`** |
| **Fresh Unseen Benign (`1,495` / `300` hooks)** | `10` FPs / `1` hook FP | **`12` FPs (`99.20%`) / `1` hook FP (`99.67%`)** |
| **Fresh Untouched Held-Out (`1,731`)** | `99.47%` Spec / `94.83%` F1 | **`99.20%` Spec / `93.22%` MIL Recall** (`0.99068` ROC-AUC) |
| **Scout Benign Exits on Malware** | `25` (`11` known + `14` new) | **`17` (`17` known + `0` new)** |
| **Titan Escalation Rate (`22,684` pkgs)** | `24.1%` | **`10.95%` (`2,484/22,684`)** |
| **Titan Hard-Benign Stress Audit (`50` pkgs)** | not measured | **`0/50` FPs** |
| **Adversarial Pressure Probes (`10`)** | not measured | **`10/10` passed** |
| **Single-Pkg 3-Thread Latency (`mixed_med`)** | `177.26 ms` (EPYC) | **`178.00 ms`** (`benign_med = 594.08 ms`, `malware_med = 52.08 ms` on AMD EPYC 9B45) |
| **Peak RAM (3-Tier, 3-Thread)** | `743.52 MB` Linux `VmHWM` | **`655.67 MB`** Windows `PeakWorkingSetSize` / **`819.47 MB`** Linux `VmHWM` |

> **Hardware Note:** Full `22,684`-package sandbox numbers and `single_pkg_3thr_latency_ms` were measured on **AMD EPYC 9B45** (`cpu_model` recorded in `results.json`). End-to-end installer, `5/5` unit tests, `31/31` self-test, and `655.67 MB` `PeakWorkingSetSize` were verified locally on Windows 11.

---

## 2. Architecture: 3-Stage Funnel & AST Redaction

1. **Static AST De-obfuscator (`ast_deobfuscator.py` & `record_builder.py`):**
   - Lowered minimum decoded literal length (`120 -> 32`, nested `80 -> 32`, explicit call candidate `48 -> 32`) and hex ratio threshold (`0.18`) so short `Buffer.from(..., 'hex'|'base64')` stubs are decoded into `#decoded` windows (`priority=950`).
   - Added `redact_decoded_literals()`: replaces already-decoded raw hex/base64 blobs (`>= 48` chars) in the host file with `[DECODED_HEX]` / `[DECODED_B64]`, preventing the encoder from scoring raw hex/base64 entropy instead of the decoded payload.
2. **Tier-1 `Nano-Scout` (`12.88 MB`, `4L x 384d` INT8):**
   - Scans up to `48` windows per package.
   - **Malware-first exit:** exits immediately as `tier1_scout_malware` when `top1` exceeds `tau_scout_high` (`35.62%` of the 22,684-package benchmark with `0` benign FPs).
   - **Guarded benign exit (`_can_scout_benign_exit`):** requires `p_scout <= tau_scout_low`, zero install hooks, zero `#decoded` windows, and logit spread `<= 2.5`.
3. **Tier-2 `Beast-Verifier` (`77.69 MB`, `8L x 768d` ModernBERT, WiSE-FT `alpha=0.50` DoRA soup, INT8):**
   - Scores up to `max_k_beast = 8` windows with pinned slots for `is_install` and `#decoded` windows.
   - Top-2 fast-benign exit (`tier2_beast_fast_benign`) when top-2 windows are strongly benign (`0` new-malware misses, `3` known misses).
   - Full `NeedleAttentionMIL` (`92`-dim window features + `32k` dense cosine prototype bank).
4. **Tier-3 `Titan-Judge` (`385.61 MB`, `28L x 1024d` `ModernBERT-large` 398M, rsLoRA `r=32`, INT8):**
   - Invoked only in the borderline band `p_beast in [0.30, 0.70]` (`10.95%` of packages).
   - Sequential scoring of up to `max_k_judge = 2` windows with decisive early-stop (`<= 0.18` / `>= 0.82`) and `1500 ms` timeout budget.
   - Calibrated strictly on full `dev_val_clean` (`2,882` packages, zero held-out leakage) to `cal_bias = 1.367277` (`99.77%` dev specificity).

---

## 3. Full `22,684`-Package Benchmark Breakdown (`threshold = 0.50`)

### Transparency Note on Harmless Wrapper-Only Stub Fixtures
In addition to the `1,200` primary harmless stub fixtures noted in PR `#38` (`known/encoded_loader` 600, `new/eval_decode` 300, `new/hex_loader` 300), inspecting the raw fixture files in `test-sets` showed that `4` additional categories (`known/multi_stage` 600, `known/padded_loader` 600, `new/obfuscated_loader` 300, `new/obfuscated` 300 = `1,800` packages) also decode to the exact same harmless placeholder (`"use strict"; const fixture = "pg-fixture-..."; module.exports = { fixture, ok: true };`). Because `v7.3` decodes and redacts wrappers before scoring, it scores **`0/3,000`** on all 7 harmless wrapper-stub categories. Both denominators are reported below:

- **Overall (`22,684` pkgs):** `ROC-AUC = 0.94885` | Benign Spec = **`99.33%`** (`17/2,549` FP) | Precision = `99.89%`
- **Real Malware excluding 3 primary stubs (`18,935` pkgs, 1:1 with `v7.2`):** **`81.34%`** (`known 76.13%`, `new 87.74%`, `0/1,200` stubs flagged)
- **Real Malware excluding all 7 harmless wrapper stubs (`17,135` pkgs):** **`89.88%`** (`known 86.01%` on `9,250`, `new 94.42%` on `7,885`, `0/3,000` stubs flagged)

### Full-Set Tier Routing Breakdown (`22,684` pkgs)

| Tier Exit | Benign (Flagged) | Known Mal (Flagged) | New Mal (Flagged) | Total (% of 22,684) |
|---|---:|---:|---:|---:|
| `tier1_scout_benign` | `42` (`0`) | `17` (`0`) | `0` (`0`) | `59` (`0.26%`) |
| `tier1_scout_malware` | `0` (`0`) | `3,736` (`3,736`) | `4,345` (`4,345`) | `8,081` (`35.62%`) |
| `tier2_beast_fast_benign` | `215` (`0`) | `3` (`0`) | `0` (`0`) | `218` (`0.96%`) |
| `tier2_beast_mil` | `2,208` (`8`) | `5,256` (`3,143`) | `4,378` (`2,941`) | `11,842` (`52.20%`) |
| `tier3_titan_judge` | `84` (`9`) | `2,038` (`1,077`) | `362` (`159`) | `2,484` (`10.95%`) |

### Pinned-Scout Threshold Sweep

| Threshold | Benign FPs (`2,549`) | Benign FPR | Real Mal Recall (No 3 Stubs, `18,935`) | Real Mal Recall (No 7 Stubs, `17,135`) | Stubs Flagged |
|---:|---:|---:|---:|---:|---:|
| `0.30` | `42` | `1.65%` | `83.16%` | `91.90%` | `0/3,000` |
| `0.40` | `26` | `1.02%` | `82.51%` | `91.18%` | `0/3,000` |
| **`0.50` (default)** | **`17`** | **`0.67%`** | **`81.34%`** | **`89.88%`** | **`0/3,000`** |
| `0.62` | `11` | `0.43%` | `80.35%` | `88.79%` | `0/3,000` |
| `0.70` | `9` | `0.35%` | `78.87%` | `87.15%` | `0/3,000` |
| `0.80` | `4` | `0.16%` | `70.49%` | `77.90%` | `0/3,000` |

### `common.py` Transformed-Benign Audit (`500` pkgs each)

| Transform | `v7.2` FP Rate | `v7.3` FP Count | `v7.3` FP Rate | Median Prob |
|---|---:|---:|---:|---:|
| `unchanged` | `0.4%` | `3/500` | **`0.6%`** | `0.01041` |
| `t1_format` | `0.2%` | `2/500` | **`0.4%`** | `0.01199` |
| `t2_rename` | `39.2%` | `4/500` | **`0.8%`** | `0.05011` |
| `t3_pad` | `0.4%` | `2/500` | **`0.4%`** | `0.01434` |
| `t4_base64` | `0.8%` | `3/500` | **`0.6%`** | `0.01608` |
| `t4_eval_hex` | `1.4%` | `4/500` | **`0.8%`** | `0.01756` |
| `ox_identifiers` | `4.4%` | `1/500` | **`0.2%`** | `0.01388` |

### Titan Stress Audit (`audit_report.json`)
- **Hard Benign (forced Titan, `50` pkgs):** **`0/50` FP** (`beast_vs_titan_fp_flips = 1`)
- **Hard Disguised Malware (`50` pkgs):** `Beast = 54.0%`, `TitanFused = 50.0%` (`rescues = 2`, `vetoes = 4`)
- **Adversarial Pressure Probes (`10`):** **`10/10` passed** (`Titan median = 180.76 ms`, `p95 = 732.89 ms`)

---

## 4. Quick Start & CLI Usage

See [`MODEL_DOWNLOAD.md`](MODEL_DOWNLOAD.md) for checksums and installation.

```bash
# 1. Download & verify INT8 ONNX bundle
bash "stage 2 LLM Model/v7.3/install_model.sh"

# 2. Run 31-probe CPU self-test
python "stage 2 LLM Model/v7.3/stage2_filter.py" --self-test

# 3. Scan a folder of npm packages (supports adaptive passes & borderline audit)
python "stage 2 LLM Model/v7.3/stage2_scan_folder.py" --dir /path/to/packages --adaptive-passes --audit-borderline
```
