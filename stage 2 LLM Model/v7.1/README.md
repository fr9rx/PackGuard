# PackGuard Stage 2 `v7.1` — Speculative Two-Tier Neural Cascade, Static AST De-obfuscator, Prototype Bank & Calibrated Threat + Package-Type Engine

Stage 2 `v7.1` is PackGuard's flagship **100% pure-neural (`rules_override: false`)**, **CPU-only (`CPUExecutionProvider`)** npm supply-chain malware detector, trained via frontier dual-teacher distillation (`answerdotai/ModernBERT-large` 395M + `Qwen/Qwen2.5-Coder-3B` `bf16` LoRA `r=32`) into a **Speculative Two-Tier INT8 Cascade** (`Nano-Scout` `12.88 MB` + `Beast-Verifier` `77.69 MB`), a **4,096-centroid cosine Prototype Bank** (`prototype_bank.npz`, `1.85 MB`), and a non-saturating **`NeedleAttentionMIL`** bag aggregator.

It achieves **`99.14%` benign specificity** (`22` FPs out of `2,549` real npm packages — **`99.61%` / `10` FPs at `tau=0.62`**), **`94.66%` zero-day `new` malware recall** (`8,600/9,085`), **`0.4%–0.6%` false positives** across all 7 transformed-benign stress tests (`n=500`), **`99.33%` specificity on unseen npm install hooks**, **`2.2x` faster mixed-package median latency (`77.22 ms`)**, and **`204.3 MB` Linux `VmHWM` / `201.23 MB` Windows Peak Working Set** (`0.20 GB`, 15x below the `3.0 GB` RAM ceiling).

---

## 1. Evolution & Benchmark Comparison (`v3` → `v5` → `v6` → `v7` → `v7.1`)

Evaluated strictly on CPU (`CPUExecutionProvider`) across all **`22,684` untouched held-out sandbox packages** (`2,549` benign npm, `11,050` `known` malware, `9,085` zero-day `new` malware; full breakdown in [`results.json`](results.json) and [`audit_report.json`](audit_report.json)):

| Metric | Stage 2 `v3` | Stage 2 `v5` | Stage 2 `v6` (`tau=0.945`) | Stage 2 `v7` (`tau=0.50`) | **Stage 2 `v7.1` (`tau=0.50`)** | **Stage 2 `v7.1` (`tau=0.62`)** |
|---|---:|---:|---:|---:|---:|---:|
| **ONNX Payload Size** | `254 MB` | `8.5 MB` | `13.21 MB` | `39.41 MB` | **`12.88 + 77.69 MB`** | **`12.88 + 77.69 MB`** |
| **Network-Only ROC-AUC** | — | `0.271–0.392` | `0.97768` | `0.99131` | **`0.98038`** (`MIL > 0.97841` raw) | **`0.98038`** |
| **Benign Specificity (`2,549` pkgs)** | `84.7%` | `72.0%` | `96.59%` (`87` FPs) | `98.90%` (`28` FPs) | **`99.14%` (`22` FPs)** | **`99.61%` (`10` FPs)** |
| **Zero-Day `new` Recall (`9,085` pkgs)** | `84.7%` | — | `85.71%` (`7,787`) | `92.90%` (`8,440`) | **`94.66%` (`8,600`)** | — |
| **`known` Malware Recall (`11,050` pkgs)** | `79.8%` | — | `86.06%` (`9,510`) | `91.86%` (`10,150`) | **`85.07%` (`9,400`)**\* | — |
| **Overall Recall (`20,135` pkgs)** | `82.0%` | `93.9%` | `85.91%` (`17,297`) | `92.33%` (`18,590`) | **`89.40%` (`18,000`)**\* (`93.34%` excl. stubs) | **`87.42%` (`17,602`)** |
| **Precision / F1** | — | — | `99.50%` / `0.9220` | `99.85%` / `0.9594` | **`99.88%` / `0.9435`** | **`99.94%` / `0.9326`** |
| **1-Pkg 3-Thr Mixed / Benign Median** | — | — | `69 ms` / `305 ms` | `171 ms` / `875 ms` | **`77.22 ms` / `574.85 ms`** | **`77.22 ms` / `574.85 ms`** |
| **Single-Model 3-Thr Peak RSS** | — | — | — | — | **`204.3 MB` Linux / `201.23 MB` Win** | **`204.3 MB` Linux / `201.23 MB` Win** |
| **Rules / Allowlist Overrides** | Yes | Yes | `false` | `false` | **`false` (100% Pure Neural)** | **`false` (100% Pure Neural)** |

> **\*Transparent Analysis of the `known/encoded_loader` & `new/eval_decode` Base64-Stub Finding:**  
> In `v6` and `v7`, the model learned a Base64-wrapper shortcut that flagged almost any `Buffer.from(..., 'base64')` / `eval(...)` snippet—giving `600/600` on `known/encoded_loader` and `300/300` on `new/eval_decode`, but causing high false positives on benign Base64-wrapped code (`T4_eval_b64`). When `v7.1`'s full-blob decoder (`ast_deobfuscator.py`) unfolded those wrappers, `known/encoded_loader` (`0/600`) and `new/eval_decode` (`46/300`) proved to be **neutered test fixtures** that Base64-encode a harmless `"use strict"; module.exports = { fixture, ok: true };` stub (`known/encoded_loader` does not even call `eval()`). Because `v7.1` actually reads the decoded payload instead of blindly flagging `base64`, it cuts benign `T4_eval_b64` false positives to **`0.6%` (`3/500`)** while catching **`93.34%` (`17,954/19,235`)** of actual-payload malware packages at **`99.14%` benign specificity** (`94.66%` zero-day `new` recall).

### Untouched Fresh Held-Out & Transformed-Benign Audits (`audit_report.json`)

Direct comparison against [`docs/STAGE2_V7_FLAWS.md`](../../docs/STAGE2_V7_FLAWS.md) on the `n=500` transformed-benign stress test:

| Benign Transform (`n=500`) | `v6` (`0.945`) | `v7` (`0.50`) | **`v7.1` (`0.50`)** | `v7.1` Median Prob |
|---|---:|---:|---:|---:|
| Unchanged benign | `3.6%` (`18`) | `1.6%` (`8`) | **`0.4%` (`2`)** | `0.00633` |
| `t1_reformat` | `3.2%` (`16`) | `1.0%` (`5`) | **`0.6%` (`3`)** | `0.00556` |
| `t2_full_rename` (ident + string + num) | `17.8%` (`89`) | `73.4%` (`367`) | **`0.4%` (`2`)** | `0.00975` |
| `t3_320_pg_pad` (`320` `_pg_pad_N`) | `100.0%` (`500`) | `1.0%` (`5`) | **`0.4%` (`2`)** | `0.00705` |
| `t3_320_neutral` (`320` `getValueN`) | `62.8%` (`314`) | `0.2%` (`1`) | **`0.4%` (`2`)** | `0.00747` |
| `t4_eval_b64` (`eval(Buffer.from b64)`) | `95.2%` (`476`) | `99.2%` (`496`) | **`0.6%` (`3`)** | `0.01750` |
| `ox_identifiers` (`_0x` hex idents) | `45.2%` (`226`) | `53.6%` (`268`) | **`0.4%` (`2`)** | `0.00760` |

- **Fresh Unseen Benign Audit (`fresh_unseen_audit.jsonl`, `1,495` pkgs):** **`98.73%` specificity** (`19/1495` FPs), **`99.33%` install-hook specificity** (`2/300` FPs), and **`0/14` benign lifecycle hook probes** (`opencollective-postinstall` dropped from `0.779` flagged in `v7` → **`0.2281` benign**).
- **Fresh Held-Out `v7.1` Combined Benchmark (`1,731` pkgs):** **`0.99075` ROC-AUC**, **`93.64%` recall**, **`98.73%` specificity**, **`ECE = 0.02981`**, **`Brier = 0.01573`** (`MIL` beats `window_only` `0.98963` AUC and lifts specificity `+13.65%` from `85.08%` → `98.73%`).
- **Local Self-Test (`stage2_filter.py --self-test`):** **`20/20 passed`** on both Linux and Windows.

---

## 2. New Features & Output Schema in `v7.1`

Every call to `PackGuardStage2Model.predict_record_detailed()` / `predict()` returns:

```json
{
  "flagged": true,
  "is_harmful": true,
  "prob": 0.9781,
  "threat_percent": 97.81,
  "risk_level": "CRITICAL",
  "raw_max_prob": 0.9989,
  "package_type": "web_frontend_ui",
  "package_type_confidence": 0.9853,
  "package_type_top3": [
    {"type": "web_frontend_ui", "confidence": 0.9853},
    {"type": "sdk_api_client", "confidence": 0.0043},
    {"type": "utility_library", "confidence": 0.0029}
  ],
  "predicted_tactic": "browser_skimmer",
  "top_window_file": "beacon.js",
  "ast_decoded_literals": false,
  "num_windows": 1,
  "tier_used": "tier2_beast_mil",
  "latency_ms": 19.08
}
```

1. **Calibrated Threat Percentage (`0.0%–100.0%`) & 5-Tier Risk Level:** `SAFE` (`<15%`), `LOW` (`15–40%`), `MODERATE` (`40–65%`), `HIGH` (`65–88%`), `CRITICAL` (`>=88%`).
2. **12-Class NPM Package Type Classifier (`PKG_TYPE_LABELS`):** `cli_tool`, `web_frontend_ui`, `backend_api_server`, `build_bundler_tool`, `utility_library`, `data_parser_db`, `crypto_web3`, `native_system_fs`, `auth_security`, `testing_linter`, `sdk_api_client`, `installer_loader` (decoupled from binary MIL decisions via `win_scale[74:86]=1e6`).
3. **Speculative Two-Tier Cascade (`Nano-Scout` + `Beast-Verifier`):**
   - `Nano-Scout` (`4L x 384d`, `12.88 MB` INT8) rapidly scans all windows (`2–8 ms`) and exits confident clean packages (`tier1_scout_benign`, calibrated onto Beast's logit scale) or slam-dunk non-obfuscated malware (`tier1_scout_malware`).
   - `Beast-Verifier` (`8L x 768d` pretrained ModernBERT RoPE + GeGLU, `77.69 MB` INT8) inspects ambiguous, install-hook, and AST-decoded windows (`max_k=10`), fused with `prototype_bank.npz` (`4,096` benign + `4,096` malware centroids) and non-saturating `NeedleAttentionMIL`.

---

## 3. Threshold Operating Sweep (All 22,684 Held-Out Packages)

| Threshold | Recall (`20,135` mal) | Benign Specificity (`2,549` ben) | Benign FPs (FPR) | Precision | F1 |
|---:|---:|---:|---:|---:|---:|
| `0.30` | `92.06%` | `97.41%` | `66` (`2.59%`) | `99.65%` | `0.9570` |
| `0.40` | `90.85%` | `98.43%` | `40` (`1.57%`) | `99.78%` | `0.9511` |
| **`0.50` (default)** | **`89.40%`** | **`99.14%`** | **`22` (`0.86%`)** | **`99.88%`** | **`0.9435`** |
| **`0.62` (ultra-low FP)** | **`87.42%`** | **`99.61%`** | **`10` (`0.39%`)** | **`99.94%`** | **`0.9326`** |
| `0.70` | `78.55%` | `99.73%` | `7` (`0.27%`) | `99.96%` | `0.8797` |
| `0.80` | `70.99%` | `99.92%` | `2` (`0.08%`) | `99.99%` | `0.8303` |
| `0.90` | `57.70%` | `100.00%` | `0` (`0.00%`) | `100.00%` | `0.7317` |

---

## 4. Installation & Usage

See [`MODEL_DOWNLOAD.md`](MODEL_DOWNLOAD.md) for verified SHA-256 checksums and file sizes.

```bash
# 1. Install ONNX Cascade + Prototype Bank + Tokenizer (Linux / macOS)
bash "stage 2 LLM Model/v7.1/install_model.sh"

# Or on Windows (PowerShell):
powershell -ExecutionPolicy Bypass -File "stage 2 LLM Model/v7.1/install_model.ps1"

# 2. Verify local tests (5/5) & 20-probe CPU cascade self-test (20/20)
python "stage 2 LLM Model/v7.1/test_v7_1_local.py"
python "stage 2 LLM Model/v7.1/stage2_filter.py" --self-test

# 3. Scan a folder of packages
python "stage 2 LLM Model/v7.1/stage2_scan_folder.py" \
  --packages /path/to/packages \
  --out-dir /path/to/out \
  --threads 4
```

See [`CHANGELOG_V6_V7_V71.md`](CHANGELOG_V6_V7_V71.md) for the `v6 -> v7 -> v7.1` engineering diff, or [`STAGE2_V1_TO_V7_1_EVOLUTION.md`](../STAGE2_V1_TO_V7_1_EVOLUTION.md) for the complete `v1` through `v7.1` evolution guide.
