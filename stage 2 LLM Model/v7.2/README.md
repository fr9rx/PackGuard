# PackGuard Stage 2 `v7.2` — 3-Tier Speculative Neural Cascade (`Nano-Scout` + `Beast-Verifier` + `Titan-Judge` 398M) & Dense Dual Prototype Bank

Stage 2 `v7.2` is PackGuard's **100% pure-neural (`rules_override: false`)**, **CPU-only (`CPUExecutionProvider`)** 3-tier supply-chain malware detection engine:
1. **Tier 1 — `Nano-Scout` (`4L x 384d`, `12.88 MB` INT8 ONNX):** Scans up to `96` exact BPE windows (`<= 512` tokens each) and exits confident clean packages or slam-dunk plaintext malware early (`59.9%` `dev_val` clean-benign exit rate).
2. **Tier 2 — `Beast-Verifier` (`8L x 768d`, `77.69 MB` INT8 ONNX):** Pretrained `ModernBERT-base` RoPE + GeGLU inspecting top `12` windows with `NeedleAttentionMIL` and dense `float16` cosine prototype bank (`P_mal (6500, 64)` + `P_ben (32768, 64)`).
3. **Tier 3 — `Titan-Judge` (`28L x 1024d`, `385.61 MB` INT8 ONNX):** Full `ModernBERT-large` (`398M` params) distilled with exact alternating global (`theta=160000`) / local (`theta=10000`, sliding-window `128`) RoPE parity (`0.000195` max diff) and its own prototype bank (`T_mal (6494, 64)` + `T_ben (32768, 64)`), triggered **only** on borderline Tier-2 scores (`0.10 <= p_t2 <= 0.90`, `~12.8%` of packages, top `3` windows) via 5-fold OOF L2 fusion.

---

## 1. Benchmark Comparison (`v7` → `v7.1` → `v7.2`)

Evaluated strictly on CPU (`CPUExecutionProvider`) across all **`22,684` sandbox packages** (`2,549` benign npm, `11,050` `known` malware, `9,085` zero-day `new` malware; full data in [`results.json`](results.json) and [`audit_report.json`](audit_report.json)):

| Metric | Stage 2 `v7` (`0.50`) | Stage 2 `v7.1` (`0.50`) | **Stage 2 `v7.2` (`0.40`)** | **Stage 2 `v7.2` (`0.50`, default)** | **Stage 2 `v7.2` (`0.62`)** | **Stage 2 `v7.2` (`0.80`)** |
|---|---:|---:|---:|---:|---:|---:|
| **ONNX Cascade Payload** | `39.41 MB` | `12.88 + 77.69 MB` | **`12.88 + 77.69 + 385.61 MB`** | **`12.88 + 77.69 + 385.61 MB`** | **`12.88 + 77.69 + 385.61 MB`** | **`12.88 + 77.69 + 385.61 MB`** |
| **Network-Only ROC-AUC** | `0.99131` | `0.98038` | `0.98022` | **`0.98022`** | `0.98022` | `0.98022` |
| **Benign Specificity (`2,549` pkgs)** | `98.90%` (`28` FPs) | `99.14%` (`22` FPs) | **`99.22%` (`20` FPs)** | **`99.61%` (`10` FPs)** | **`99.80%` (`5` FPs)** | **`100.00%` (`0` FPs)** |
| **Overall Recall (`20,135` pkgs)** | `92.33%` | `89.40%` (`18,000`) | **`89.44%` (`18,008`)** | **`88.16%` (`17,750`)** | **`86.31%` (`17,378`)** | **`73.31%` (`14,760`)** |
| **`known` / `new` Recall (`0.50`)** | `91.86%` / `92.90%` | `85.07%` / `94.66%` | — | **`84.31%` / `92.83%`** | — | — |
| **Precision / F1** | `99.85%` / `0.9594` | `99.88%` / `0.9435` | `99.89%` / `0.9437` | **`99.94%` / `0.9368`** | **`99.97%` / `0.9264`** | **`100.00%` / `0.8460`** |
| **1-Pkg 3-Thr Mixed / Benign Median** | `171 ms` / `875 ms` | `77.22 ms` / `574.85 ms` | — | **`194.26 ms` / `556.67 ms`**\* | — | — |
| **3-Tier 3-Thr Peak RSS (Linux `VmHWM`)** | — | `204.3 MB` | — | **`743.52 MB` (`0.73 GB`)** | — | — |
| **Rules / Allowlist Overrides** | `false` | `false` | **`false`** | **`false`** | **`false`** | **`false`** |

> **Equal-FP Operating-Point Advantage:** At default `tau=0.50`, `v7.2` cuts benign false positives in **half** (`22 → 10` FPs, **`99.61%` specificity**). At `tau=0.40`, `v7.2` beats `v7.1 @ 0.50` on **both** specificity (`99.22%` vs `99.14%`) and recall (`89.44%` vs `89.40%`), and at `0` false positives (`tau=0.80` vs `v7.1 @ 0.90`) `v7.2` catches **`+3,143` more malware packages** (`73.31%` vs `57.70%`).
> \*`mixed_median_ms` rises from `77.22 ms` to `194.26 ms` (while `benign_median_ms` improves from `574.85 ms → 556.67 ms`) because `140/600` (`23.3%`) borderline sample packages escalated to 398M `Titan-Judge`. Note also that neutered Base64 stub fixtures (`known/encoded_loader` `0/600` and `new/eval_decode` `9/300`) remain near zero because `ast_deobfuscator.py` unfolds the harmless stub payload before scoring.

### Transformed-Benign Stress Tests (`n=500`) & Fresh Unseen Audits (`audit_report.json`)

| Check (`n=500` benign unless noted) | `v6` (`0.945`) | `v7` (`0.50`) | `v7.1` (`0.50`) | **`v7.2` (`0.50`)** | `v7.2` Median Prob |
|---|---:|---:|---:|---:|---:|
| Unchanged benign | `3.6%` (`18`) | `1.6%` (`8`) | `0.4%` (`2`) | **`0.0%` (`0`)** | `0.00604` |
| `t1_reformat` | `3.2%` (`16`) | `1.0%` (`5`) | `0.6%` (`3`) | **`0.4%` (`2`)** | `0.00519` |
| `t2_full_rename` | `17.8%` (`89`) | `73.4%` (`367`) | `0.4%` (`2`) | **`0.0%` (`0`)** | `0.00998` |
| `t3_320_pg_pad` | `100.0%` (`500`) | `1.0%` (`5`) | `0.4%` (`2`) | **`0.0%` (`0`)** | `0.00682` |
| `t3_320_neutral` | `62.8%` (`314`) | `0.2%` (`1`) | `0.4%` (`2`) | **`0.0%` (`0`)** | `0.00705` |
| `t4_eval_b64` | `95.2%` (`476`) | `99.2%` (`496`) | `0.6%` (`3`) | **`0.0%` (`0`)** | `0.01746` |
| `ox_identifiers` | `45.2%` (`226`) | `53.6%` (`268`) | `0.4%` (`2`) | **`0.0%` (`0`)** | `0.00736` |

- **Fresh Unseen Benign Audit (`fresh_unseen_audit.jsonl`, `1,495` pkgs):** **`99.46%` specificity** (`8/1495` FPs vs `19/1495` in `v7.1`) and **`99.67%` install-hook specificity** (`1/300` FP vs `2/300` in `v7.1`).
- **Fresh Held-Out `v7.1` Combined Benchmark (`1,731` pkgs):** **`0.99157` ROC-AUC** (`v7.1`: `0.99075`), **`99.47%` specificity** (`8` FPs vs `19`), **`0.94828` F1** (`v7.1`: `0.92857`), **`ECE = 0.02416`**, **`Brier = 0.01264`**, **`PkgType Top-1 = 42.29%`** (`v7.1`: `39.57%`).
- **`14` Benign Lifecycle Hook Probes:** **`0/14` FPs** (`opencollective-postinstall` `0.0046` via `tier3_titan_judge`).
- **Self-Test (`stage2_filter.py --self-test`):** **`22/22 passed`**.

---

## 2. Installation & Usage

See [`MODEL_DOWNLOAD.md`](MODEL_DOWNLOAD.md) for verified SHA-256 checksums and file sizes.

```bash
# 1. Install 3-Tier INT8 ONNX Cascade + Dual Prototype Bank + ModernBERT tokenizer
bash "stage 2 LLM Model/v7.2/install_model.sh"

# Or on Windows (PowerShell):
powershell -ExecutionPolicy Bypass -File "stage 2 LLM Model/v7.2/install_model.ps1"

# 2. Verify local tests (5/5) & 22-probe CPU cascade self-test (22/22)
python "stage 2 LLM Model/v7.2/test_v7_2_local.py"
python "stage 2 LLM Model/v7.2/stage2_filter.py" --self-test
```

See [`CHANGELOG_V71_V72.md`](CHANGELOG_V71_V72.md) for the detailed `v7.1 -> v7.2` engineering diff.
