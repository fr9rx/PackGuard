# PackGuard Stage 2 — Neural NPM Supply-Chain Malware Classifier (`v1` → `v7.3`)

This folder contains all iterations (`v1` through `v7.3`) of **PackGuard Stage 2**, the neural code-analysis filter that inspects packages flagged by Stage 1 or runs standalone on CPU (`CPUExecutionProvider`).

> **New to Stage 2?** Read [`STAGE2_V1_TO_V7_1_EVOLUTION.md`](STAGE2_V1_TO_V7_1_EVOLUTION.md) for a plain-English explanation and complete side-by-side record of every architecture change, bug fix, audit flaw resolution, and benchmark comparison from `v1` through `v7.3`.

---

## Folder Structure

| Folder / Doc | Status | Summary |
|---|---|---|
| [`STAGE2_V1_TO_V7_1_EVOLUTION.md`](STAGE2_V1_TO_V7_1_EVOLUTION.md) | **Master Guide** | Complete `v1 → v7.3` history: every bug fixed, `STAGE2_V3/V5/V7_FLAWS.md` + PR `#38` closures, latency/RAM, and benchmark tables. |
| [`v7.3/`](v7.3/README.md) | **Latest / Recommended** | **3-Stage Funnel (`Nano-Scout` `12.88 MB` + WiSE-FT DoRA `Beast-Verifier` `77.69 MB` + rsLoRA `Titan-Judge` `385.61 MB`) & Decoded-Literal Redaction:** **`99.33%` benign specificity** (`17/2,549` FPs @ `0.50`; `99.57%` / `11` FPs @ `0.62`), **`0.8%` `common.py` `T2_rename` FP** (down from `39.2%`), **`0.2%–0.8%`** across all 7 obfuscation transforms, **`0/3,000`** harmless wrapper stubs, **`0/50`** Titan hard-benign FPs, **`31/31`** self-test, **`10.95%`** Titan rate, **`655.67 MB`** Windows `PeakWorkingSetSize` (`819.47 MB` Linux `VmHWM`). |
| [`v7.2/`](v7.2/README.md) | Completed | First 3-Tier Speculative Cascade (`Nano-Scout` + `Beast-Verifier` + `Titan-Judge` 398M `ModernBERT-large`), Dense Dual `32k` Prototype Bank & `NeedleAttentionMIL` (`99.06%` PR `#38` benign spec, `743.52 MB` Linux `VmHWM`). |
| [`v7.1/`](v7.1/README.md) | Completed | Speculative Two-Tier Cascade (`Nano-Scout` + `Beast-Verifier`), `99.14%` benign spec, `94.66%` `new` recall, `77.22 ms` mixed median, `204.3 MB` Linux RSS. |
| [`v7/`](v7/README.md) | Completed | Pretrained 6L `768d` ModernBERT RoPE Student (`39.41 MB`), static AST folder, and 25-feature MIL (`98.90%` benign spec, `92.33%` recall, `0.99131` AUC). |
| [`v6/`](v6/README.md) | Completed | First 100% pure-neural (`rules_override: false`) `13.21 MB` INT8 model with real ModernBERT BPE tokenizer (`96.59%` benign spec, `85.91%` recall). |
| [`v5/`](v5/README.md) | Completed | Sub-`8.5 MB` dynamic ONNX + `T9–T12` AST de-obfuscation (`0.205 ms` regex fast-path; audited in `docs/STAGE2_V5_FLAWS.md`). |
| [`v4/`](v4/README.md) | Completed | `11.83 MB` Rank-128 SVD `Nano-INT8` + `T5–T8` AST de-obfuscation + 4 MITRE ATT&CK heads. |
| [`v3/`](v3/README.md) | Completed | `254 MB` `ModernBERT-base` + `T2` length de-anonymizer + multi-window pooling (audited in `docs/STAGE2_V3_FLAWS.md`). |
| [`v2/`](v2/README.md) | Completed | Leak-free `text_formatter.py`, `13,000` raw pkgs, calibrated `classifier.bias` (`99.48%` val spec). |
| [`v1/`](v1/README.md) | Completed | Baseline `ModernBERT-base` (`8,192`-tok, `254.3 MB`, `900` pkgs). |

---

## Quick Links (`v7.3` — Recommended)

- [`v7.3/README.md`](v7.3/README.md) — Full `22,684`-package benchmark, `audit_report.json` + Titan stress audit, 3-stage funnel breakdown, and CLI usage
- [`v7.3/CHANGELOG_V72_V73.md`](v7.3/CHANGELOG_V72_V73.md) — `v7.2 → v7.3` engineering diff and measured PR `#38` fixes
- [`v7.3/MODEL_DOWNLOAD.md`](v7.3/MODEL_DOWNLOAD.md) — GitHub Release (`v2.0-model`) download links & verified SHA-256 checksums
- **1-Command Setup:**
  ```bash
  # Linux / macOS
  bash "stage 2 LLM Model/v7.3/install_model.sh"

  # Windows (PowerShell)
  powershell -ExecutionPolicy Bypass -File "stage 2 LLM Model/v7.3/install_model.ps1"

  # Verify 31/31 CPU 3-stage funnel probes
  python "stage 2 LLM Model/v7.3/stage2_filter.py" --self-test
  ```
