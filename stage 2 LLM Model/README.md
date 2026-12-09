# PackGuard Stage 2 — Neural NPM Supply-Chain Malware Classifier (`v1` → `v7.2`)

This folder contains all iterations (`v1` through `v7.2`) of **PackGuard Stage 2**, the neural code-analysis filter that inspects packages flagged by Stage 1 or runs standalone on CPU (`CPUExecutionProvider`).

> **New to Stage 2?** Read [`STAGE2_V1_TO_V7_1_EVOLUTION.md`](STAGE2_V1_TO_V7_1_EVOLUTION.md) for a plain-English explanation and complete side-by-side record of every architecture change, bug fix, audit flaw resolution, and benchmark comparison from `v1` through `v7.2`.

---

## Folder Structure

| Folder / Doc | Status | Summary |
|---|---|---|
| [`STAGE2_V1_TO_V7_1_EVOLUTION.md`](STAGE2_V1_TO_V7_1_EVOLUTION.md) | **Master Guide** | Complete `v1 → v7.2` history: every bug fixed, `STAGE2_V3/V5/V7_FLAWS.md` closures, latency/RAM, and benchmark tables. |
| [`v7.2/`](v7.2/README.md) | **Latest / Recommended** | **3-Tier Speculative Cascade (`Nano-Scout` `12.88 MB` + `Beast-Verifier` `77.69 MB` + `Titan-Judge` `385.61 MB` 398M `ModernBERT-large`), Dense Dual `32k` Prototype Bank & `NeedleAttentionMIL`:** **`99.61%` benign specificity** (`10/2,549` FPs @ `0.50`; `99.80%` / `5` FPs @ `0.62`; `100.00%` @ `0.80`), **`0.0%–0.4%` transformed-benign FP** (`0.0%` on 6 of 7 transforms), **`99.46%` unseen specificity** (`1/300` install-hook FP), **`0.99157` fresh held-out AUC**, **`743.52 MB` Linux 3-tier `VmHWM`**. |
| [`v7.1/`](v7.1/README.md) | Completed | Speculative Two-Tier Cascade (`Nano-Scout` + `Beast-Verifier`), `99.14%` benign spec, `94.66%` `new` recall, `77.22 ms` mixed median, `204.3 MB` Linux RSS. |
| [`v7/`](v7/README.md) | Completed | Pretrained 6L `768d` ModernBERT RoPE Student (`39.41 MB`), static AST folder, and 25-feature MIL (`98.90%` benign spec, `92.33%` recall, `0.99131` AUC). |
| [`v6/`](v6/README.md) | Completed | First 100% pure-neural (`rules_override: false`) `13.21 MB` INT8 model with real ModernBERT BPE tokenizer (`96.59%` benign spec, `85.91%` recall). |
| [`v5/`](v5/README.md) | Completed | Sub-`8.5 MB` dynamic ONNX + `T9–T12` AST de-obfuscation (`0.205 ms` regex fast-path; audited in `docs/STAGE2_V5_FLAWS.md`). |
| [`v4/`](v4/README.md) | Completed | `11.83 MB` Rank-128 SVD `Nano-INT8` + `T5–T8` AST de-obfuscation + 4 MITRE ATT&CK heads. |
| [`v3/`](v3/README.md) | Completed | `254 MB` `ModernBERT-base` + `T2` length de-anonymizer + multi-window pooling (audited in `docs/STAGE2_V3_FLAWS.md`). |
| [`v2/`](v2/README.md) | Completed | Leak-free `text_formatter.py`, `13,000` raw pkgs, calibrated `classifier.bias` (`99.48%` val spec). |
| [`v1/`](v1/README.md) | Completed | Baseline `ModernBERT-base` (`8,192`-tok, `254.3 MB`, `900` pkgs). |

---

## Quick Links (`v7.2` — Recommended)

- [`v7.2/README.md`](v7.2/README.md) — Full `22,684`-package benchmark, `audit_report.json` results, 3-tier cascade, and CLI usage
- [`v7.2/CHANGELOG_V71_V72.md`](v7.2/CHANGELOG_V71_V72.md) — `v7.1 → v7.2` engineering diff and measured gains
- [`v7.2/MODEL_DOWNLOAD.md`](v7.2/MODEL_DOWNLOAD.md) — GitHub Release (`v2.0-model`) download links & verified SHA-256 checksums
- **1-Command Setup:**
  ```bash
  # Linux / macOS
  bash "stage 2 LLM Model/v7.2/install_model.sh"

  # Windows (PowerShell)
  powershell -ExecutionPolicy Bypass -File "stage 2 LLM Model/v7.2/install_model.ps1"

  # Verify 22/22 CPU cascade probes
  python "stage 2 LLM Model/v7.2/stage2_filter.py" --self-test
  ```
