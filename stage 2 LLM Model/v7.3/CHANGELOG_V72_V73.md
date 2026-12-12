# Changelog: PackGuard Stage 2 `v7.2` → `v7.3`

`v7.3` addresses every actionable item from `docs/stage2-v7.3-suggestions.md` (PR `#38`) with zero held-out test leakage and zero heuristic rule overrides (`rules_override: false`).

## 1. De-obfuscation & Wrapper Redaction (`ast_deobfuscator.py`, `record_builder.py`)
- **Short-stub decoding:** Lowered minimum decoded string thresholds (`120 -> 32`, nested `80 -> 32`, explicit call candidate `48 -> 32`) and hex ratio threshold (`0.18`).
- **Decoded-literal redaction (`redact_decoded_literals`):** Replaces already-decoded hex/base64 literals (`>= 48` chars) in the host file with `[DECODED_HEX]` / `[DECODED_B64]` so the neural encoder inspects the decoded payload (`#decoded`, priority `950`) rather than raw wrapper entropy.
- **Result:** Harmless wrapper stubs dropped from `100%` FP (`1,200/1,200` primary stubs and `3,000/3,000` across all 7 wrapper-stub categories) to **`0/3,000` (`0.00%`)**.

## 2. Training & WiSE-FT Adapter Soup (`patch_v7_3_pipeline.py`, `finalize_v7_3_calibrate.py`)
- **Targeted augmentation (`aug_cache_v7_3_v2.pt`):** Added `common.py`-exact `T2_rename`, `_0x` identifiers, `javascript-obfuscator` benign views, `1,200` `split_payload_mal` examples, and `450` harmless decoded stubs (`1.2x` weight) strictly derived from training splits.
- **WiSE-FT weight-space soup:** Blended `v7.2` and `v7.3` DoRA/rsLoRA checkpoints (`Beast alpha=0.50`, `Titan alpha=1.00`) to preserve clean benign specificity while eliminating `T2_rename` FPs.
- **Full-`dev_val_clean` Titan calibration:** Replaced subset-only calibration (which had previously over-tightened Titan) with a full-`2,882` `dev_val_clean` sweep yielding `cal_bias = 1.367277` (`99.77%` dev specificity, `71.4%` band malware recall).
- **Result:**
  - `common.py` `T2_rename` benign FP dropped from **`39.2%` (`196/500`) to `0.8%` (`4/500`)** (49x reduction).
  - `_0x` identifier benign FP dropped from **`4.4%` (`22/500`) to `0.2%` (`1/500`)** (22x reduction).
  - Overall benign FPs at `0.50` dropped from **`24/2,549` (`0.94%`) to `17/2,549` (`0.67%`)** (`99.33%` specificity).

## 3. 3-Stage Funnel & Speed/Safety Hardening (`stage2_filter.py`, `stage2_scan_folder.py`)
- **Tier-1 `Nano-Scout`:** Malware-first exit (`35.62%` of packages, `0` benign FPs) + guarded benign exit (`_can_scout_benign_exit` with `scout_max_spread=2.5`, reducing Scout malware clears from `25` to `17` with `0` new-malware misses).
- **Tier-2 `Beast-Verifier`:** Pinned `is_install` and `#decoded` slots in `max_k_beast=8`, plus top-2 fast-benign exit (`tier2_beast_fast_benign`).
- **Tier-3 `Titan-Judge`:** Sequential `max_k_judge=2` scoring with `0.18`/`0.82` decisive early-stop and `1500 ms` timeout, cutting Titan invocation rate from `24.1%` to **`10.95%`**.
- **Verdict explainability & adaptive CLI:** Added `verdict_band`, `tier_disagreement`, `top_window_preview`, `proto_sim_diff`, display-only `_fuse_pkg_type_with_metadata()`, and `--adaptive-passes` / `--audit-borderline` in `stage2_scan_folder.py`.
- **Self-test & Audit Expansion:** Expanded self-test from `22` to **`31/31`** probes and added `run_titan_stress_audit()` (`0/50` hard benign FPs, `10/10` adversarial pressure probes) plus in-memory `--heldout-tar` streaming in `eval_v7_3_sandbox.py`.

## 4. Known Trade-offs (Honest Reporting)
- Tightening `tier3.cal_bias` from `0.7401` to `1.3673` cut benign FPs from `31` to **`17`** (`0/50` hard-benign Titan FPs) at a modest recall trade-off on borderline `known/T2_rename` (`57.74%`) and `new/split_payload` (`35.33%`, though `106/238` Titan-routed split payloads were caught).
- `pkg_type` top-1 accuracy on untouched held-out remains auxiliary (`34.95%`) and never affects binary malware scoring (`rules_override: false`).
