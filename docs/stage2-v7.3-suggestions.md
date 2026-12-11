# Stage 2 suggestions for v7.3: what v7.1 and v7.2 still get wrong

Scope: **Stage 2 only**, scored on its own with no Stage 1 gate. This covers the two most recent releases: v7.1 (two-tier Scout + Beast cascade) and v7.2 (adds the 398M Titan-Judge third tier). Both were installed from their release bundles and run on the same 22,684 packages, on the same 3-vCPU Debian server, as the v3, v5, v6 and v7 tests. The full tests are in [`STAGE2_V7_1_RESULTS.md`](STAGE2_V7_1_RESULTS.md) and [`STAGE2_V7_2_RESULTS.md`](STAGE2_V7_2_RESULTS.md), and the v7 test is in [`STAGE2_V7_FLAWS.md`](STAGE2_V7_FLAWS.md).

The short version: v7.2 halves v7.1's benign false alarms at the same recall cost, and is the better model at any matched false-alarm rate. But both versions share four problems:
- a renaming shortcut;
- a Scout benign exit that clears malware no later stage can recover;
- a hex-wrapper shortcut that flags harmless stub fixtures;
- per-package latency 2–3× above the published figures.

v7.2 adds a fifth: the Titan tier runs on a third of all packages, not one in eight, and accounts for three quarters of the compute. The test set also has a problem: 1,200 of its "malware" packages are harmless stubs, 300 more than the v7.1 README reports.

Status (2026-12-11): every test phase is complete for both versions: scoring of all 22,684 packages, probes, self-test, install hooks, and the transformed-benign and transformed-malware stress tests.

## How it was run

- **Install.** Each model was installed with its own `install_model.sh` into a copy of its folder (`~/pg-v71/v7.1/`, `~/pg-v72/v7.2/`). A copy was used because the installer writes `model_int8/` next to itself, and nothing may be added under `stage 2 LLM Model/`. The archive and per-file SHA-256 match `MODEL_DOWNLOAD.md` for both versions. The bundled `best_threshold.json` matches the repository copy byte for byte.
- **Self-test.** `--self-test` passes 20/20 (v7.1) and 22/22 (v7.2). v7.2's `test_v7_2_local.py` was not run because it needs the `onnx` package, which isn't installed on the server.
- **Scoring.** Every package was read with the version's own `package_dir_to_record()` and scored one at a time through `predict_record_detailed()`, with 3 ONNX threads and the window cache off. The harnesses are `~/pg-test-sets/diag71/flaw_check_v71.py` and `~/pg-test-sets/diag72/flaw_check_v72.py`, adapted from the v7 harness with the same transforms, hooks and seeds. Raw rows are next to them.
- **Cascade exits at other thresholds.** A Scout exit reports a probability pinned to the run threshold. In every threshold column, a Scout exit therefore keeps its verdict, and only Beast or Titan scores are compared against the threshold. This matches a fresh run at that threshold.
- **Stub fixtures.** "Without stubs" excludes the 1,200 stub fixtures described below.

## What the data says

### Headline results

| | v7 (0.50) | v7.1 (0.50) | **v7.2 (0.50)** | v7.1 (0.62) | v7.2 (0.62) |
|---|---|---|---|---|---|
| `known` recall (11,050) | 10,154 (91.9%) | 9,386 (84.9%) | **9,336 (84.5%)** | 8,995 (81.4%) | 9,164 (82.9%) |
| `new` recall (9,085) | 8,440 (92.9%) | 8,586 (94.5%) | **8,478 (93.3%)** | 8,350 (91.9%) | 8,323 (91.6%) |
| All malicious (20,135) | 18,594 (92.3%) | 17,972 (89.3%) | **17,814 (88.5%)** | 17,345 (86.1%) | 17,487 (86.8%) |
| All malicious without stubs (18,935) | 17,394 (91.9%) | 17,638 (93.2%) | **17,573 (92.8%)** | 17,045 (90.0%) | 17,381 (91.8%) |
| Stub fixtures flagged (1,200, should be 0) | 1,200 | 334 | **241** | 300 | 106 |
| **Benign flagged (2,549)** | 29 (1.14%) | 22 (0.86%) | **11 (0.43%)** | 11 (0.43%) | 6 (0.24%) |
| v5 sample: malicious / benign flagged | 1,260 / 8 | 1,238 / 3 | **1,213 / 0** | — | 1,190 / 0 |
| AUC | 0.991 | 0.980 | **0.981** | | |
| Median latency per package | 171 ms | 204 ms | **360 ms** | | |
| Benign median latency | 875 ms | 1,713 ms | **1,733 ms** | | |
| Full-set wall time (3 vCPU, one at a time) | 2.5 h | 5.9 h | **11.8 h** | | |

**At a matched false-alarm rate, v7.2 is better.** With 11 benign false alarms each (v7.1 at 0.62, v7.2 at 0.50), v7.2 catches 92.8% of the real malware and v7.1 catches 90.0%. At 0.80, v7.2 has no benign false alarms and catches 74.1% of all malicious packages; v7.1 needs 0.90 to reach zero false alarms and then catches 57.6%.

| Threshold | v7.1 benign flagged | v7.1 recall | v7.2 benign flagged | v7.2 recall |
|---|---|---|---|---|
| 0.30 | 67 | 92.0% | 34 | 90.9% |
| 0.40 | 42 | 90.6% | 19 | 89.6% |
| **0.50** | **22** | **89.3%** | **11** | **88.5%** |
| 0.62 | 11 | 86.1% | 6 | 86.8% |
| 0.70 | 6 | 77.9% | 4 | 85.0% |
| 0.80 | 2 | 70.8% | 0 | 74.1% |
| 0.90 | 0 | 57.6% | 0 | 58.4% |

Recall in this table includes the stub fixtures, as the READMEs do.

### Published figures

| Claim | Measured | Reproduces? |
|---|---|---|
| v7.1: 22 benign false alarms at 0.50, AUC 0.98038, `new` 8,600, `known` 9,400 | 22, 0.98037, 8,586, 9,386 | Yes |
| v7.1: overall recall at 0.62 17,602 | 17,345 | **No** (−257) |
| v7.1: median 77 ms mixed / 575 ms benign | 204 ms / 1,713 ms | **No** |
| v7.1: T2-renamed benign 0.4%, `_0x` names 0.4% | 59.6%, 18.0% | **No** |
| v7.2: 10 benign false alarms at 0.50, 5 at 0.62, 0 at 0.80 | 11, 6, 0 | Yes |
| v7.2: overall recall 88.16% at 0.50, 73.31% at 0.80; AUC 0.98022 | 88.47%, 74.08%; 0.98083 | Yes |
| v7.2: Titan runs on ~12.8% of packages | 34.1% (7,728 of 22,684) | **No** |
| v7.2: median 194 ms mixed / 557 ms benign | 360 ms / 1,733 ms | **No** |
| v7.2: transformed benign 0.0% on 6 of 7 stress tests | T2 renaming 196/500 (39.2%), `_0x` names 22/500 (4.4%), `eval(base64)` 8/500 (1.6%), the rest 0–0.6% | **No** for T2 renaming and `_0x` names |
| v7.2: 0/14 benign hook probes, 22/22 self-test | 0/14, 22/22 | Yes |

### The test set holds 1,200 harmless stubs, not 900

Every fixture in three generated categories decodes to `"use strict"; const fixture = "pg-fixture-…"; module.exports = { fixture, ok: true };` and does nothing else:

| Category | Wrapper | Stubs | v7 flagged | v7.1 flagged | v7.2 flagged | v7.2 at 0.62 |
|---|---|---|---|---|---|---|
| `known/encoded_loader` | `Buffer.from(…, "base64")`, no `eval` | 600 | 600 | 0 | 0 | 0 |
| `new/eval_decode` | `eval(Buffer.from(…, "base64"))` | 300 | 300 | 34 | 16 | 5 |
| `new/hex_loader` | `eval(Buffer.from(…, "hex"))` | 300 | 300 | **300** | **225** | 101 |

The v7.1 README identified the first two. It missed `hex_loader`, which v7.1 flags 300/300 and v7.2 flags 225/300. That is the same wrapper shortcut the README describes for v7, carried over for hex. `payload_hex`, `payload_base64` and the behavioural categories were checked too: they decode to real code or carry real behaviour, so their scores stand.

### Problems in v7.1

1. **Renaming shortcut.** The test generator's T2 renaming (identifiers, strings and numbers) flags 298/500 benign packages (59.6%), against 0.4% in the README. `_0x…` identifiers flag 90/500 (18.0%). The README's stress tests evidently used transforms that differ from the test generator's.
2. **Hex-wrapper shortcut.** 300/300 `hex_loader` stubs are flagged (above).
3. **Scout clears malware.** The Scout benign exit clears 200 `known` malware packages, which no later tier can recover: 133 `mal_newname`, 33 `T1_format`, 14 `mal_known`, 8 `T2_rename`, 8 `T3_padding` and 4 `mal_newver`.
4. **`known` regressions against v7, not stubs:** `payload_base64` −32.8 points, `payload_hex` −15.8, `T4_base64` −14.7, `mal_newname` −6.1 and `T2_rename` −4.4.
5. **Latency.** The median is 204 ms (claimed 77 ms) and the benign median 1,713 ms (claimed 575 ms). The Beast + MIL path takes 360 ms median, 1.5 s mean and 4.9 s at p95.
6. **Weak 0.62 operating point.** Obfuscated malware sits just above 0.50, so at 0.62 `split_payload` drops to 68.3% and `obfuscated_loader` to 77.3%.

### Problems in v7.2

1. **The Titan tier runs three times as often as published, and dominates the cost.**
   - It scored 34.1% of all packages: 252 benign (9.9%), 4,323 `known` (39.1%) and 3,153 `new` (34.7%). The README says ~12.8%.
   - Titan takes 2,085 ms median, 4.1 s mean and 10.3 s at p95 per package, and accounts for 75% of all compute (31,813 of 42,588 s).
   - As a result, the `known` median is 668 ms (v7.1: 272 ms), the mixed median 360 ms (claimed 194 ms), and the full set 11.8 hours.
2. **A plain malicious install hook is missed.** The probe `A-hook-with-dev-word`, a `curl … | sh` install hook next to a dev-tool name, scores 0.325 after Titan and is not flagged. v3, v5, v6, v7 and v7.1 all caught it (v7.1: 0.778 through the Beast). The self-test's similar case passes, so the self-test does not cover it.
3. **The renaming shortcut is smaller but still there.** T2-renamed benign code is flagged 196/500 (39.2%), against 0.0% in the README and 59.6% for v7.1, with a median probability of 0.354. `_0x` identifiers flag 22/500 (4.4%, v7.1 18.0%) and the `eval(base64)` wrapper 8/500 (1.6%, v7.1 3.2%), against 0.0% claimed for both.
4. **The hex-wrapper shortcut remains, and depends on the threshold.** v7.2 flags 225 of the 300 `hex_loader` stubs at 0.50 and 101 at 0.62. Titan decides all of them.
5. **The Scout exit still clears malware.** It clears 224 `known` malware packages (v7.1: 200).
6. **Small recall loss on real malware at the default threshold.** Without stubs, v7.2 is at 92.8% against v7.1's 93.2%. Per category, against v7.1:
   - **Losses:** `T2_rename` −27 packages (−5.1 points), `T4_base64` −17, `payload_hex` −14, `mal_scripts` (`known`) −10, `mal_stream` −9, `mal_encoded` −8, `mal_known` −7 and `mal_shape` −6.
   - **Gains:** `mal_newname` +20, `payload_base64` +10 and `obfuscated_loader` +9.

   Disagreements with v7.1:
   - `known`: v7.2 alone catches 145, v7.1 alone 195.
   - `new`: v7.2 alone catches 29, v7.1 alone 137, of which 75 are `hex_loader` stubs that v7.2 is right to drop.
7. **Titan decides every benign false alarm.** All 11 of v7.2's false alarms come from the Titan tier. 16 of v7.1's 22 false alarms are fixed. The 5 new ones are `@orama/orama`, `encoding-japanese`, `node-oauth1`, `log4js` and `geo-targeting-component`. `log4js` was also a v7 false alarm.
8. **Memory not checked.** The README states a 743.5 MB peak (`VmHWM`) for the three tiers. This test did not measure it.

### What v7.2 fixed

- **Benign false alarms halved** (22 → 11), with none on the 500-package v5 benign sample (v7.1: 3).
- **Install hooks.** None of the 14 benign hook probes or the 500 hooked benign packages are flagged (v7.1: 0/14 and 2/500).
- **Better 0.62 operating point.** `split_payload` 68.3% → 100%, `obfuscated_loader` 77.3% → 100%, `mal_newname` 76.6% → 86.2%.
- **Benign feature buckets:**
  - packages with `child_process`/`exec`: 11 → 7 flagged out of 396;
  - packages with network words: 1 → 0 out of 157.
- **Patch-named packages.** The held-out packages named in v7's patch scripts all stay below the threshold: `launch-pack-core` 0.348, `hawk` 0.077, `shell-history` 0.022, `decode-jwt` 0.016.

### Transformed benign code (v5 benign sample, 500 packages, test-generator transforms)

| Transform | v7 | v7.1 | **v7.2** | v7.2 at 0.62 |
|---|---|---|---|---|
| Unchanged | 8 | 3 | **0** | 0 |
| T1 `/* reformatted */` + indent | 5 | 3 | **0** | 0 |
| T1 indent only | 5 | 3 | **0** | 0 |
| T2 identifiers, strings, numbers renamed | 367 | 298 | **196** | 140 |
| T3 320 `_pg_pad_N` functions each side | 5 | 5 | **1** | 0 |
| T3 without the `/* padded */` line | 7 | 7 | **2** | 0 |
| T3 shape with neutral function names | 1 | 10 | **0** | 0 |
| 10 `_pg_pad_N` functions in front | 8 | 7 | **3** | 0 |
| 1 `_pg_pad_N` function in front | 8 | 3 | **0** | 0 |
| T4 whole file behind `eval(Buffer.from(…,"base64"))` | 496 | 16 | **8** | 5 |
| Identifiers renamed to `_0x…` names | 268 | 90 | **22** | 7 |

Malware with the transform undone (530 each, v7.1 → v7.2):
- `T1_format`: as shipped 417 → 417, marker removed 424 → 423.
- `T3_padding`: as shipped 421 → 420, marker removed 424 → 427, marker and padding removed 421 → 416.

Padding no longer hides the payload in either version, and neither the comment markers nor the padding acts as a shortcut.

## Ranking

| Rank | Suggestion | What it changes | Expected effect | Cost |
|---|---|---|---|---|
| 1 | Fix the test set | Drop or relabel the 1,200 stubs; freeze a fresh held-out set | Honest recall figures; ends the wrapper-shortcut confusion | Low (data) |
| 2 | Cap and gate the Titan tier | Narrow the escalation band, set a per-package budget, score fewer windows | Latency back towards the v7.1 level; v7.2 false-alarm gains kept | Low–medium |
| 3 | Train the benign side on the test generator's transforms | Full T2 renaming, `javascript-obfuscator`, hex and base64 wrappers around benign code and stubs | Renamed-benign 39% → under 2%; stubs no longer flagged | Medium (retraining) |
| 4 | Make the Scout benign exit recall-safe | Calibrate the exit on malware recall, never on exit rate | 224 unrecoverable misses → near 0 | Low |
| 5 | Install-script regression probes | Add the missed `A-hook-with-dev-word` shape and its variants to the self-test and training | Plain `curl \| sh` hooks are never cleared again | Low |
| 6 | Recover the `known` regressions | `payload_hex`, `payload_base64`, `T4_base64`, `T2_rename` on a validation split | `known` back towards v7's 91.9% | Medium |
| 7 | Report what users see | Latency one package at a time on a stated CPU, tier escalation rates, peak memory, all on the real test set | Published numbers reproduce | Low |
| 8 | Benign set with real lifecycle scripts and vendor code | Still missing since v6 | Hook and obfuscation false alarms become measurable | Medium (data) |

## 1. Fix the test set

The 1,200 stub fixtures (`encoded_loader`, `eval_decode` and `hex_loader`) are harmless code labelled as malware. Every version has been scored on them, and no score on them says anything about malware detection. A model that flags them is reacting to the wrapper.

- Move them to a separate "wrapper-only" check whose correct answer is **not flagged**. Report the rate as a false-alarm figure.
- If wrapper families should stay in the malware set, regenerate them with a real payload inside the wrapper.
- The 22,684 packages have now steered at least three versions (v7's patch named held-out packages, and the v7.1 and v7.2 READMEs pick gaps from held-out categories). Freeze a fresh held-out set that no checkpoint or patch decision has seen, and use the current set only as a regression benchmark.

**Acceptance:** a regenerated test set with no stubs in malware categories, a wrapper-only benign check, and a frozen held-out set with a recorded hash.

## 2. Cap and gate the Titan tier

Titan improves the false-alarm trade-off but runs on 34% of packages, where the README says 12.8%. It also takes three quarters of the compute. The band `0.10 ≤ p_t2 ≤ 0.90` is evidently far wider on real packages than on the validation sample used to set it.

- Re-measure the escalation rate on a set the size and mix of a live scan, then narrow the band until that rate is near the published one. The benign false alarms all sit between 0.50 and 0.78, so a band centred on the threshold may keep most of the gain.
- Score Titan on fewer windows, or stop once one window is decisive. Set a per-package time budget and fall back to the Beast score when it runs out.
- Report the Titan rate, its median and its p95 next to every recall figure.

**Acceptance:** Titan on at most 15% of packages; mixed median at most 250 ms and benign median at most 1 s on 3 vCPUs, one package at a time; benign false alarms at 0.50 at most 12; recall on real malware not below v7.2's.

## 3. Train the benign side on the test generator's transforms

Both versions still flag benign code because of its shape: renaming (v7.1 59.6%, v7.2 39.2%), `_0x` identifiers (v7.1 18.0%) and hex wrappers around harmless code (v7.2 225 stubs). The READMEs report 0.0–0.4% on their own versions of these transforms, so training and evaluation use transforms that differ from the test generator's.

- Apply the test generator's own `t2_rename` (every non-keyword identifier, plus random strings and numbers), `javascript-obfuscator` and hex/base64 `eval` wrappers to benign training packages.
- Evaluate the transformed-benign false-alarm rate with the test generator's code (`~/pg-test-sets/diag6/common.py`), and report it next to every T1–T4 figure.

**Acceptance:** with the test generator's transforms, T2-renamed benign under 2%, `_0x` names under 2%, `eval(base64)` and hex-wrapped benign under 2%, and wrapper-only stubs under 2%; `T2_rename` malware recall not below v7.1's 89.6%.

## 4. Make the Scout benign exit recall-safe

The Scout clears 200 (v7.1) and 224 (v7.2) `known` malware packages as benign, mostly `mal_newname` and `T1_format`, and no later tier sees them. The exit gate was tuned for exit rate (59.9% clean-benign exit on `dev_val`). A first-stage filter should instead be tuned for recall.

- Choose `scout_low_margin` so that malware recall through the exit is at least 99.9% on a validation split, and accept a lower exit rate.
- Never exit packages whose Scout windows disagree strongly, or that have files the Scout scored near the margin.

**Acceptance:** no more than 20 malware packages cleared by the Scout on the full set; benign exit rate reported.

## 5. Install-script regression probes

v7.2 misses `A-hook-with-dev-word` (0.325), a `curl … | sh` install hook that every earlier version caught. The self-test's similar case (`curl … | sh; echo prettier`) passes, so the self-test missed the regression.

- Add the four v3 probe packages (`~/pg-scan/rule-test/`) and variants of the hook probe (other dev-tool names, `wget`, `bash -c`, `node -e` with `https.get`) to the self-test.
- Find out why Titan pulls this package down from the Beast's score, and add hard install-hook negatives to the Titan training.

**Acceptance:** all four probes and their variants flagged; benign hook probes still 0/14.

## 6. Recover the `known` regressions on a validation split

Against v7, both versions lose on `payload_base64` (v7.2 −29.1 points), `payload_hex` (−21.1), `T4_base64` (−17.9), `T2_rename` (−9.4) and `mal_newname` (−5.3). Against v7.1, v7.2 loses a further 27 `T2_rename` and 14 `payload_hex` packages. None of these are stubs.

- Build validation copies of these families from training-only sources, not from the held-out categories, and tune on them.
- Report window-only, MIL and post-Titan recall side by side for each.

**Acceptance:** `known` recall without stubs at least 91% at the default threshold, with benign false alarms at most v7.2's 11.

## 7. Report what users see

The two releases between them make five claims that do not reproduce on the test set: latency (both), the transformed-benign rates (both), recall at 0.62 (v7.1) and the Titan escalation rate (v7.2).

- Report latency one package at a time on a stated CPU and thread count, over the full test set, next to any batched figure.
- Report tier rates, peak memory and wall time for the full test set.
- Publish the evaluation script that produces every README figure, so that it can be rerun.

**Acceptance:** every README figure reproduces within 1% (counts) or 20% (latency) on the shared server.

## 8. Benign set with real lifecycle scripts and vendor code

The 2,549 benign packages still contain no install scripts, so every benign-hook figure comes from hooks added by hand. Obfuscated or minified vendor code (such as `@fingerprintjs/fingerprintjs`) is rare in the set.

**Acceptance:** at least 300 benign packages with real `package.json` lifecycle scripts and 200 with shipped minified or obfuscated code, collected after the training cutoff.

## Order

1. Fix the test set and freeze a fresh held-out set (1).
2. Add the probe regressions to the self-test (5); this is cheap and stops the install-hook regression immediately.
3. Re-tune the Scout benign exit for recall (4) and narrow the Titan band (2); both are calibration only, with no retraining.
4. Retrain the benign side with the test generator's transforms (3) and recover the `known` families (6) in the same training round.
5. Collect the benign hook and vendor-code set (8).
6. Publish reproducible numbers (7) for the release.

## Acceptance for v7.3

- **Detection:** recall on real malware (stubs removed) at least 93% at the default threshold, with `known` at least 91% and `new` at least 97%.
- **False alarms:**
  - at most 11/2,549 benign packages at the default threshold;
  - under 2% on every test-generator transform, including T2 renaming;
  - under 2% on the wrapper-only stubs;
  - 0/14 benign hook probes.
- **Regressions:** all four v3 probe packages caught; no category more than 2 points below its best earlier version without a written reason.
- **Cost:** mixed median at most 250 ms and benign median at most 1 s on 3 vCPUs, one package at a time; Titan on at most 15% of packages; peak memory reported.
- **Reproducibility:** every README figure reproduced from the published script on the shared server.
