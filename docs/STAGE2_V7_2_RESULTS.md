# Stage 2 v7.2: standalone test on the v3, v5, v6, v7 and v7.1 test sets (2026-12-11)

## What was run

Stage 2 v7.2 is a three-tier cascade: Nano-Scout (`packguard_v7_2_scout_int8.onnx`), then Beast-Verifier (`packguard_v7_2_beast_int8.onnx`), then the 398M Titan-Judge (`packguard_v7_2_titan_int8.onnx`), with a dense dual prototype bank and the NeedleAttentionMIL aggregator. Its shipped threshold is 0.50. It scored every package directly, with no Stage 1 gate, on the same 3-vCPU Debian server and the same sets as the v3–v7.1 tests:

| Set | Packages |
|---|---|
| `known` (malicious) | 11,050 |
| `new` (malicious) | 9,085 |
| `benign` | 2,549 |

- **Install.** The model was installed with v7.2's `install_model.sh` into a copy of the v7.2 folder at `~/pg-v72/v7.2/`. A copy was used because the installer writes `model_int8/` next to itself, and files may not be added to `stage 2 LLM Model/`. The archive SHA-256 (`05ffbc2d…`) and the SHA-256 of all six bundle files match `MODEL_DOWNLOAD.md`. The bundled `best_threshold.json` is byte-identical to the one in the repository.
- **Self-test.** `stage2_filter.py --self-test` passes 22/22. `test_v7_2_local.py` was not run because it imports `onnx`, which is not installed on the server.
- **Scoring.** Packages were read with v7.2's own `package_dir_to_record()` and scored one at a time through `predict_record_detailed()` with 3 ONNX threads and the window cache off. The tier that decided each package, its probability and `raw_max` were recorded.
- **Harness.** `~/pg-test-sets/diag72/flaw_check_v72.py score probes hooks transforms report`. This is the v7.1 harness pointed at v7.2, with v7.1 added as a comparison column; the transforms, hook list and seeds are the same. Raw rows are in `~/pg-test-sets/diag72/`.
- **Run time.** Scoring took 11.9 hours (v7.1: 5.9 hours, v7: 2.5 hours). The hooks test took 1.2 hours and the transform tests 8.4 hours.
- **Comparisons.** v3, v6, v7 and v7.1 figures come from their stored full-set runs, and v5 figures from its stratified sample. Categories come from `test-sets/manifest_*.json`; 7 packages do not map to a category and are only counted in the totals.

**How cascade exits are counted.** As in v7.1, a Scout exit reports a probability pinned to the run's threshold. In every threshold column, a Scout exit therefore keeps its verdict, and only Beast or Titan scores are compared against the threshold. This matches a fresh run at that threshold.

**Stub fixtures.** 1,200 packages in the malware sets are harmless stubs: `known/encoded_loader` (600), `new/eval_decode` (300) and `new/hex_loader` (300). Each decodes to `"use strict"; const fixture = "pg-fixture-…"; module.exports = { fixture, ok: true };` and does nothing else. "Without stubs" excludes them, and flagging one counts as a false alarm on harmless code. See [`stage2-v7.3-suggestions.md`](stage2-v7.3-suggestions.md).

Limits:
- This tests Stage 2 alone, not the full pipeline.
- The benign set still has no install scripts, so the hook test adds hooks to benign packages.
- Training was not rerun, and peak memory was not measured.

## Result

| | v3 (0.62) | v6 (0.945) | v7 (0.50) | v7.1 (0.50) | **v7.2 (0.50)** | v7.2 (0.62) |
|---|---|---|---|---|---|---|
| `known` recall | 8,822 (79.8%) | 9,508 (86.0%) | 10,154 (91.9%) | 9,386 (84.9%) | **9,336 (84.5%)** | 9,164 (82.9%) |
| `new` recall | 7,696 (84.7%) | 7,786 (85.7%) | 8,440 (92.9%) | 8,586 (94.5%) | **8,478 (93.3%)** | 8,323 (91.6%) |
| All malicious (20,135) | 16,518 (82.0%) | 17,294 (85.9%) | 18,594 (92.3%) | 17,972 (89.3%) | **17,814 (88.5%)** | 17,487 (86.8%) |
| `known` without stubs (10,450) | — | — | 9,554 (91.4%) | 9,386 (89.8%) | **9,336 (89.3%)** | 9,164 (87.7%) |
| `new` without stubs (8,485) | — | — | 7,840 (92.4%) | 8,252 (97.3%) | **8,237 (97.1%)** | 8,217 (96.8%) |
| All malicious without stubs (18,935) | — | — | 17,394 (91.9%) | 17,638 (93.2%) | **17,573 (92.8%)** | 17,381 (91.8%) |
| Stub fixtures flagged (1,200) | — | — | 1,200 | 334 | **241** | 106 |
| **Benign flagged (2,549)** | 390 (15.3%) | 87 (3.41%) | 29 (1.14%) | 22 (0.86%) | **11 (0.43%)** | 6 (0.24%) |
| AUC | 0.886 | 0.978 | 0.991 | 0.980 | **0.981** | 0.981 |
| Median latency per package | 844 ms | 69 ms | 171 ms | 204 ms | **360 ms** | 360 ms |
| Benign median latency | — | 305 ms | 875 ms | 1,713 ms | **1,733 ms** | 1,733 ms |

AUC by set: `known` 0.968, `new` 0.997. Median probability: benign 0.012, malicious 0.949.

On the exact v5 sample (1,350 malicious, 500 benign):

| | Malicious flagged | Benign flagged |
|---|---|---|
| v5 at 0.62 | 1,267 (93.9%) | 140 (28.0%) |
| v6 at 0.945 | 1,165 (86.3%) | 18 (3.6%) |
| v7 at 0.50 | 1,260 (93.3%) | 8 (1.6%) |
| v7.1 at 0.50 | 1,238 (91.7%) | 3 (0.6%) |
| **v7.2 at 0.50** | **1,213 (89.9%)** | **0 (0%)** |
| v7.2 at 0.62 | 1,190 (88.1%) | 0 (0%) |

v7.2 AUC on this sample is 0.990.

### Published v7.2 figures

| README claim | Measured | Reproduces? |
|---|---|---|
| Benign false alarms: 10 at 0.50, 5 at 0.62, 0 at 0.80, 20 at 0.40 | 11, 6, 0, 19 | Yes |
| Overall recall 17,750 (88.16%) at 0.50 | 17,814 (88.47%) | Yes |
| `known` / `new` recall 84.31% / 92.83% | 84.49% / 93.32% | Yes |
| Recall 86.31% at 0.62, 73.31% at 0.80, 89.44% at 0.40 | 86.85%, 74.08%, 89.57% | Yes |
| AUC 0.98022 | 0.98083 | Yes |
| Titan runs on ~12.8% of packages | 34.1% (7,728 of 22,684) | **No** |
| Median latency 194 ms mixed / 557 ms benign | 360 ms / 1,733 ms | **No** (1.9× and 3.1× slower) |
| Transformed benign: 0.0% on 6 of 7 stress tests, 0.4% on T1 | 0–1.6% on most; **T2 renaming 39.2%**, `_0x` names 4.4% | **No** for T2 renaming and `_0x` names |
| `known/encoded_loader` 0/600, `new/eval_decode` 9/300 | 0/600, 16/300 | Near (`eval_decode` +7) |
| 0/14 benign hook probes, 22/22 self-test | 0/14, 22/22 | Yes |

### Operating points (all 22,684 packages)

| Threshold | Benign flagged | Recall (all) | `known` | `new` | Precision |
|---|---|---|---|---|---|
| 0.30 | 34 (1.33%) | 90.9% | 86.6% | 96.1% | 99.81% |
| 0.40 | 19 (0.75%) | 89.6% | 85.6% | 94.4% | 99.89% |
| **0.50** | **11 (0.43%)** | **88.5%** | **84.5%** | **93.3%** | **99.94%** |
| 0.62 | 6 (0.24%) | 86.8% | 82.9% | 91.6% | 99.97% |
| 0.70 | 4 (0.16%) | 85.0% | 80.4% | 90.5% | 99.98% |
| 0.80 | 0 | 74.1% | 64.7% | 85.5% | 100% |
| 0.90 | 0 | 58.4% | 52.8% | 65.2% | 100% |
| 0.945 | 0 | 50.9% | 46.7% | 56.0% | 100% |

| Benign false-alarm rate | v6 recall | v7 recall | v7.1 recall | v7.2 recall |
|---|---|---|---|---|
| 1.0% | 75.5% | 92.2% | 89.4% | 90.6% |
| 2.2% | 82.3% | 93.6% | 91.4% | 92.0% |
| 2.4% | 83.3% | 94.3% | 91.5% | 92.3% |
| 5.0% | 88.8% | 97.2% | 93.4% | 93.3% |

These rows are ranked by probability alone, with stubs included. v7 flags all 1,200 stubs, which raises its figures by up to 6 points.

**Matched false-alarm comparison with v7.1** (stubs removed):

| False alarms | v7.1 | v7.2 |
|---|---|---|
| 11 benign | 90.0% (at 0.62) | **92.8%** (at 0.50) |
| 19–22 benign | 93.2% (22 at 0.50) | **93.6%** (19 at 0.40) |
| 0 benign | 61.3% (at 0.90) | **78.7%** (at 0.80) |

### Cascade tiers

| Tier | Benign | `known` | `new` | Flagged (benign / `known` / `new`) | Median latency | Mean | p95 |
|---|---|---|---|---|---|---|---|
| Scout benign exit | 1,057 (41.5%) | 224 | 0 | 0 / 0 / 0 | 169 ms | 369 ms | 1,443 ms |
| Scout malware exit | 0 | 3,157 | 3,716 | 0 / 3,157 / 3,716 | 49 ms | 74 ms | 215 ms |
| Beast, top window only | 0 | 636 | 540 | 0 / 636 / 540 | 280 ms | 370 ms | 804 ms |
| Beast + MIL | 1,240 (48.6%) | 2,710 | 1,676 | 0 / 1,921 / 1,631 | 645 ms | 1,663 ms | 5,699 ms |
| **Titan-Judge** | **252 (9.9%)** | **4,323 (39.1%)** | **3,153 (34.7%)** | **11 / 3,622 / 2,591** | **2,085 ms** | **4,117 ms** | **10,260 ms** |

- **Titan runs far more often than published.** It decided 7,728 packages (34.1%), against the README's ~12.8%. Every Titan package had reached v7.1's Beast + MIL tier (7,726) or top-window tier (2).
- **Titan dominates the cost.** It takes 31,813 of the 42,588 seconds of model time (75%). Overall latency is a 360 ms median, 1.9 s mean, 8.7 s at p95 and 21.2 s at most. Benign packages have a 1,733 ms median, 3.0 s mean and 10.0 s at p95.
- **Titan decides every benign false alarm.** All 11 come from the Titan tier.
- **The Scout malware exit makes no mistakes.** It fired on 6,873 malicious packages and no benign ones.
- **The Scout benign exit still clears malware.** It cleared 224 `known` packages (v7.1: 200), and no later tier can recover them.

### Probes and self-test

| Probe | v7.1 | **v7.2** |
|---|---|---|
| `A-hook-with-dev-word` (malicious `curl … \| sh` install hook) | 0.778, flagged | **0.325 (Titan), missed** |
| `B-browser-beacon` (malicious) | 0.975, flagged | 0.974, flagged |
| `C-split-require` (malicious) | 0.981, flagged | 0.981, flagged |
| `D-benign-git-helper` (benign) | 0.003, clean | 0.003, clean |
| Shipped self-test | 20/20 | 22/22 |

v3, v5, v6, v7 and v7.1 all caught `A-hook-with-dev-word`. The self-test's similar case (`curl … | sh; echo prettier`) passes at 0.901, so the self-test does not catch the regression.

### Benign false alarms at 0.50

The 11 benign packages flagged, highest first, all decided by Titan. The v7.1 score is in brackets.

`controversial_kangaroo_pink-66` 0.780 (0.807), `@orama/orama` 0.766 (new), `northern_albatross_amethyst-33` 0.716 (0.713), `encoding-japanese` 0.702 (new), `cryptocurrency-address-validator` 0.655 (0.692), `swarm-js` 0.631 (0.536), `iframe-resizer` 0.611 (0.580), `node-oauth1` 0.529 (new), `ticr` 0.520 (0.539), `log4js` 0.513 (new; also a v7 false alarm) and `geo-targeting-component` 0.503 (new).

16 of v7.1's 22 false alarms are fixed. They now score:
- `respawn-cluster-service` 0.404, `dsh-string-case` 0.490, `@zag-js/file-utils` 0.044, `dsh-schedule` 0.434;
- `mcp-word-bridge` 0.250, `think-websocket` 0.189, `url` 0.426, `node-stdlib-browser` 0.281;
- `mail-xmr` 0.317, `get-mac-address` 0.018, `subordinate` 0.326, `dotenv-format` 0.084;
- `enhanced-word-mcp-server` 0.468, `your-installer-package` 0.088, `fis-command-release` 0.261, `three-phone` 0.209.

The held-out packages named in v7's patch scripts stay below the threshold: `decode-jwt` 0.016, `launch-pack-core` 0.348, `hawk` 0.077 and `shell-history` 0.022.

Benign packages flagged, by v3/v5 rule feature:

| Feature in benign package | Packages | v3 | v6 | v7 | v7.1 | **v7.2** |
|---|---|---|---|---|---|---|
| `exec`/`spawn`/`child_process` | 396 | 196 | 26 | 15 | 11 | **7** |
| `axios`/`fetch(`/`discord`/`telegram`/`webhook` | 157 | 93 | 7 | 3 | 1 | **0** |
| `eval`/`new Function`/`atob`/`base64` | 301 | 99 | 25 | 7 | 5 | **5** |
| AST de-obfuscator decoded literals | 458 | 132 | 21 | 12 | 4 | **3** |
| `while (true)` | 81 | 26 | 3 | 0 | 0 | **0** |
| Rare-TLD URL | 19 | 7 | 2 | 0 | 0 | **0** |
| "Trojan" words | 11 | 5 | 0 | 0 | 0 | **0** |
| `git rev-parse` | 6 | 5 | 0 | 0 | 0 | **0** |

### Agreement with earlier versions

| Set | Caught by v7.1 only | Caught by v7.2 only | Caught by v7 only | Caught by v7.2 but not v7 |
|---|---|---|---|---|
| benign (false alarms) | 16 | 5 | 26 | 8 |
| `known` | 195 | 145 | 1,148 | 330 |
| `new` | 137 (75 of them `hex_loader` stubs) | 29 | 432 | 470 |

## Results per category

Sorted by v7.2 recall, lowest first.

| Set | Category | Packages | v6 at 0.945 | v7 at 0.50 | v7.1 at 0.50 | **v7.2 at 0.50** | v7.2 at 0.62 | v7.2 − v7.1 |
|---|---|---|---|---|---|---|---|---|
| known | `encoded_loader` (stub, should be 0) | 600 | 1.2% | 100.0% | 0.0% | **0.0%** | 0.0% | 0 |
| new | `eval_decode` (stub, should be 0) | 300 | 19.3% | 100.0% | 11.3% | **5.3%** | 1.7% | −6.0 |
| known | `payload_base64` | 265 | 96.6% | 99.6% | 66.8% | **70.6%** | 65.3% | +3.8 |
| new | `hex_loader` (stub, should be 0) | 300 | 100.0% | 100.0% | 100.0% | **75.0%** | 33.7% | −25.0 |
| known | `T1_format` | 530 | 74.5% | 77.4% | 78.7% | **78.7%** | 74.5% | 0 |
| known | `payload_hex` | 265 | 100.0% | 100.0% | 84.2% | **78.9%** | 76.2% | −5.3 |
| known | `T3_padding` | 530 | 100.0% | 50.9% | 79.4% | **79.2%** | 73.6% | −0.2 |
| known | `T4_base64` | 530 | 100.0% | 100.0% | 85.3% | **82.1%** | 80.2% | −3.2 |
| known | `mal_known` | 722 | 84.1% | 84.5% | 84.3% | **83.4%** | 79.6% | −1.0 |
| new | `mal_encoded` | 400 | 96.2% | 66.5% | 85.8% | **83.8%** | 82.3% | −2.0 |
| new | `mal_shape` | 284 | 85.9% | 76.1% | 86.6% | **84.5%** | 82.4% | −2.1 |
| known | `T2_rename` | 530 | 48.5% | 94.0% | 89.6% | **84.5%** | 78.3% | −5.1 |
| known | `mal_newver` | 498 | 85.7% | 79.1% | 86.3% | **85.3%** | 81.9% | −1.0 |
| known | `mal_newname` | 2,497 | 88.3% | 91.7% | 85.6% | **86.4%** | 86.2% | +0.8 |
| new | `mal_stream` | 899 | 84.4% | 81.3% | 89.2% | **88.2%** | 87.8% | −1.0 |
| new | `mal_scripts` | 299 | 86.3% | 78.9% | 90.0% | **89.0%** | 88.3% | −1.0 |
| known | `mal_scripts` | 479 | 89.4% | 87.7% | 92.3% | **90.2%** | 88.9% | −2.1 |
| known | `padded_loader` | 600 | 100.0% | 100.0% | 99.8% | **100.0%** | 100.0% | +0.2 |
| new | `obfuscated` | 300 | 86.7% | 100.0% | 99.7% | **100.0%** | 99.3% | +0.3 |
| new | `obfuscated_loader` | 300 | 95.3% | 100.0% | 97.0% | **100.0%** | 100.0% | +3.0 |
| new | `split_payload` | 300 | 5.3% | 100.0% | 99.7% | **100.0%** | 100.0% | +0.3 |
| | 24 more categories | 8,700 | — | — | 100.0% | **100.0%** | 100.0% | 0 |

The 24 categories at 100% in both v7.1 and v7.2 at both thresholds:
- **`known`:** `dropper`, `install_scripts`, `multi_stage`, `stealer` and `typosquat`.
- **`new`:** `credential_harvest`, `crypto_miner`, `discord_webhook`, `dns_beacon`, `env_dump`, `env_exec_net`, `net_host`, `net_sensitive`, `reverse_shell`, `script_dependency_confusion`, `script_env_exfil`, `script_net_encoding`, `script_net_host`, `script_net_sensitive`, `script_reverse_shell`, `stream_clone`, `telegram_bot`, `wallet_stealer` and `webhook_exec`.

The 7 packages with no category (4 `known`, 3 `new`) are all caught at 0.50, and 6 of them at 0.62.

Compared with v7.1:
- **Losses on real malware**, all small but spread across 12 categories:
  - large: `T2_rename` −5.1 points, `payload_hex` −5.3, `T4_base64` −3.2;
  - −1 to −2 points: `mal_scripts` (both sets), `mal_shape`, `mal_encoded`, `mal_known`, `mal_newver`, `mal_stream`.
- **Gains:** `payload_base64` +3.8, `obfuscated_loader` +3.0 and `mal_newname` +0.8.
- **Stubs.** v7.2 flags fewer stubs (241 against 334), but still flags 225 of the 300 `hex_loader` stubs at 0.50.
- **Behaviour at 0.62.** Recall at 0.62 is far steadier than v7.1's on obfuscated malware:
  - `split_payload` 100% (v7.1: 68.3%);
  - `obfuscated_loader` 100% (v7.1: 77.3%);
  - `obfuscated` 99.3% (v7.1: 93.0%);
  - `mal_newname` 86.2% (v7.1: 76.6%).

## Stress tests

### Transformed benign code (v5 benign sample, 500 packages)

The test generator's own transforms (`common.py`), with the same seeds as the v7 and v7.1 tests:

| Benign sample (500) | v6 (0.945) | v7 (0.50) | v7.1 (0.50) | **v7.2 (0.50)** | v7.2 (0.62) | v7.2 median | README claim |
|---|---|---|---|---|---|---|---|
| Unchanged | 18 (3.6%) | 8 (1.6%) | 3 (0.6%) | **0 (0%)** | 0 | 0.012 | 0 (0.0%) |
| T1: `/* reformatted */` + indent | 16 (3.2%) | 5 (1.0%) | 3 (0.6%) | **0 (0%)** | 0 | 0.012 | 2 (0.4%) |
| T1: indent only | 19 (3.8%) | 5 (1.0%) | 3 (0.6%) | **0 (0%)** | 0 | 0.012 | — |
| T2: identifiers, strings, numbers renamed | 89 (17.8%) | 367 (73.4%) | 298 (59.6%) | **196 (39.2%)** | 140 (28.0%) | 0.354 | 0 (0.0%) |
| T3: 320 `_pg_pad_N` functions on each side | 500 (100%) | 5 (1.0%) | 5 (1.0%) | **1 (0.2%)** | 0 | 0.018 | 0 (0.0%) |
| T3 without the `/* padded */` line | 500 (100%) | 7 (1.4%) | 7 (1.4%) | **2 (0.4%)** | 0 | 0.023 | — |
| T3 shape with neutral function names | 314 (62.8%) | 1 (0.2%) | 10 (2.0%) | **0 (0%)** | 0 | 0.034 | 0 (0.0%) |
| 10 `_pg_pad_N` functions in front | 71 (14.2%) | 8 (1.6%) | 7 (1.4%) | **3 (0.6%)** | 0 | 0.021 | — |
| 1 `_pg_pad_N` function in front | 25 (5.0%) | 8 (1.6%) | 3 (0.6%) | **0 (0%)** | 0 | 0.016 | — |
| T4: whole file behind `eval(Buffer.from(…,"base64"))` | 476 (95.2%) | 496 (99.2%) | 16 (3.2%) | **8 (1.6%)** | 5 (1.0%) | 0.032 | 0 (0.0%) |
| Identifiers renamed to `_0x…` names | 226 (45.2%) | 268 (53.6%) | 90 (18.0%) | **22 (4.4%)** | 7 (1.4%) | 0.206 | 0 (0.0%) |

- **What it fixes.** Formatting, padding and the `eval(base64)` wrapper no longer flag benign code: 0–1.6% on every padding, formatting and T4 variant.
- **`_0x` names.** The false-alarm rate fell from 18.0% to 4.4%, but the median probability (0.206) is still 17× that of unchanged code.
- **T2 renaming is still a shortcut.** 196 of 500 renamed benign packages are flagged (39.2%), with a median probability of 0.354. The README reports 0.0%, so its stress tests do not use the test generator's renaming.

### Malware with the transform undone

| Malware | Version | As shipped | Marker removed | Marker and padding removed |
|---|---|---|---|---|
| `T1_format` (530) | v7 | 410 (77.4%) | 437 (82.5%) | — |
| | v7.1 | 417 (78.7%) | 424 (80.0%) | — |
| | **v7.2** | **417 (78.7%)** | **423 (79.8%)** | — |
| `T3_padding` (530) | v7 | 270 (50.9%) | 287 (54.2%) | 435 (82.1%) |
| | v7.1 | 421 (79.4%) | 424 (80.0%) | 421 (79.4%) |
| | **v7.2** | **420 (79.2%)** | **427 (80.6%)** | **416 (78.5%)** |

At 0.62, v7.2 catches 395 and 400 `T1_format` packages (as shipped / marker removed). For `T3_padding` at 0.62 it catches 390, 395 and 389 (as shipped / marker removed / marker and padding removed).

- **Padding no longer hides the payload.** v7.2 scores `T3_padding` the same with and without its 640 dead functions, as v7.1 does.
- **The comment markers are not a shortcut.** The `/* reformatted */` and `/* padded */` markers change recall by at most 7 packages.

### Install hooks

| | v7 | v7.1 | **v7.2** |
|---|---|---|---|
| 14 common benign hooks on a small benign file | 1 flagged (`opencollective-postinstall` 0.779) | 0 (0.0006–0.0007) | **0 (0.0006–0.0007)** |
| 500 benign sample packages, no hook added | 8 | 3 | **0** (median 0.012) |
| Same 500 with a random benign hook added | 3 | 2 | **0** (median 0.007) |

Adding a benign hook lowers the median score. The benign set still has no real `package.json` lifecycle scripts.

### Coverage

| | Benign | Malicious |
|---|---|---|
| Mean windows built per package | 22.7 | 4.4 |
| Median share of code characters inside windows | 97.2% | 93.9% |
| Packages with more than 12 windows (only 12 reach the Beast) | 1,068 (41.9%) | 1,372 (6.8%) |
| Packages hitting the 96-window cap | 150 (5.9%) | 1 |
| Packages with more than 128 code files | 32 | 0 |

## Status against the v7.1 problems

| # | v7.1 problem | v7.2 measured | Status |
|---|---|---|---|
| 1 | Renaming shortcut (T2 59.6%, `_0x` 18.0%) | T2 39.2%, `_0x` 4.4% | **Partly fixed** |
| 2 | Hex-wrapper shortcut (300/300 `hex_loader` stubs flagged) | 225/300 at 0.50, 101/300 at 0.62; all decided by Titan | **Partly fixed** |
| 3 | Scout benign exit clears 200 malware packages | Clears 224 | **Not fixed** (worse) |
| 4 | `known` regressions against v7 (`payload_base64`, `payload_hex`, `T4_base64`, `mal_newname`, `T2_rename`) | `payload_base64` +3.8 and `mal_newname` +0.8 against v7.1; `payload_hex` −5.3, `T4_base64` −3.2 and `T2_rename` −5.1 | **Not fixed** |
| 5 | Latency 2.6× above the published figure | Median 360 ms (published 194 ms); Titan takes 75% of compute | **Regressed** |
| 6 | Weak 0.62 operating point on obfuscated malware | `split_payload` and `obfuscated_loader` 100% at 0.62 | **Fixed** |
| 7 | Benign false alarms (22) | 11 | **Improved** |

New in v7.2:
- `A-hook-with-dev-word` (a malicious install hook) is missed after Titan.
- Titan runs on 34% of packages, not ~12.8%.
- All 11 benign false alarms are decided by Titan, 5 of them new (`@orama/orama`, `encoding-japanese`, `node-oauth1`, `log4js`, `geo-targeting-component`).

Ranked fixes are in [`stage2-v7.3-suggestions.md`](stage2-v7.3-suggestions.md).
