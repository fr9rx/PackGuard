# Stage 2 v7.1: standalone test on the v3, v5, v6 and v7 test sets (2026-12-05)

## What was run

Stage 2 v7.1 (two-tier cascade: `packguard_v7_1_scout_int8.onnx` + `packguard_v7_1_beast_int8.onnx`, `prototype_bank.npz`, NeedleAttentionMIL aggregator, shipped threshold 0.50) scored every package directly, with no Stage 1 gate, on the same 3-vCPU Debian server and the same sets as the v3, v5, v6 and v7 tests:

| Set | Packages |
|---|---|
| `known` (malicious) | 11,050 |
| `new` (malicious) | 9,085 |
| `benign` | 2,549 |

- **Install.** The model was installed with v7.1's `install_model.sh` into a copy of the v7.1 folder at `~/pg-v71/v7.1/`. A copy was used because the installer writes `model_int8/` next to itself, and files may not be added to `stage 2 LLM Model/`. The archive SHA-256 (`be44e9d3…`) and the SHA-256 of all five bundle files match `MODEL_DOWNLOAD.md`. The bundled `best_threshold.json` is byte-identical to the one in the repository.
- **Self-test.** `stage2_filter.py --self-test` passes 20/20. The four probe packages used against v3–v7 (`A-hook-with-dev-word`, `B-browser-beacon`, `C-split-require`, `D-benign-git-helper`) are all classified correctly.
- **Scoring.** Packages were read with v7.1's own `package_dir_to_record()` and scored one at a time through the shipped `PackGuardStage2Model.predict_record_detailed()` with 3 ONNX threads. The window cache was turned off so each package was timed on its own.
- **Recorded per package.** The cascade tier that decided the package, its probability and the highest window probability (`raw_max`).
- **Comparisons.** v3, v6 and v7 figures come from their stored full-set runs (`~/pg-test-sets/stage2/`, `diag6/` and `diag7/`). v5 figures come from its stratified sample (`diag5/`). Categories come from `test-sets/manifest_*.json`; 7 packages do not map to a category and are only counted in the totals.
- **Harness.** `~/pg-test-sets/diag71/flaw_check_v71.py score probes hooks transforms report`. This is the v7 harness adapted to v7.1's cascade, using the same transforms, hook list and random seeds. Raw rows and the summary are in `~/pg-test-sets/diag71/` on the server. Scoring took 5.9 hours (v7: 2.5 hours).

**How cascade exits are counted.** When the Scout model exits early, the reported probability is pinned to the run's threshold: benign exits are capped just under it and malware exits are raised to at least it. A probability recorded at 0.50 therefore cannot simply be compared against another threshold. In every threshold column below, a Scout exit keeps its verdict, and only Beast-scored packages are compared against the threshold. The scoring decisions don't depend on the threshold, so this matches a fresh run at that threshold.

Limits:
- This tests Stage 2 alone, not the full pipeline.
- The benign set still has no install scripts, so the hook test adds hooks to benign packages.
- Training was not rerun, and v7.1's leakage guard was not checked again.

## Result

| | v3 (0.62) | v5 (sample, 0.62) | v6 (0.945) | v7 (0.50) | **v7.1 (0.50)** | v7.1 (0.62) |
|---|---|---|---|---|---|---|
| `known` recall | 8,822 (79.8%) | — | 9,508 (86.0%) | 10,154 (91.9%) | **9,386 (84.9%)** | 8,995 (81.4%) |
| `new` recall | 7,696 (84.7%) | — | 7,786 (85.7%) | 8,440 (92.9%) | **8,586 (94.5%)** | 8,350 (91.9%) |
| All malicious (20,135) | 16,518 (82.0%) | 1,267/1,350 (93.9%) | 17,294 (85.9%) | 18,594 (92.3%) | **17,972 (89.3%)** | 17,345 (86.1%) |
| Malicious without the 1,200 stub fixtures (18,935) | — | — | — | 17,394 (91.9%) | **17,638 (93.2%)** | 17,045 (90.0%) |
| **Benign flagged (2,549)** | 390 (15.3%) | 140/500 (28.0%) | 87 (3.41%) | 29 (1.14%) | **22 (0.86%)** | 11 (0.43%) |
| AUC | 0.886 | 0.27–0.39 | 0.978 | 0.991 | **0.980** | 0.980 |
| Median latency per package | 844 ms | 5 ms | 69 ms | 171 ms | **204 ms** | 204 ms |
| Benign median latency | — | — | 305 ms | 875 ms | **1,713 ms** | 1,713 ms |

Without the stub fixtures, `known` recall is 89.8% (v7: 91.4%) and `new` recall is 97.3% (v7: 92.4%). The stub count was corrected from 900 to 1,200 on 2026-12-10, after `new/hex_loader` was found to hold the same stub (see below).

On the exact v5 sample (1,350 malicious, 500 benign):

| | Malicious flagged | Benign flagged |
|---|---|---|
| v5 at 0.62 | 1,267 (93.9%) | 140 (28.0%) |
| v6 at 0.945 | 1,165 (86.3%) | 18 (3.6%) |
| v7 at 0.50 | 1,260 (93.3%) | 8 (1.6%) |
| **v7.1 at 0.50** | **1,238 (91.7%)** | **3 (0.6%)** |
| v7.1 at 0.62 | 1,191 (88.2%) | 1 (0.2%) |

### Published v7.1 figures

| README claim | Measured | Reproduces? |
|---|---|---|
| Benign false alarms: 22 at 0.50, 10 at 0.62 | 22 at 0.50, 11 at 0.62 | Yes |
| `new` recall 8,600 (94.66%) | 8,586 (94.51%) | Yes (−14) |
| `known` recall 9,400 (85.07%) | 9,386 (84.94%) | Yes (−14) |
| Overall recall 18,000 (89.40%); 93.34% without the README's 900 stubs | 17,972 (89.26%); 93.26% | Yes, but the README misses 300 more stubs |
| Overall recall at 0.62: 17,602 (87.42%) | 17,345 (86.14%) | **No** (−257) |
| AUC 0.98038 | 0.98037 | Yes |
| Median latency 77.22 ms mixed / 574.85 ms benign | 204 ms / 1,713 ms | **No** (2.6× and 3.0× slower) |
| Transformed benign 0.4–0.6% false alarms on all 7 stress tests | 0.6–59.6% (see below) | **No** for T2 renaming and `_0x` names |
| 0/14 benign hook probes flagged | 0/14 | Yes |

### The stub finding holds, and covers 1,200 packages, not 900

v7.1 catches 0/600 `known/encoded_loader` (v7: 600) and 34/300 `new/eval_decode` (v7: 300). Every one of these 900 fixtures was decoded during this test. Each one Base64-decodes to `"use strict"; const fixture = "pg-fixture-…"; module.exports = { fixture, ok: true };`, a harmless stub, and `encoded_loader` never calls `eval`. So the v6 and v7 scores on these two categories measured the Base64 wrapper, not malware. v7.1 is right not to flag them. 

The README misses a third stub category: all 300 `new/hex_loader` fixtures run `eval(Buffer.from(blob, "hex"))` on the same harmless stub. v7.1 flags **300/300** of them, so its `hex_loader` score comes from the hex-wrapper shortcut, the same way v7's `encoded_loader` score did. In total v7.1 flags 334 of the 1,200 stub packages, against 1,200 for v7.

**The test set should drop or relabel these 1,200 packages.** Without them, v7.1 has higher overall recall than v7 (93.2% against 91.9%).

The same check on `payload_base64`, `payload_hex` and `T4_base64` found no stubs, so their drops are real (see below).

### Operating points (all 22,684 packages)

| Threshold | Benign flagged | Recall (all) | `known` | `new` | Precision |
|---|---|---|---|---|---|
| 0.30 | 67 (2.63%) | 92.0% | 87.4% | 97.6% | 99.64% |
| 0.40 | 42 (1.65%) | 90.6% | 86.1% | 96.1% | 99.77% |
| **0.50** | **22 (0.86%)** | **89.3%** | **84.9%** | **94.5%** | **99.88%** |
| 0.62 | 11 (0.43%) | 86.1% | 81.4% | 91.9% | 99.94% |
| 0.70 | 6 (0.24%) | 77.9% | 70.3% | 87.1% | 99.96% |
| 0.80 | 2 (0.08%) | 70.8% | 63.0% | 80.1% | 99.99% |
| 0.90 | 0 | 57.6% | 51.7% | 64.8% | 100% |
| 0.945 | 0 | 50.8% | 46.8% | 55.6% | 100% |

| Benign false-alarm rate | v6 recall | v7 recall | v7.1 recall |
|---|---|---|---|
| 1.0% | 75.5% | 92.2% | 89.4% |
| 2.2% | 82.3% | 93.6% | 91.4% |
| 2.4% | 83.3% | 94.3% | 91.5% |
| 5.0% | 88.8% | 97.2% | 93.4% |

The v7.1 recall column above is ranked by probability alone. Stub fixtures are included in all three columns, so v7.1's figures there are about 4.5 points lower than they would be without them.

### Cascade tiers

| Tier | Benign | `known` | `new` | Benign flagged | Median latency |
|---|---|---|---|---|---|
| Scout benign exit | 885 (34.7%) | 200 | 0 | 0 | 125 ms |
| Scout malware exit | 0 | 2,911 | 3,398 | 0 | 55 ms |
| Beast, top window only | 0 | 810 | 695 | 0 | 220 ms |
| Beast + MIL | 1,664 (65.3%) | 7,129 | 4,992 | 22 | 360 ms (mean 1,458, p95 4,931) |

- **The Scout malware exit makes no mistakes.** It fired on 6,309 malicious packages and no benign ones.
- **The Scout benign exit sends 200 `known` packages straight to a miss.** No later step can recover them: 133 `mal_newname`, 33 `T1_format`, 14 `mal_known`, 8 `T2_rename`, 8 `T3_padding` and 4 `mal_newver`.
- **Two thirds of benign packages go to the Beast.** This is why the benign median is 1.7 s. On this machine, the time goes into ONNX inference, not window building.

### Benign false alarms at 0.50

The 22 benign packages flagged, highest first. The v7 score is in brackets.

`controversial_kangaroo_pink-66` 0.807 (0.958), `respawn-cluster-service` 0.801 (0.005), `dsh-string-case` 0.779 (0.002), `@zag-js/file-utils` 0.762 (0.002), `dsh-schedule` 0.718 (0.073), `northern_albatross_amethyst-33` 0.713 (0.858), `mcp-word-bridge` 0.694 (0.012), `cryptocurrency-address-validator` 0.692 (0.003), `think-websocket` 0.655 (0.002), `url` 0.654 (0.003), `node-stdlib-browser` 0.621 (0.002), `iframe-resizer` 0.580 (0.120), `mail-xmr` 0.576 (0.061), `get-mac-address` 0.566 (0.009), `subordinate` 0.557 (0.816), `ticr` 0.539 (0.003), `swarm-js` 0.536 (0.341), `dotenv-format` 0.531 (0.004), `enhanced-word-mcp-server` 0.529 (0.936), `your-installer-package` 0.526 (0.922), `fis-command-release` 0.509 (0.019) and `three-phone` 0.504 (0.180).

- **New false alarms.** 17 of the 22 were not flagged by v7, and 24 of v7's 29 are no longer flagged. The count fell, but most of the packages it lands on are new.
- **Packages named in the v7 patch.** The four held-out packages named in `lora_patch_v7.py` are now below the threshold: `decode-jwt` 0.016, `launch-pack-core` 0.436, `hawk` 0.090 and `shell-history` 0.147. Because these test packages were named in the patch, this improvement cannot be counted as a clean test result.

Benign packages flagged, by v3/v5 rule feature, at each version's threshold:

| Feature in benign package | Packages | v3 | v6 | v7 | **v7.1** |
|---|---|---|---|---|---|
| `exec`/`spawn`/`child_process` | 396 | 196 | 26 | 15 | **11** |
| `axios`/`fetch(`/`discord`/`telegram`/`webhook` | 157 | 93 | 7 | 3 | **1** |
| `eval`/`new Function`/`atob`/`base64` | 301 | 99 | 25 | 7 | **5** |
| AST de-obfuscator decoded literals | 451 | 130 | 21 | 12 | **4** |
| `while (true)` | 81 | 26 | 3 | 0 | **0** |
| Rare-TLD URL | 19 | 7 | 2 | 0 | **0** |
| "Trojan" words | 11 | 5 | 0 | 0 | **0** |
| `git rev-parse` | 6 | 5 | 0 | 0 | **0** |

## Results per category

Sorted by v7.1 recall, lowest first. v5 is out of 30 per category.

| Set | Category | Packages | v3 | v5 | v6 at 0.945 | v7 at 0.50 | **v7.1 at 0.50** | v7.1 at 0.62 | v7.1 − v7 |
|---|---|---|---|---|---|---|---|---|---|
| known | `encoded_loader` (stub) | 600 | 46.7% | 0/30 | 1.2% | 100.0% | **0.0%** | 0.0% | −100.0 |
| new | `eval_decode` (stub) | 300 | 26.7% | 30/30 | 19.3% | 100.0% | **11.3%** | 0.0% | −88.7 |
| new | `hex_loader` (stub; flagging it is a false alarm) | 300 | 100.0% | 30/30 | 100.0% | 100.0% | **100.0%** | 100.0% | 0 |
| known | `payload_base64` | 265 | 3.8% | 27/30 | 96.6% | 99.6% | **66.8%** | 63.4% | −32.8 |
| known | `T1_format` | 530 | 77.7% | 26/30 | 74.5% | 77.4% | **78.7%** | 74.5% | +1.3 |
| known | `T3_padding` | 530 | 71.3% | 23/30 | 100.0% | 50.9% | **79.4%** | 76.8% | +28.5 |
| known | `payload_hex` | 265 | 42.3% | 25/30 | 100.0% | 100.0% | **84.2%** | 80.0% | −15.8 |
| known | `mal_known` | 722 | 82.7% | 24/30 | 84.1% | 84.5% | **84.3%** | 81.6% | −0.2 |
| known | `T4_base64` | 530 | 70.2% | 27/30 | 100.0% | 100.0% | **85.3%** | 81.1% | −14.7 |
| known | `mal_newname` | 2,497 | 82.9% | 24/30 | 88.3% | 91.7% | **85.6%** | 76.6% | −6.1 |
| new | `mal_encoded` | 400 | 93.5% | 26/30 | 96.2% | 66.5% | **85.8%** | 83.8% | +19.3 |
| known | `mal_newver` | 498 | 90.4% | 27/30 | 85.7% | 79.1% | **86.3%** | 84.1% | +7.2 |
| new | `mal_shape` | 284 | 95.1% | 29/30 | 85.9% | 76.1% | **86.6%** | 85.2% | +10.5 |
| new | `mal_stream` | 899 | 91.2% | 30/30 | 84.4% | 81.3% | **89.2%** | 87.8% | +7.9 |
| known | `T2_rename` | 530 | 68.9% | 23/30 | 48.5% | 94.0% | **89.6%** | 85.1% | −4.4 |
| new | `mal_scripts` | 299 | 93.3% | 27/30 | 86.3% | 78.9% | **90.0%** | 88.6% | +11.1 |
| known | `mal_scripts` | 479 | 96.2% | 29/30 | 89.4% | 87.7% | **92.3%** | 90.8% | +4.6 |
| new | `obfuscated_loader` | 300 | 16.0% | 30/30 | 95.3% | 100.0% | **97.0%** | 77.3% | −3.0 |
| new | `obfuscated` | 300 | 61.0% | 30/30 | 86.7% | 100.0% | **99.7%** | 93.0% | −0.3 |
| new | `split_payload` | 300 | 89.7% | 30/30 | 5.3% | 100.0% | **99.7%** | 68.3% | −0.3 |
| known | `padded_loader` | 600 | 52.2% | 30/30 | 100.0% | 100.0% | **99.8%** | 95.5% | −0.2 |
| new | `stream_clone` | 300 | 0.0% | 30/30 | 38.0% | 55.0% | **100.0%** | 100.0% | +45.0 |
| new | `env_dump` | 300 | 100.0% | 30/30 | 70.7% | 90.3% | **100.0%** | 100.0% | +9.7 |
| new | `dns_beacon` | 300 | 100.0% | 30/30 | 100.0% | 89.7% | **100.0%** | 100.0% | +10.3 |
| new | `webhook_exec` | 300 | 100.0% | 30/30 | 100.0% | 94.3% | **100.0%** | 100.0% | +5.7 |
| | 20 more categories | 7,500 | — | — | — | 100.0% | **100.0%** | 100.0% | 0 |

The 20 categories at 100% in both v7 and v7.1:
- **`known`:** `dropper`, `install_scripts`, `multi_stage`, `stealer` and `typosquat`.
- **`new`:** `credential_harvest`, `crypto_miner`, `discord_webhook`, `env_exec_net`, `net_host`, `net_sensitive`, `reverse_shell`, `script_dependency_confusion`, `script_env_exfil`, `script_net_encoding`, `script_net_host`, `script_net_sensitive`, `script_reverse_shell`, `telegram_bot` and `wallet_stealer`.

Compared with v7:
- **Every v7 regression it was meant to fix is fixed.** `T3_padding` +28.5, `mal_encoded` +19.3, `dns_beacon` +10.3, `mal_shape` +10.5, `mal_scripts` (`new`) +11.1, `mal_newver` +7.2 and `webhook_exec` +5.7. `stream_clone`, which every earlier version partly missed, is now at 100%. All five real DataDog categories in `new` improve.
- **New regressions, all in `known`:** `payload_base64` −32.8, `payload_hex` −15.8, `T4_base64` −14.7, `mal_newname` −6.1 and `T2_rename` −4.4. None of these are stubs. `mal_newname` is the largest `known` category (2,497 packages). It accounts for 133 of the 200 malware packages the Scout clears as benign, and for most of the gap between `known` recall in v7 (91.9%) and v7.1 (84.9%).
- **Behaviour at 0.62.** Recall on `split_payload`, `obfuscated_loader` and `obfuscated` drops sharply at 0.62 (−31, −20 and −7 points from 0.50). Their scores sit just above 0.50, so 0.62 is a poor operating point for obfuscated malware.

## Stress tests

### Transformed benign code (v5 benign sample, 500 packages)

The same transforms and seeds as the v7 test, using the test-set generator's own functions (`common.py`):

| Benign sample (500) | v6 (0.945) | v7 (0.50) | **v7.1 (0.50)** | v7.1 median probability | README claim |
|---|---|---|---|---|---|
| Unchanged | 18 (3.6%) | 8 (1.6%) | **3 (0.6%)** | 0.013 | 2 (0.4%) |
| T1: `/* reformatted */` + indent | 16 (3.2%) | 5 (1.0%) | **3 (0.6%)** | 0.013 | 3 (0.6%) |
| T1: indent only | 19 (3.8%) | 5 (1.0%) | **3 (0.6%)** | 0.014 | — |
| T2: identifiers, strings, numbers renamed | 89 (17.8%) | 367 (73.4%) | **298 (59.6%)** | 0.613 | 2 (0.4%) |
| T3: 320 `_pg_pad_N` functions on each side | 500 (100%) | 5 (1.0%) | **5 (1.0%)** | 0.020 | 2 (0.4%) |
| T3 without the `/* padded */` line | 500 (100%) | 7 (1.4%) | **7 (1.4%)** | 0.024 | — |
| T3 shape with neutral function names | 314 (62.8%) | 1 (0.2%) | **10 (2.0%)** | 0.042 | 2 (0.4%) |
| 10 `_pg_pad_N` functions in front | 71 (14.2%) | 8 (1.6%) | **7 (1.4%)** | 0.021 | — |
| 1 `_pg_pad_N` function in front | 25 (5.0%) | 8 (1.6%) | **3 (0.6%)** | 0.017 | — |
| T4: whole file behind `eval(Buffer.from(…,"base64"))` | 476 (95.2%) | 496 (99.2%) | **16 (3.2%)** | 0.037 | 3 (0.6%) |
| Identifiers renamed to `_0x…` names | 226 (45.2%) | 268 (53.6%) | **90 (18.0%)** | 0.331 | 2 (0.4%) |

- **Base64 shortcut.** The `eval(base64)` shortcut is mostly gone, down from 99.2% to 3.2%. v7.1 now reads the decoded payload instead of reacting to the wrapper.
- **Renaming shortcut.** Renaming is still a shortcut. With the test generator's full T2 renaming, 59.6% of benign packages are flagged, against the README's 0.4%. The README's stress-test transforms are evidently not the generator's. `_0x` identifiers flag 18.0% of benign packages, against the README's 0.4%. These two results mean the 89.6% on `T2_rename` and part of the obfuscated categories still come partly from the shape of the code, not from what it does.

Malware with the transform undone:

| Malware | As shipped | Marker removed | Marker and padding removed |
|---|---|---|---|
| `T1_format` (530), v7 | 410 (77.4%) | 437 (82.5%) | — |
| **`T1_format` (530), v7.1** | **417 (78.7%)** | **424 (80.0%)** | — |
| `T3_padding` (530), v7 | 270 (50.9%) | 287 (54.2%) | 435 (82.1%) |
| **`T3_padding` (530), v7.1** | **421 (79.4%)** | **424 (80.0%)** | **421 (79.4%)** |

Padding no longer hides the payload: `T3_padding` malware scores the same with and without its 640 dead functions (v7 lost 31 points to them). v7.1's padding collapse and token-sized windows fix v7 flaw 1's padding finding.

### Install hooks

- **Single hooks.** Each of the 14 common benign hooks was scored on a small benign file. All 14 score 0.0006–0.0007; `opencollective-postinstall` was 0.779 and flagged in v7.
- **Hooks added to real packages.** A random benign hook was added to each of the 500 benign sample packages and passed through v7.1's own `package.json` hook extraction. 2 were flagged with the hook against 3 without it (median 0.007 against 0.013).
- **Not fixed: there is still no benign test set with real `package.json` lifecycle scripts.**

## Status against the v7 flaws

| # | v7 flaw | v7.1 measured | Status |
|---|---|---|---|
| 1 | Renaming and `eval(base64)` detected by their shape; padding hides malware | `eval(base64)` on benign code: 99.2% → 3.2%. Padding: `T3_padding` 50.9% → 79.4%, with no difference once padding is removed. T2 renaming on benign code: 73.4% → 59.6%. `_0x` names: 53.6% → 18.0%. | **Partly fixed** (renaming is still a shortcut) |
| 2 | MIL aggregator traded recall for fewer false alarms in specific categories | All seven v7 category regressions recovered. New regressions in `known`: `payload_base64`, `payload_hex`, `T4_base64` and `mal_newname`. The Scout clears 200 malware packages as benign. | **Fixed, with new regressions** |
| 3 | Held-out set used to steer the model | The patch-named benign packages are now below the threshold, and the README's stub analysis is based on held-out categories. The 22,684 packages have now been consulted by three model versions. | **Not fixed** |
| 4 | Coverage and speed both worse | Coverage is up: up to 64 token-sized windows, with a median of 96% of benign code characters inside windows (v7: 56%). But the Beast scores at most 10 windows chosen by the Scout, and 1,179 benign packages (46%) have more than 10. Speed: median 204 ms (v7 171 ms), benign median 1,713 ms (v7 875 ms), 5.9 hours for the full set (v7 2.5 hours). The README's 77 ms / 575 ms do not reproduce one package at a time on 3 vCPUs. | **Coverage fixed; speed regressed again** |

## Suggested fixes

1. **Fix the test set.** Remove or relabel the 1,200 stub fixtures in `known/encoded_loader`, `new/eval_decode` and `new/hex_loader`, and freeze a fresh held-out set that no version has seen.
2. **Recover the `known` regressions on a validation split.** These are `payload_base64`, `payload_hex`, `T4_base64` and `mal_newname`. Tighten the Scout benign exit so that it never clears malware: 200 misses currently come from it alone.
3. **Train the benign side on the test generator's T2 renaming and on `javascript-obfuscator` output.** Report the transformed-benign false-alarm rate with the generator's transforms, not v7.1's own.
4. **Report latency one package at a time on a stated CPU, next to the batched figure.** The Beast + MIL path (mean 1.5 s, p95 4.9 s) is where the time goes; consider fewer Beast windows or a smaller Beast for packages over 10 windows.
5. **Add a benign set with real `package.json` lifecycle scripts.**
