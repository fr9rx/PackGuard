# v17: the JavaScript count model in the scanner and the app

[v15](../v15/README.md) tried count models in a separate program. This version puts the JavaScript one into
`packguard` (`--count-model`, on by default in known mode) and into the Windows app. The model of install scripts is
left out by the owner's decision. Spec: [`specs/stage1-js-count-model.md`](../../specs/stage1-js-count-model.md).

**Result: it works as in the trial, but the test sets do not gain from it. 1,821 of 1,846 malware packages are
caught with and without it, and 34 instead of 33 of 600 benign ones are flagged. What it recognises is mostly
`javascript-obfuscator`: it flags all 200 of 200 packages rewritten by that tool, malware and harmless alike, and
Stage 2 does not clear the harmless ones.**

## Test sets

Known mode with the p100 references. "Before" is v16, "alone" is what the model flags by itself.

| Test set | Before | With the model | Model alone |
|---|---|---|---|
| `known_mal_newname` | 498/500 | 498/500 | 8/500 |
| `new_mal_encoded` | 335/336 | 335/336 | 105/336 |
| `new_mal_scripts` | 280/285 | 280/285 | 9/285 |
| `new_mal_shape` | 215/225 | 215/225 | 25/225 |
| `new_mal_stream` | 493/500 | 493/500 | 13/500 |
| All malware | 98.6% (1,821 of 1,846; 98.0–99.1%) | 98.6% (1,821 of 1,846) | 8.7% (160 of 1,846; 7.5–10.0%) |
| … the 662 that share nothing with the references | 642 | 642 | 14 |
| `benign`, flagged | 33/600 | 34/600 | 2/600 |

The new false alarm is `rrule@2.8.1`, for a file of translations. Stage 2 clears it.

**Why nothing is gained here although v15 caught 31 more:** v15 asked about malware that the scanner missed when
the package's own name was taken out of the references, 498 packages. In the test sets 25 are missed, and 24 of
them have an install script that the script rule does not recognise, which this model does not read.

## Real tools

200 packages of each side, rewritten by real tools (v13's set).

| Rewritten by | Benign flagged before → after | Malware caught before → after |
|---|---|---|
| nothing | 6 → 6 | 200 → 200 |
| `terser` | 12 → 12 | 197 → 199 |
| `esbuild` | 10 → 10 | 199 → 199 |
| `javascript-obfuscator`, default | **162 → 200** | 169 → 200 |
| `javascript-obfuscator`, high preset | **114 → 200** | 108 → 200 |

The model says "this went through the obfuscator", not "this is malware". That code is common among the counted
malware and absent from the counted benign code.

**Stage 2 is no safety net for this.** The unchanged v8.2 was asked about packages that only the model flags, 12
drawn at random per group:

| Only the model flags | Asked | Called malicious |
|---|---|---|
| Harmless, default | 12 of 38 | 12 |
| Harmless, high preset | 12 of 86 | 12 |
| Malware, default | 12 of 31 | 12 |
| Malware, high preset | 12 of 92 | 12 |
| `rrule@2.8.1` | 1 of 1 | 0 |

How often harmless npm packages are obfuscated this way is not measured. None of the 600 benign test packages and
none of the 1,949 benign references in calibrate's sample is.

## With `--clean`

What the model flags alone when the de-obfuscator of v14 runs first:

| Packages | `off` | `only` | `both` |
|---|---|---|---|
| Harmless, obfuscated, default | 200 of 200 | **18 of 200** | 200 of 200 |
| Harmless, obfuscated, high preset | 200 of 200 | 200 of 200 | 200 of 200 |
| Malware, obfuscated, default | 200 of 200 | 43 of 200 | 200 of 200 |
| Malware, obfuscated, high preset | 200 of 200 | 200 of 200 | 200 of 200 |
| Malware as published | 44 of 200 | 34 of 200 | 44 of 200 |
| Malware test sets | 160 of 1,846 | 125 of 1,846 | 160 of 1,846 |
| Benign test set | 2 of 600 | 2 of 600 | 2 of 600 |

With `only`, the alarm for merely using the tool goes away for its default settings. The high preset is not solved
by the de-obfuscator. All numbers are in [`clean.json`](results/clean.json).

## The model

- PPM with escape method C over the AST token stream (141 different tokens), one table counted from malware and one
  from benign code. The score of a window is the bits per token that the malware table saves; a package takes its best window.
- Order 3, windows of 1,024 tokens, limit 0.1852, chosen by v15's rule from the scores that each package got while it
  was not counted: 31 of 498 missed malware packages caught, 10 of 1,828 benign ones flagged. The setting was chosen on
  the same scores, so v15's own estimate is the honest one: 31 of 498 and 13 of 1,949.
- Then counted from all p100 references: 7.95 million tokens per side, 119,149 different runs, 408,301 bytes packed.
  It is C source, `src/count_model_data.c`, written by `src/write_model.c` of this folder. `packguard.exe` grows
  from 637 KB to 1,054 KB.
- Cost: 600 benign packages take 13.9 to 14.6 s without and 15.2 to 15.4 s with the model, about 2 ms per package. That is with one
  small reference and one thread; a full scan spends far more on distances.

## How it was checked

1. The scanner's scores equal those of v15's code on all 3,949 packages of calibrate's sample.
2. A scan against one tiny reference gives the model's verdict, because it never looks at references. This was combined
   with v13's verdicts and v16's rule. 41 packages, the one whose verdict changes and 40 at random, were scanned
   against the full references: all 41 reports are the old ones plus the new fields.
3. Its test (`tests/count_model_score_test/`) compares probabilities with v15's code and feeds it damaged tables. It
   and scans of the test packages in every `--clean` mode run under AddressSanitizer and
   UndefinedBehaviorSanitizer without a finding.
4. An independent review found no memory or scoring error. It found that code which only cleaning brings to light was
   not scored, and that settings the app had stored in new mode would have switched the model on. Both are fixed and have a test.

## Limits

- Harmless obfuscated code is flagged, see above. Very repetitive generated code can be flagged too: made-up lookup
  tables and long concatenations were.
- Malware without obfuscation is mostly not recognised by the model alone (44 of 200).
- `calibrate` does not include the model.
- With `--clean off`, a payload that is only decoded, not cleaned, is read in place in its file, as in v15.

## Baseline for the grammar layer

The grammar layer has to beat, on the same packages: 31 of 498 missed malware packages at 13 of 1,949 benign ones (v15's
estimate), and the table of real tools above, where fewer harmless obfuscated packages flagged is the open problem.

## Reproduce

On the server, with the folders of v13 to v16 in place:

```bash
bash experiments/v17/scripts/build.sh <output> <folder liblzma is installed in>
python3 -I experiments/v17/scripts/measure.py --help
bash experiments/v17/scripts/checks.sh <output>
python3 -I experiments/v17/scripts/stage2_check.py --help
```

`choose_setting.py` picks the setting and the roles, `src/write_model.c` counts and writes the C source, `measure.py`
makes [`measure.json`](results/measure.json), and `checks.sh` the time, the sanitizer scans and
[`clean.json`](results/clean.json).
