# v18: the grammar layer

[v17](../v17/README.md)'s count model reads a syntax tree token by token and sees three tokens back. This version
first joins tokens that often stand together into **rules** (Re-Pair), so that the model reads whole code shapes
such as `process.I.I`. It is built into `packguard` (`--grammar`) and the Windows app. Spec, with the test and
its pass rule fixed in advance: [`specs/stage1-grammar.md`](../../specs/stage1-grammar.md).

**Result: a gain is not proven, so the grammar is off by default (`--grammar 0`), also in known mode. At equal
false alarms the model catches 37 of 278 malware packages with rules and 16 with tokens, but the 95% interval of
that difference reaches from −8 to +39. On the test sets it catches no more malware (1,821 of 1,846 with and without
it) and flags 36 instead of 34 of 600 benign packages.**

"Not proven" is not "no gain": the numbers lean towards the rules, but they rest on few packages. What the grammar does
give is an explanation. For a flagged package the report names the shapes that weighed most.

## Rules against tokens

The question: at the same number of false alarms, does the count model catch more of the malware that Stage 1 misses
today? The **deciding packages** are the 278 that known mode without the count model misses, that hold JavaScript, and
that hold no output of `javascript-obfuscator`.

| Fixed in advance | Needed | Result |
|---|---|---|
| Rules catch more at equal false alarms (2 benign packages in each of the five parts) | 95% interval of the difference above 0 | 37 against 16, difference +21, **interval −8 to +39: no** |
| Benign packages flagged in addition, with the limits a scan would have | at most 19 of 1,949 | **13: yes** |

Both had to hold.

**Why the interval is so wide.** In every part, 2 of about 365 benign packages may be flagged, so the limit sits at
the third-highest benign score. Draw the packages again, and a handful of benign ones with high scores move the
limit and with it many malware packages. The 37 catches come from 30 unrelated groups of packages, the 16 from 15.

| Same comparison on | Packages | Rules | Tokens | Difference, interval |
|---|---|---|---|---|
| **the deciding packages** | 278 | 37 | 16 | +21 (−8 to +39) |
| all missed malware | 325 | 54 | 33 | +21 (−8 to +40) |
| only those with the obfuscator's output | 18 | 17 | 17 | 0 (−1 to +2) |
| the deciding ones, against v17's setting (order 3, window 1,024) | 278 | 37 | 20 | +17 (−9 to +36) |

With **limits taken only from the four counted parts**, as a real scan has them:

| | Rules | Tokens |
|---|---|---|
| Deciding packages caught | 39 of 278 | 13 of 278 |
| All missed malware caught | 56 of 325 | 30 of 325 |
| Benign flagged in addition | 13 of 1,949 | 13 of 1,949 |

This looks better for the rules, but the pass rule asks for the interval above, and that was fixed before any run.

**Check by time**, as in v15 (learned from older malware, limits from the next slice, scored on the newest). The
two columns do not have the same number of false alarms, so they cannot be compared directly:

| | Rules | Tokens |
|---|---|---|
| Newest malware caught | 698 of 1,395 (50.0%) | 277 of 1,395 (19.9%) |
| … of those Stage 1 is known to miss | 20 of 79 | 5 of 79 |
| Benign flagged | 7 of 364 | 2 of 364 |

The setting was chosen anew inside every part. For rules it came out as 256 rules (three parts), 1,024 and 4,096
(one each), with one or two symbols of context; for tokens order 3 in four parts and order 4 in one. The window was 1,024
tokens every time. Every setting's result is in [`compare.json`](results/compare.json).

## Test sets

Known mode with the p100 references and `--grammar 1`, scored once. "Before" is v16, without a count model.

| Test set | Before | v17, tokens | v18, rules | Rules alone (v17 alone) |
|---|---|---|---|---|
| `known_mal_newname` | 498/500 | 498/500 | 498/500 | 9 (8) |
| `new_mal_encoded` | 335/336 | 335/336 | 335/336 | 131 (105) |
| `new_mal_scripts` | 280/285 | 280/285 | 280/285 | 29 (9) |
| `new_mal_shape` | 215/225 | 215/225 | 215/225 | 55 (25) |
| `new_mal_stream` | 493/500 | 493/500 | 493/500 | 71 (13) |
| All malware | 1,821/1,846 | 1,821/1,846 | **1,821/1,846** (98.6%; 98.0–99.1%) | **295** (160) |
| … the 662 that share nothing with the references | 642 | 642 | 642 | 56 (14) |
| `benign`, flagged | 33/600 | 34/600 | **36/600** (6.0%; 4.4–8.2%) | 4 (2) |

By itself the model catches nearly twice as many as v17's, 295 instead of 160, but the distances and the script rule already
catch every one of them. As v17 found, 24 of the 25 missed packages have an install script that the script rule does not
recognise, and this model does not read scripts.

The three benign packages that only the model flags are tables: `rrule@2.8.1` (translations; v17 flagged it too), `png-async@0.9.4`
(a CRC table of 256 numbers) and `@aws-lite/ssm@0.2.5` (a list of objects).

## Real tools and `--clean`

200 packages of each side, rewritten by real tools (v13's set). "Before" is v16.

| Rewritten by | Benign flagged: before, v17, v18 | Malware caught: before, v17, v18 |
|---|---|---|
| nothing | 6, 6, 7 | 200, 200, 200 |
| `terser` | 12, 12, 13 | 197, 199, 199 |
| `esbuild` | 10, 10, 11 | 199, 199, 199 |
| `javascript-obfuscator`, default | 162, 200, **200** | 169, 200, 200 |
| `javascript-obfuscator`, high preset | 114, 200, **200** | 108, 200, 200 |

The open problem of v17 stays: harmless code that went through the obfuscator is flagged every time.

What the model flags alone when the de-obfuscator of v14 runs first, with v17's figure in brackets
([`clean.json`](results/clean.json)):

| Packages | `off` | `only` | `both` |
|---|---|---|---|
| Harmless, obfuscated, default | 200 of 200 (200) | **8 of 200** (18) | 200 of 200 (200) |
| Harmless, obfuscated, high preset | 200 of 200 (200) | 200 of 200 (200) | 200 of 200 (200) |
| Malware, obfuscated, default | 200 of 200 (200) | 55 of 200 (43) | 200 of 200 (200) |
| Malware, obfuscated, high preset | 200 of 200 (200) | 200 of 200 (200) | 200 of 200 (200) |
| Malware as published | 59 of 200 (44) | 49 of 200 (34) | 59 of 200 (44) |
| Malware test sets | 295 of 1,846 (160) | 262 of 1,846 (125) | 295 of 1,846 (160) |
| Benign test set | 4 of 600 (2) | 4 of 600 (2) | 4 of 600 (2) |

## What a hit shows

The report names up to 5 shapes of the best window that weighed most towards malware. For `@capacitor-bmo/biometric@9999.0.1` from
the test sets, which collects data about the computer and sends it away ([`hits.json`](results/hits.json)):

| Shape | Bits | Times |
|---|---|---|
| `process.I.I` | 24.7 | 6 |
| `process.…` | 15.0 | 4 |
| `try { … } …` | 12.9 | 6 |
| `catch …` | 12.6 | 7 |
| `I.I()` | 11.8 | 6 |

`I` is any name, `S` a string, `N` a number, `…` an open part ([legend](../../docs/running-guide.md#reading-code-shapes)). The
shape that most often weighs most in the 295 hits is `I.I()` (125 packages), a call without arguments such as
`os.hostname()`. No shape is malicious by itself: harmless code is full of `I.I()` too. Shapes explain the score and have no vote.

The rules themselves, out of 256 (a rule stands for 2 to 16 tokens, half of them for 4 or less):

| Most frequent | Points most clearly to malware | Points most clearly to benign code |
|---|---|---|
| `I; I` | `I(N, S)` | `exports.I = I` |
| `I.I` | `I(N)` | `I.I` |
| `I = …` | `I[I(N)](…)` | `this.…` |
| `I(…)` | `I[…](…)` | `I; I` |
| `var I = …` | `-N; -N` | `this.…(…)` |

What points to malware is mostly the obfuscator: `I[I(N)](…)` is its `_0x1a2b[_0x3c4d(0x1f)](…)`. It occurs 16,321 times in
the counted malware and not once in the counted benign code. All 20 of each kind, with their counts, are in [`rules.json`](results/rules.json).

## The model

- **Rules.** Re-Pair over the same balanced files that the counts use, malware and benign together: the most frequent pair
  of neighbours becomes a rule, again and again. A pair needs at least 5 unrelated groups of packages, so that one campaign
  cannot write the grammar. The rules are frozen; a scan applies them in the order they were made.
- **Counts.** PPM with escape method C as in v15 and v17, over rules in place of tokens. The bits of a rule are spread evenly over the
  tokens it stands for, windows stay measured in tokens, and a score stays bits per token.
- **Setting.** 256 rules, 1 symbol of context, windows of 1,024 tokens, limit 0.1208, chosen by the spec's rule from the
  scores each package got while it was not counted: 38 of 278 deciding packages caught, 10 of 1,828 benign ones flagged. It was chosen on
  the same scores, so the figures of the comparison above are the honest estimate. The limit is stored with four digits, as
  in v17; rounding lowered it a little, and with 0.1208 it is 11 benign packages.
- **Shipped.** Learned and counted from all of p100: 7.95 million tokens per side, joined into 2.9 and 3.0 million symbols;
  45,845 different runs, 148,164 bytes packed, in `src/grammar_model_data.c` (0.4 MB of source). v17's table stays for `--grammar 0`.

**Cost** ([`cost.json`](results/cost.json)): 600 benign packages, one thread, one tiny reference, median of three rounds. The rounds
differ by 1 to 2 s (one by 7 s), so the last digit means little. A full scan spends far more on distances.

| | Time per package | Peak memory |
|---|---|---|
| No count model | 23.1 ms | 49.5 MiB |
| Tokens (`--grammar 0`) | 24.6 ms | 65.8 MiB |
| Rules (`--grammar 1`) | 25.3 ms | 63.4 MiB |

The program grows from 864 KB to 1,050 KB on Linux and from 1,054 KB to 1,234 KB on Windows, because it now holds both tables.

## How it was checked

1. **The scanner's scores equal the experiment's own code** on all 3,949 packages of calibrate's sample. 43 packages, the three whose
   verdict changes and 40 at random, were scanned against the full references: every report is the old one plus the new fields.
2. **Joining loses nothing.** All 45,704 files of p100 expand back to the same tokens. The learner gives the same rules as a slow
   independent one in its test, and the scanner's join gives the same symbols as applying one rule after another.
3. **Scores are bits.** The probabilities of all words and rules add up to 1 in every context tried, in a small model and in the shipped one.
4. **The parts share nothing:** 0 names and 0 files in two parts, by v15's second script, which shares no code with the first.
5. **Same result every time.** Grammar and counts were built twice, with 1 and 2 threads: identical. With `--grammar 0`,
   60 of 60 reports equal those of the scanner from before this change (p100, packages from all six test sets and the real tools), and
   with `--grammar 1` 60 of 60 are the same with 1 and 3 threads (p010), both apart from `seconds`. Linux and
   Windows give the same 729 reports on harmless files, in all three `--clean` modes.
6. **Hostile input.** Nine files of 1 MiB, among them one token a million times, pairs that join at every level and tokens that no rule
   joins: at most 0.22 s for the model with rules, plus 0.21 s for the syntax tree ([`hostile.txt`](results/hostile.txt)).
7. **Sanitizers.** No finding by AddressSanitizer and UndefinedBehaviorSanitizer (tests, 2,000 damaged tables, a scan in each `--clean` mode)
   and by ThreadSanitizer (one scan). See [`checks.log`](results/checks.log), which also holds points 4 and 5, and
   [`docs/memory-safety.md`](../../docs/memory-safety.md).
8. **An independent review** against the spec found no fault in the scanner, the app or the comparison. It recomputed the chosen settings
   and the sums, and its own version of the interval gave the same results as `compare.py` on made-up data. It found one test that
   had been loosened so far that it no longer tested its subject; that test is strict again and passes. It also asked for the note on
   the rounded limit above and for the sources of the shapes in this page.

## Limits

- **Few packages decide.** With 2 false alarms allowed per part, only a large gain could have been proven.
- The same 498 missed packages already judged v15 and chose v17's setting. They are not a fresh sample.
- Malware and references come from one collection, and "missed" means missed without the package's own name.
- None of the 1,949 benign packages holds the obfuscator's output, so false alarms on such code show only in the real-tools table.
- **Repetitive harmless code can be flagged:** tables of numbers, lists of objects. A made-up file of half a million `a;` is, too.
- An attacker who knows the rules can write code in shapes that benign counts like.
- The resampling within each part, with whole groups drawn anew, is this experiment's reading of the spec. It was written down
  in `compare.py` and committed before the first run.
- `calibrate` does not include the grammar.

## Reproduce

On the server, with the folders of v13 to v17 in place, each step in its own session with a memory limit:

```bash
bash experiments/v18/scripts/build.sh trial <bin> <folder liblzma is installed in>
for step in prepare folds compare ship; do bash experiments/v18/scripts/run_all.sh $step; done
cp ~/pg-grammar/work/ship/model1.c src/grammar_model_data.c
bash experiments/v18/scripts/build.sh scanner <bin> <folder liblzma is installed in>
bash experiments/v18/scripts/build.sh sanitizers <bin> <folder liblzma is installed in>
for step in rules sets hits clean; do bash experiments/v18/scripts/run_all.sh $step; done
for check in off threads cost sanitizers hostile harmless; do bash experiments/v18/scripts/checks.sh $check; done
```

`prepare` and `off` need the scanner from before this change, as `packguard` for `prepare` and as `packguard-before` for the checks. The
split runs take about 15 minutes on three cores, everything else a few minutes each.
