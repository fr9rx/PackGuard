# 8. History: v1 to v11, the experiment behind each feature

Every feature in Stage 1 exists because an experiment showed a gap. This chapter tells that story
in order. For each version: the question, what changed, how it was measured, the result and the
lesson. Learn the one-line summaries in the table first; the sections give the detail.

| Version | Date (from its README or the plan) | Question | Answer in one line |
|---|---|---|---|
| v1 | 2026-10-24 | Does NCD against known malware work, and how fast? | Known malware and clones yes, unseen families mostly no; the LZJD prefilter makes it 160× faster |
| v2 | 2026-10-25/26 | How many examples per family? Do install scripts help? | One per code shape, newest first; install scripts help; new campaigns are 10–12% |
| v3 | 2026-10-26/27 | Can cheap rules cut the false alarms? | Tiny chunks, boilerplate references and a script threshold: 10 → 1 benign alarms of 400 |
| v4 | 2026-10-27 | Does disguise defeat it? | Yes on raw bytes; the normalised view lifts recall from 9.8% to 64.8% |
| v5 | (after v4) | One threshold for everything? | No: a known mode and a new-campaign mode with behavioural primitives |
| v6 | 2026-10-29 | Can known mode reach high recall at low false alarms? | Yes: benign veto, payload files, repeat collapsing: about 95% recall at 2.2% |
| v7 | 2026-11-05/06 | A bigger benign set; one malware set | 2,549 benign packages; v1 + v2 merged into 8,440 folders |
| v8 | (results only) | Would more references help? | Yes up to 100%: recall 86.3% → 98.0% |
| v9 | 2026-11-15/16 | And beyond 100%? | No: recall flat, false alarms up; additions removed |
| v10 | 2026-12-08 (plan) | Why are benign packages flagged? | Half come from tiny normalised chunks |
| v11 | 2026-12-11 | Fix the biggest cause | `-M 256`: benign 11.5% → 5.5%, recall 98.0% → 97.6% |

## 8.1 v1: does it work at all?

**Question.** Can NCD against a reference set of known malware separate malicious from benign
packages, and can it run fast enough?

**Setup.** The v1 malware set (39,119 files, 69,249 distinct chunks, 5,904 packages in 4,778 code-shape
groups) as references. A test set of 195 packages of at most 32 KiB of JavaScript in five categories:
50 known (in v1), 35 new versions of v1 names, 35 new names, 50 popular benign, 25 long-tail benign. A
laptop (Intel i3-1315U) under WSL with 4 processors (`experiments/v1/README.md`).

**The speed problem and the prefilter.** Brute-force NCD against every reference took a median 33.6 s
per package; the whole test would have taken 5–6 hours. The LZJD prefilter (chapter 2, section 2.9)
picks 256 candidates per chunk and was **160 times faster** (19.5 s instead of 3,106 s on 59 packages
scanned both ways), with **every malicious package at exactly its brute-force score**. The full 195-package
test then ran in 2 min 1 s, at 0.23 s per package after a one-time load.

**Detection.** At a threshold of 0.19, just below the lowest benign score:

| Category | Flagged |
|---|---|
| Known malware | 50/50 |
| New names (renamed clones) | 32/35 |
| New versions | 23/35 |
| Benign | 0/75 |
| Known malware with its family left out | 12/50 (24%) |

AUC over all malware 0.962; recall with no false alarm 88%.

**What it matched.** Each report started listing `matched_packages`, which explained the two near-misses
on the benign side: `body-parser` matched the typosquat `boby_parser` (which ships a copy of the real
library), and `isexe` matched a 2-line TypeScript stub.

**Size.** Tiny files defeat NCD: of 13 malicious packages under 300 bytes, only 7 were flagged at 0.19.

**Threads.** On the native Windows build, scaling flattened after 4 threads, because each LZMA call reset
a 2.3 MB hash table sized by the 1 MiB dictionary (memory-bound).

**Lessons, as v1 wrote them.** Drop trivial reference chunks and down-weight tiny targets; detect copied
libraries; and accept that Stage 1 recognises families it has seen and does not generalise to new ones.
"That is what NCD against a reference set does, and it is the gap stage 2 has to fill."

## 8.2 v2: which examples, and install scripts

**Questions.** How many packages per code shape and per name should the references keep? Do install
scripts help?

**Setup.** All 23,825 DataDog zips of 1 MiB or less, 22,907 usable. A **time split**: references from before
2026-04-01, tests from on or after it. Test sets `mal_shape` (300, one per random code shape),
`mal_stream` (200 random), `ben_general` (400 popular packages) and `ben_scripts` (64 popular packages with
install scripts) (`experiments/v2/README.md`).

**Results.**

- **Ratio:** keeping 2, 3, 5, 10 or unlimited packages per shape caught **no extra malware** and raised no
  false alarm; it only cost memory and load time. Newest-first beat earliest-first slightly (AUC 0.690 →
  0.697 on `mal_shape`) at the lowest cost (28.5 s load, 1.22 GB). Chosen: `s1_n3_latest`.
- **Install scripts:** AUC from 0.62 to 0.69 on `mal_shape` and 0.63 to 0.66 on `mal_stream`, with 0 of 64
  popular script packages scoring below 0.46.
- **New campaigns:** only 10–12% recall at 0.19. Only 9 of the 300 `mal_shape` tests shared a code shape with
  older malware. The unseen-family gap again, now measured on time.
- **False alarms:** 10 of 400 at 0.19, from compiled-TypeScript stubs and copied libraries (`supertest`
  matched `eslint-supertest` at 0.030). Ignoring chunks under 256 bytes would halve them.

**Engineering in the same version.** The 64 KiB dictionary, the thread pool and the inverted LZJD index
gave **identical scores** on the 7 settings run with both builds, and scanning the 964 test packages took
about 265 s instead of 613 s (2.3× faster).

**Lesson.** Variety beats volume: one example per shape is enough. Install scripts must be in the
references. And new campaigns need something other than nearest-neighbour similarity.

## 8.3 v3: three cheap fixes for false alarms

**Question.** Can simple rules remove the v2 false alarms without hurting recall much?

Three changes, from `docs/v2-suggestions.md`, measured on the frozen v2 sets (`experiments/v3/README.md`):

| Change | Option | Benign at 0.19 | Recall `mal_shape` / `mal_stream` at 0.19 |
|---|---|---|---|
| v2 baseline | | 10/400 | 10.3% / 12.0% |
| Ignore JavaScript chunks under 256 B | `-m 256` | 5/400 | 9.0% / 11.5% |
| Drop boilerplate reference chunks | `-b 1` | 1/400 | 8.7% / 11.5% |
| Separate install-script threshold 0.45 | `-s 0.45` | 1/400 | script-only recall 2/36 → 7/36 |

- The tiny-chunk rule needed a fallback so no package went unscored: the largest chunk sets the score and
  the report says `low_confidence`. It was exercised by `tests/write_package_test`.
- `is_boilerplate()` dropped 322 of 51,351 distinct reference chunks. The one remaining false alarm,
  `supertest`, matched a renamed copy of its own library. That needed benign references, which came in v6.
- The flag from the scanner matched an independent Python recomputation in 964 of 964 reports.
- The v1 regression baseline (50/50, 32/35, 23/35, 12/50, 0/75) was kept.

**Lesson.** Cheap, explainable rules can remove most stub-driven false alarms. The copied-library class
needs a different idea.

## 8.4 v4: disguise

**Question.** Known malware gets renamed, reformatted, padded and encoded. Does that defeat Stage 1?

**The benchmark.** The 120 malware and 58 benign packages (with JavaScript) of the v1 test, each passed
through four transforms by `experiments/v4/scripts/mangle.py`: T1 format, T2 rename identifiers, strings,
numbers and files, T3 18 KiB of dead-code padding, T4 whole-file base64. 712 targets. The originals stay in
the references, so this measures **known-family robustness**, not new campaigns (`experiments/v4/README.md`).

**Changes.** The normalised view (`-n 1`), inline payload decoding (`-e 1`), the exact normalised hash, and
content-defined chunking (`-c`).

**Results at 0.19.**

| Tier | v3 | v4c2 (`-c 2 -n 1 -e 1`) |
|---|---|---|
| T1 format | 15.8% | 90.8% |
| T2 rename | 0.8% | 90.0% |
| T3 padding | 22.5% | 30.0% |
| T4 base64 | 0% | 48.3% |
| **All** | **9.8%** | **64.8%** |
| Benign flagged | 0% | 2.6% |

At 0.30 overall recall went from 28.7% to 75.2%, at 0.50 from 40.2% to 85.8%. The exact normalised hash matched
211 of the 480 variants, and the normalised view set the package score for 405 of 480.

**The CDC surprise.** CDC on both views (`-c 1`) was faster but **lost** T3 recall (16.7%), because fixed
overlapping windows had kept a mostly-original chunk after the insertion. CDC on the normalised view only
(`-c 2`) became the setting.

**Lessons.** Formatting and renaming are essentially solved by the normalised view. Padding (T3) is still
hard. False alarms rise when the view gets more general.

## 8.5 v5: two modes

**Question.** Can one threshold serve renamed known families and brand-new campaigns?

**Changes.** Two presets in one binary (`experiments/v5/README.md`):

- **Known / mangled** (`--mode known`): v4c2 views with a JavaScript threshold of 0.62 and a script
  threshold of 0.50.
- **New campaigns** (`--mode new`): raw NCD plus **behavioural primitives**, no normalised view,
  threshold 0.50.

By this point Stage 2 had been built, so Stage 1 was run at an aggressive, recall-oriented setting with
the idea that Stage 2 clears the false alarms.

**Results.**

- Known mode at 0.62 on the v4 benchmark: **91.9%** recall (441/480), **35.3%** benign flagged (82/232).
  `mal_known` alone 97.5%.
- New mode at 0.50 on the new-campaign set: **75.0%** recall (375/500), **16.6%** benign (77/464). Known mode on
  the same set: 55.6% recall with 37.7% benign at 0.50.
- New mode on the v4 benchmark collapses on T2 (renaming defeats raw NCD) and flags all 58 benign T4 controls
  (the `eval` + `decode` primitive fires on every base64 wrapper).

**The key finding.** AUC of known mode on the benchmark was 0.9176; at a 5% false-alarm rate recall was 82.7%.
"95% recall at 5% false alarms is not reachable by moving the NCD cutoff. It needs a better score and the benign
veto." v5 also sketched a two-model compression score (compress a chunk with a malware dictionary and with a
benign dictionary, compare the two sizes), an idea that returns in chapter 10.

**Lesson.** One number cannot carry both jobs. When classes overlap, change the score, not the threshold.

## 8.6 v6: the benign veto and the T1–T4 goals

**Question.** Can known mode reach 94–100% recall on every tier with at most 5% benign flagged?

**Changes** (`experiments/v6/README.md`):

1. **Benign references and a two-class rule** (`-B`, `-g`, `-G`): flag a chunk only when
   `ncd_malware ≤ threshold` and `ncd_malware + margin < ncd_benign`. The benign set: 5,211 npm packages, 171 MB
   of JavaScript.
2. **Payload files** (`-e 2`): each decoded payload is also scored as `<file>#payload<n>`, in both views. The
   printable check accepts valid UTF-8.
3. **Repeat collapsing** (`-x 1`) in the normalised view.
4. **Separate thresholds per view** (`-u`): 0.70 raw, 0.65 normalised, 0.50 install scripts.
5. **Report fields** for Stage 2: `benign_ncd`, `benign_match`, `normalized_chunks`, `benign_vetoed`.
6. **`-q`** for the benign prefilter.

**Method.** Tuned on a separate validation set of 960 targets (same design, different packages, another seed);
each scan stores every chunk's distances, so `scripts/tune.py` replays any rule without rescanning. The first
operating point was frozen before the test scan; after one look at the test, the selection rule was changed and
the parameters were taken from the validation grid again. v6 says so openly (chapter 6, section 6.6).

**Results on the test benchmark** (default `-q 64`):

| Tier | v5 known (0.62) | v6 known | Goal |
|---|---|---|---|
| T1 format | 97.5% | 97.5% | 95–100% |
| T2 rename | 97.5% | 94.2% | 94–100% |
| T3 padding | 79.2% | 94.2% | 91–100% |
| T4 base64 | 93.3% | 96.7% | 94–100% |
| Benign flagged | 35.3% | 2.2% (5/232) | 0–5% |

The ablation (chapter 5, section 5.8) showed the veto doing most of the work on false alarms (59.1% → 1.3% at
`-q 256`), repeat collapsing lifting T3, and payload files lifting T4. On the v2 time-split set, v6 known mode
flagged 2.4% of 464 unseen benign packages and found 50.0% of new-campaign malware: fewer than v5, whose extra
hits came with flagging half of all benign packages.

**What it still missed.** Of the 21 missed test variants: 4 content-free stubs whose attack lived in
`package.json`, which the benchmark drops; 2 genuinely new pieces of code (new-campaign cases); 2 tiny files
whose normalised form also occurs in benign code.

**Cost.** About 55% more scan time and 1.1 GB more memory than v5, from the second reference set.

**Lesson.** A model of benign code is what lets the thresholds go high enough to catch disguised malware.

## 8.7 v7: more benign data, one malware set

No new detection code; data work (`experiments/v7/README.md`, `dataset_index.md`):

- **v7 benign corpus** with the `npm` CLI: 2,821 tarballs, filtered into 2,549 benign packages (70.4 MiB of
  JavaScript).
- **Combined malware references:** v1 and v2 merged with one copy of each file, 8,440 package folders, 486 MiB,
  91,639 distinct raw chunks; a benign control scored the same as before.
- **Mode test sets** (built 2026-11-06 on a cloud instance): 20,135 packages covering the categories of both modes,
  later exported as encrypted zips.

## 8.8 v8: the learning curve

**Question.** Is Stage 1 limited by its method or by its data?

**Method.** One fixed test set (1,846 malware in five real categories, 600 benign), scanned with known mode and the
benign veto, with nested random subsets of the references: 10%, 25%, 50%, 75% and 100% of the malware package names
and of the benign pool, seed 20261114 (`experiments/v8/results/results_seed1.md`, `build_curve_sets.py`).

**Results.**

| References | Malware refs | Benign refs | Recall | Benign flagged |
|---|---|---|---|---|
| 10% | 861 folders | 195 | 86.3% | 17.83% (107/600) |
| 25% | 2,134 | 487 | 91.8% | 13.83% (83/600) |
| 50% | 4,240 | 974 | 94.7% | 12.33% (74/600) |
| 75% | 6,373 | 1,462 | 96.3% | 13.33% (80/600) |
| 100% | 8,440 | 1,949 | 98.0% | 11.50% (69/600) |

Recall rose with every step. False alarms mostly fell, but not monotonically (75% is higher than 50%). A second seed
did not finish and was excluded.

**Lesson.** Up to 100%, more data helped. The open question was whether it would keep helping.

## 8.9 v9: growing beyond 100%

**Question.** Does more data, from other providers, keep helping?

**Method.** New malware references from NPMAnalysis, malicious-package-dataset and extra DataDog samples, filtered for
quality, leakage, duplicates and the v2 ratio (1,604 new folders, chapter 7, section 7.8), grown together with 2,489 new
benign references, scanned at 110%, 120% and 125% (`experiments/v9/results/curve_results.md`).

**Results.**

| References | Recall | Benign flagged |
|---|---|---|
| 100% | 98.0% | 11.50% (69/600) |
| 110% | 98.0% | 11.83% (71/600) |
| 120% | 98.0% | 14.33% (86/600) |
| 125% | 98.0% | 15.33% (92/600) |

v9 also scored the T1–T4 categories of the mode test sets (530 packages per tier) at 100% and 125%
(`experiments/v9/results/t1t4_results.md`): at 100%, 99.4% T1, 97.4% T2, 97.4% T3, 98.3% T4, 98.1% over all tiers
(2,080/2,120); at 125% every tier was slightly lower (97.5% overall).

**Lesson.** The curve is flat after 100%: these sources added no recall and added false alarms. The additions were
removed. Coverage is not the only limit any more; the method and the quality of references are.

## 8.10 v10: why are benign packages flagged?

**Question.** Where do the 69 (100%) and 92 (125%) benign false alarms come from?

**Method.** No new scan. A script collected the chunks that set each flag and their signals; a C helper
(`experiments/v10/scripts/normview.c`, built with `src/normalise.c`) printed normalised chunks exactly as known mode
scores them; all 98 flagged packages were read by hand and given one main cause; every package was looked up on npm
and OSV to check its label (`experiments/v10/README.md`).

**Results.**

| Cause | 100% | 125% |
|---|---:|---:|
| Short chunk under 256 B (normalised view) | 36 (52%) | 34 (37%) |
| Library code copied into a malware reference | 12 (17%) | 12 (13%) |
| Accidental match | 9 (13%) | 7 (8%) |
| Shared template or generated boilerplate | 8 (12%) | 6 (7%) |
| Minified or bundler-generated code | 4 (6%) | 4 (4%) |
| New reference added at 125% | 0 | 29 (32%) |
| Benign label wrong | 0 | 0 |

The biggest cause was a gap in v3's rule: the 256-byte floor protected raw chunks only, and normalised chunks of 6 to
236 bytes, shapes like `module .exports ={I :S }`, matched malware exactly. Copied libraries were the second cause:
`express` matched malicious clones `express-js-web` and `epxresso`; `eslint` matched `stylelint-recommended`.

**Lesson.** Read the false alarms one by one before fixing anything. The cause counts are upper bounds on what a fix
can remove, and they pick the next step.

## 8.11 v11: the normalised-chunk floor

**Question.** Does applying the 256-byte floor to normalised chunks remove the short-chunk false alarms, and at what
cost?

**Change.** `-M <bytes>`; `--mode known` sets 256 (chapter 5, section 5.11).

**Method.** The selection rule was fixed first (256 bytes if it costs at most 18 malware packages at p100). A sweep from
the stored reports gave each candidate's verdicts (exact for verdicts, confirmed by a re-scan), then a re-scan with the new
binary confirmed 0 verdict mismatches in 2,446 packages (`experiments/v11/README.md`).

**Results at p100.**

| | v6 (curve run) | v11 |
|---|---|---|
| Malware recall | 98.0% (1,810/1,846) | **97.6% (1,802/1,846; 96.8–98.2%)** |
| Benign flagged | 11.50% (69/600) | **5.50% (33/600; 3.94–7.62%)** |

At 125% (sweep only, since those references were deleted): 98.0% → 97.7% recall and 15.3% → 7.8% benign. The 36 benign
packages removed at p100 were exactly the 36 the triage had blamed on short chunks. The remaining 33 have other causes:
copied libraries (12), accidental matches (9), templates (8), minified or bundled code (4).

Scan time was 2,118 s for the six sets against 1,701 s in the curve run; the change adds no scoring work, and the
difference was not investigated.

**Lesson.** A measured, targeted fix with a pre-set rule: half the false alarms for 8 malware detections.

## 8.12 The pattern across versions

Read the table at the top again and notice the rhythm:

1. **Measure** on a fixed set (v1, v2, v4, v8).
2. **Find a gap** by reading what failed (tiny files, stubs, renaming, padding, overlap with benign code, short
   normalised chunks).
3. **Add the smallest feature** that targets that gap, behind an option, defaulting to the old behaviour.
4. **Check that nothing else moved**: regression baselines (v3 kept v1's numbers), identical-output checks after
   speed work (v2), ablations (v4, v6).
5. **Record limits** in the README of the version.

That rhythm is worth describing at the fair as much as any single number.

## Exercises

### 8.1 Replay the history in the lab

Score the four "disguised" lab targets with v3-style, v4-style and v6-style settings:

```powershell
$lab = "docs\stage1-guide\lab"
$settings = [ordered]@{
  "v3 (raw only)"        = @("-p", "0", "-c", "0", "-n", "0")
  "v4c2 (-c 2 -n 1 -e 1)" = @("-p", "0", "-c", "2", "-n", "1", "-e", "1")
  "v6 known mode"        = @("--mode", "known", "-B", "$lab\benign")
}
foreach ($name in $settings.Keys) {
  $line = foreach ($t in "renamed@1.0.0", "padded@1.0.0", "encoded@1.0.0", "calendar-clone@2.0.1") {
    $a = $settings[$name]
    $r = build\packguard.exe @a "$lab\refs" "$lab\targets\$t" 2>$null | Out-String | ConvertFrom-Json
    "{0} {1}" -f $t.Split("@")[0], $r.score
  }
  "{0,-22} {1}" -f $name, ($line -join " | ")
}
```

**What you should see:** with v3 settings every disguised target scores high (0.77 to 0.98) and the clone about 0.04.
With v4c2 settings the renamed copy drops to 0.0000, the encoded one to about 0.158, the padded one to about 0.218. With
v6 known mode all four score 0.0000, the same story as T2, T4 and T3 in sections 8.4 and 8.6.

Now look at the verdicts, not the scores, in known mode:

```powershell
$lab = "docs\stage1-guide\lab"
foreach ($t in "renamed@1.0.0", "padded@1.0.0", "encoded@1.0.0", "calendar-clone@2.0.1") {
  $r = build\packguard.exe --mode known -B "$lab\benign" "$lab\refs" "$lab\targets\$t" 2>$null | Out-String | ConvertFrom-Json
  "{0,-22} flagged {1}  vetoed {2}" -f $t, $r.flagged, $r.benign_vetoed
}
```

**What you should see:** `renamed` and `padded` flagged; `encoded` and `calendar-clone` **not** flagged, with
`benign_vetoed` 3 and 2. Both hide or copy the calendar code, and the calendar code is also in the benign references, so
the veto applies, to the decoded payload file just as to the plain copy. A score of 0 is not a verdict; the veto is part
of the rule.

### 8.2 Five-minute story

Without notes, tell the v1 → v11 story aloud in five minutes, one sentence per version, each with one number. Check
yourself against the table at the top.
