# Spec: k nearest references with a calibrate mode (Stage 1, plan section 5)

Status: **done 2026-12-23**, confirmed 2026-12-19, calibrate mode added 2026-12-20.
Result: **no gain on this dataset**. Calibrate chose R1 (today's rule) on p100, and the one
final test run repeats v11 exactly (97.6% recall, 5.5% benign flagged). The rules and
calibrate mode stay in the code by the owner's decision, because Stage 1 is not optimised
for this dataset. Results: [`experiments/v12/`](../experiments/v12/README.md). The
weighted-voting suggestion below is not built.

## Purpose

Make Stage 1 a better compression detector in general, not fit it to the benchmark.
Today a chunk is judged by its single closest malware reference, so one accidental
match (a shared config, helper or template) is enough to flag it. Several close
references from different malware groups are stronger evidence. This spec adds a
decision on the k nearest references, and a **calibrate mode** that chooses k from the
user's own references, so no human picks k by looking at test results.

**Rules for the whole spec:**

- k is chosen only by `packguard calibrate`, from the references, by a selection rule
  fixed before any run.
- The thresholds are not tuned: they stay at today's known-mode values (0.70 raw,
  0.65 normalised, 0.50 install scripts; benign margins 0.10 raw and 0.07 normalised).
- The six test sets and the 600 held-out benign packages are scored **once**, at the
  end, and the result is reported whatever it is.

## What exists already

- `packguard -k <n>` (`src/main.c`) lists, per chunk, the n closest reference groups
  and each group's lowest NCD (`closest_groups()`, from `group_best` in
  `src/scanner.c`). A group is the first folder below the reference directory.
  Identical reference chunks are merged and keep all their groups (`extra_groups`).
- So the k-th nearest *group* distance is already computed when `-k` is on.

**Gaps found in the code:**

1. **Exact-hash hits stop at one group.** `score_alone()` and `score_chunk()` return on
   an exact hash hit, and `group_hit()` sets every other group to `DBL_MAX`. A chunk
   identical to one reference therefore has no 2nd..k-th distance. Fix first: when
   groups are wanted, still score the remaining candidates after an exact hit.
2. **Prefilter limit.** Only the `-p` (default 256) LZJD candidates get an NCD. Groups
   outside them show `DBL_MAX`. Fine for small k; record how often the k-th group is
   missing.
3. **What a group is** depends on how the reference folder was built. Check that the
   first folder in the v9 p100 references is the code shape (or another family-like
   unit) and not a package version; if it is not, use the package key
   (`package_key()`) or regroup the folder.
4. `-k` covers the malware references of the raw view. Check whether the normalised
   view (`norm_refs`) and install-script chunks fill the group list too; if not, add it.

## Candidate rules

For each chunk, let d1 ≤ d2 ≤ … be the lowest NCD per malware group, and T the
chunk's fixed threshold (raw, normalised or install script).

| Rule | Chunk flagged when |
|---|---|
| R1 (today) | d1 ≤ T |
| R2, R3, R5 | dk ≤ T: at least k different groups within T |
| M2, M3, M5 | mean(d1..dk) ≤ T |

- The benign check uses the same statistic (dk or the mean) against the closest benign
  distance, with the fixed margins.
- The package verdict is unchanged: any non-ignored chunk flagged, or an install-script
  chunk under its threshold, or the primitive rule.
- R1 must reproduce today's verdict for every package.

## Calibrate mode

```
packguard calibrate [-B benign_refs] [--sample n] [--seed s] [--recall-tolerance p]
                    [-o calibration.json] <malware_refs>
```

Leave-one-out on the references themselves:

1. **Sample.** With a fixed seed, draw `--sample` packages (default 2,000) from the
   malware references and as many from the benign references (or all, if fewer).
2. **Malware, package held out.** For each sampled malware package, hide **every
   version** of that package name from the malware references and scan it with the rest.
   Record, for every candidate rule, whether the package is caught. This is the
   **package recall**: a new version of a known family.
3. **Malware, group held out.** Also hide the package's whole group and scan again. This
   is the **group recall**: a family with no reference. Reported only; not used to choose.
4. **Benign.** For each sampled benign package, hide it from the benign references and
   scan it against the malware references and the remaining benign references. Record,
   for every candidate rule, whether it is flagged: the **false-alarm rate**.
5. **Choose.** Among the candidate rules whose package recall is at least R1's package
   recall minus the tolerance, take the one with the fewest false alarms. Ties go to the
   smaller k. R1 always qualifies, so when nothing does better the answer is R1.
6. **Write `calibration.json`.**

`--recall-tolerance` is in recall points, default 1. Choose it **before** the run and
never change it after seeing test results; that would be tuning on the test sets.

One calibrate run scans every sampled package once per hold-out with `-k 5`, and every
candidate rule is evaluated from that one scan, so the cost does not grow with the
number of candidate rules.

### `calibration.json`

- the chosen rule and k, the tolerance, the seed and the sample sizes;
- a fingerprint of the malware and benign reference folders (file count and a hash of
  the file list), so `scan` can warn when the references changed since calibration;
- for every candidate rule: package recall, group recall and false-alarm rate, each with
  a 95% interval;
- the run time.

`packguard scan` reads `calibration.json` (an option such as `-C calibration.json`) and
applies the chosen rule; without it, the rule is R1. Calibrate is rerun whenever the
references change or a new view is added (AST, grammar, count models), because those
change the distances.

## Suggestion: weighted voting (a decimal k)

Added 2026-12-21 as an idea only. It is not part of the steps or the definition of done.

k counts groups, so it is a whole number. Weighted voting gives the effect of a decimal
k: each close group votes with a weight that depends on how close it is, and the chunk
is flagged when the votes add up to at least s, which can be a decimal such as 1.5.

- Example weight: `w(d) = 1 − d/T` for d ≤ T, otherwise 0. An exact copy votes 1, a
  match right at the threshold votes 0. Score = the sum over the 5 nearest groups.
- With T = 0.70 and s = 0.8: one match at 0.45 votes 0.36 and is not flagged; three
  matches at 0.30, 0.35 and 0.38 vote 0.57 + 0.50 + 0.46 = 1.53 and are flagged.
- With this weight, s above 1 can never flag a chunk that matches a single group, even
  an exact copy. The R rules have the same limit for k of 2 or more.
- Benign check: only groups closer than the nearest benign reference by the margin vote.
- Calibrate could choose s with the same selection rule and no extra scans, because
  `-k 5` already gives the distances. Fix a short list of s values before the run (for
  example 0.25, 0.5, 0.75, 1.0, 1.5): a fine search makes it easier to fit the sample.
- Try it only after the whole-number rules have a result to compare with.

## Steps

1. Fix gap 1 (exact-hit groups) and check gaps 3 and 4. Unit test: a chunk identical to
   a reference in group A and close to one in group B lists both groups.
2. Add the candidate rules to `scan`, behind the calibration file; check that R1
   reproduces v11's verdicts on every package.
3. Build `packguard calibrate` as above. Test inputs go in `tests/<function>_test/`.
4. Run calibrate on the p100 references on the VPS, in its own tmux session; keep
   `calibration.json`.
5. Score the six test sets and the 600 benign packages **once** with that
   `calibration.json` on p100 (own tmux session).
6. Report recall and benign flagged with 95% intervals next to v11 (97.6%, 5.5%) and
   next to calibrate's prediction.

Results go in `experiments/v12/` (README, scripts, results), like v11.

## Definition of done

- Gap 1 fixed and tested; R1 reproduces v11 verdicts exactly.
- Calibrate mode built and tested; `calibration.json` produced on p100.
- One final test run, reported against v11 and against calibrate's prediction,
  including the result "no gain" (R1 chosen) if that is what it shows.
- Scan time against v11's 2,118 s for the six sets, and calibrate's run time.

## Scope and pause points

- No change to Stage 2 files.
- No change to known-mode defaults without the user's go-ahead.
- Ask before deleting reference folders or reports on the VPS.
- Ask before running more than one final test run.

## Limits to state in the results

- Leave-one-out with the package held out is still easier than real new versions if
  near-identical packages under other names stay in the references.
- The benign sample comes from the benign references, which were collected the same
  way as the 600 test packages; a different benign population may behave differently.

## Paper

- Raff and Nicholas, "An Alternative to NCD for Large Sequences, Lempel-Ziv Jaccard
  Distance" (KDD 2017) uses nearest-neighbour voting over LZJD; check before citing.
