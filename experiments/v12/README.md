# v12: k nearest references with a calibrate mode

Stage 1 known mode judges a chunk by its single closest malware reference, so one
accidental match is enough to flag a package. This experiment lets it ask for several
close references from different malware groups instead, and adds `packguard calibrate`,
which chooses how many from the references alone, so that nobody picks k by looking at
test results. The spec is [`specs/stage1-k-nearest.md`](../../specs/stage1-k-nearest.md)
(plan section 5).

**Result: no gain on this dataset.** Calibrate chose R1, today's rule, so detection stays
at v11's 97.6% recall and 5.5% benign flagged. The feature stays in the code (see
"Decision").

## Change

- **Rules.** With d1 ≤ d2 ≤ … the lowest NCD per malware group and T the chunk's fixed
  threshold: R1, R2, R3, R5 flag a chunk when dk ≤ T; M2, M3, M5 when the mean of d1..dk
  is ≤ T. The benign margin applies to the same number. R1 is v11. Every other rule can
  only flag a subset of what R1 flags, so it can lose recall and false alarms, never add
  them.
- **`packguard calibrate`** measures all seven rules by leave-one-out on the references
  and writes the chosen one to `calibration.json`; `packguard scan -C calibration.json`
  applies it. Without `-C` the scan is v11.
- **Exact hits keep their other groups** (gap 1 of the spec). A chunk identical to a
  reference used to stop the search, so it had no second group.
- **`-k` covers the normalised view too** (gap 4).

### What a group is (gap 3)

The p100 malware folder is flat, `<name>@<version>/<file>`, so its first folder is a
package version, not a family. A group there is now the **package name without its
version, normalised** (lower case, no leading `@`, every run of `/`, `@`, `_` as one
`/`), the same rule `build_refs.py` uses for its leak check. This matters twice:

- 1,609 of the 5,142 names have several versions. Counted per folder, two versions of
  one package would have passed for two independent groups.
- 104 names are spelled two ways, `@scope@name` from v1 and `@scope_name` from v2. A
  hold-out by raw name would have left the other spelling in the references.

In the `<shape>/<name>@<version>/` layout of v1 and v2 the group is still the shape folder.

## Fixed before the run

| Setting | Value |
|---|---|
| Candidate rules | R1, R2, R3, R5, M2, M3, M5 |
| Sample | 2,000 malware packages and all 1,949 benign references, seed 1 |
| Recall tolerance | 1 point of package recall against R1 |
| Choice | Fewest false alarms among the rules within the tolerance |
| Ties | Smaller k (spec), then higher recall, then R before M (added here: the spec does not say) |
| Thresholds and margins | Known mode, unchanged: 0.70 raw, 0.65 normalised, 0.50 install scripts; 0.10 and 0.07 |
| Test sets | Scored once, with the rule calibrate chose, whatever comes out |

## R1 repeats v11

Before calibrate ran, the new code with R1 scanned the six test sets on p100. All 2,446
reports equal v11's apart from timings and the new labels: 1,802 of 1,846 malware packages
caught (97.6%) and 33 of 600 benign flagged (5.5%). Any later difference comes from the
rule, not from the scanner.

## Calibrate's result: R1

Run on the p100 references (23,444 malware files, 24,096 benign files) on the 3-core VPS.
It took 8,968 s (2 h 29 min). No test set was read.

| Rule | Package recall (95% interval) | Lost against R1 | False alarms (95% interval) |
|---|---|---|---|
| **R1, chosen** | 75.1% (73.2–76.9) | | 6.2% (5.2–7.4) |
| R2 | 65.6% (63.5–67.7) | 9.5 points | 1.6% (1.2–2.3) |
| R3 | 59.3% (57.1–61.4) | 15.8 | 0.9% (0.5–1.4) |
| R5 | 52.1% (49.9–54.2) | 23.1 | 0.4% (0.2–0.8) |
| M2 | 72.5% (70.5–74.4) | 2.6 | 3.2% (2.5–4.1) |
| M3 | 70.4% (68.3–72.3) | 4.8 | 2.2% (1.6–2.9) |
| M5 | 66.8% (64.7–68.8) | 8.3 | 1.5% (1.0–2.1) |

- **No other rule stays within 1 point of R1's recall**, so R1 is kept. M2 comes closest:
  it halves the false alarms (121 to 62 of 1,949) and loses 52 of the 1,502 packages R1
  catches. That loss is 2.6 points with a 95% interval of 1.9 to 3.3, so it is not a
  sampling accident around the 1-point limit.
- **The recall is not comparable with v11's 97.6%.** Calibrate hides every version of a
  package first, and the references were already reduced to a few packages per code
  shape, so a hidden package often has no near copy left.
- **Group recall is left out** because on p100 a group is a package name, so both
  hold-outs hide the same folders.
- **A missing k-th group is rare for small k** (gap 2): of 33,918 raw malware chunks, 132
  had fewer than 2 groups among the prefilter's candidates and 3,672 fewer than 5.

### Could the shared files have changed the choice?

`merge_malware_refs.py` (v7) kept each distinct file under one package only. In the v1 and
v2 zips 3,716 files were shipped under two or more package names, but in p100 every file
has one. A copied file therefore counts as one group instead of several, which works
against every rule except R1.

`scripts/shared_files_check.py` measures how much that matters, on the references only. It
hard-links every p100 file once under each further package name that shipped it (10,729
links), gives the scanned packages their missing files back, and rescores the 95 packages
that R1 caught and M2 or M3 lost. On p100 as it is, the script repeats 664 of calibrate's
665 verdicts.

| Rule | Lost on p100 | Still lost with shared files restored | Most the 1-point limit allows |
|---|---|---|---|
| M2 | 52 | 41 | 20 |
| M3 | 95 | 76 | 20 |

**The choice would still be R1 on this sample.** Every package that R2, R3, R5, M3 or M5
flags is also flagged by M2, so when M2 misses the limit they all do. The check does not
give new recall or false-alarm rates: it covers only the packages these rules lost. It also
cannot bring back the packages that the limit per code shape left out of v1 and v2, so it
does not show how the rules would do on references that keep every copy of a family.

## Final test run

One run on 2026-12-22 with the `calibration.json` above (rule R1) on p100
([`results/final/`](results/final/final.md)):

| | Recall (95% interval) | Benign flagged (95% interval) | Scan time |
|---|---|---|---|
| v11 | 97.6% (1,802/1,846; 96.8–98.2%) | 5.5% (33/600; 3.9–7.6%) | 2,118 s |
| **v12, rule R1** | **97.6%** (1,802/1,846; 96.8–98.2%) | **5.5%** (33/600; 3.9–7.6%) | 1,769 s |
| Calibrate's prediction for R1 | 75.1% (1,502/2,000; 73.2–76.9%) | 6.2% (121/1,949; 5.2–7.4%) | |

| Test set | v11 | v12 |
|---|---|---|
| `known_mal_newname` | 481/500 | 481/500 |
| `new_mal_encoded` | 335/336 | 335/336 |
| `new_mal_scripts` | 280/285 | 280/285 |
| `new_mal_shape` | 214/225 | 214/225 |
| `new_mal_stream` | 492/500 | 492/500 |
| `benign` | 33/600 | 33/600 |

- **Every report equals v11's** in all 2,446 packages, apart from timings and the new
  labels ([`compare_v11.json`](results/final/compare_v11.json)).
- **Calibrate predicted the false alarms well** (6.2% against 5.5%, inside each other's
  intervals) **and the recall badly** (75.1% against 97.6%). Its recall is useful for
  comparing rules with each other, not as a forecast for the test sets.
- **The shorter scan time is not a speed-up to rely on.** It is one run each, and the same
  six sets took 1,701 s before v11 with the same scoring work.

## Decision: no gain here, and it stays

Decided by the repository owner on 2026-12-23. K-nearest brought **no gain** on this
dataset, and the rules and `packguard calibrate` stay in the code anyway: Stage 1 is not
being optimised for this dataset, so a result on it is no reason to take a general feature
out.

- **The default does not change.** Without `-C` a scan uses R1, exactly as in v11.
- **The other rules are used only when calibrate chooses them** from the references it is
  given. Run it again when the references change or a new view (AST, grammar rules) is
  added, because both change the distances.
- **The tolerance stays at 1 point.** Raising it now so that M2 passes would be fitting
  the rule to a result already seen.

## Limits

- One reference set (p100, seed 20261114), one calibrate sample (seed 1) and 600 benign
  test packages.
- Hiding a package by name is still easier than a real new version when near-identical
  packages under other names stay in the references.
- Calibrate's benign packages come from the benign references, which were collected the
  same way as the 600 test packages. Another benign population may behave differently.
- The six test sets were scanned with R1 twice: once to show that the new code repeats
  v11, once as the final run. No other rule was scored on them.
- The reference fingerprint in `calibration.json` covers file names and sizes, not
  contents, so an edit that keeps a file's size gives no warning.

## Reproduce

On the VPS, with the references and test sets in `~/pg-curve/`, the v11 reports in
`~/pg-norm-floor/rescan/p100/` and a build of this code in `~/pg-k-nearest/bin/packguard`:

```bash
mkdir -p ~/pg-k-nearest/scripts
cp experiments/v12/scripts/* ~/pg-k-nearest/scripts/
cd ~/pg-k-nearest
tmux new-session -d -s pg-k-r1 "bash scripts/run_r1_check.sh 2>&1 | tee r1_check.log"
tmux new-session -d -s pg-k-calibrate "bash scripts/run_calibrate.sh 2>&1 | tee calibrate_run.log"
tmux new-session -d -s pg-k-final "bash scripts/run_final.sh 2>&1 | tee final_run.log"
python3 -I scripts/compare_reports.py --curve ~/pg-curve --old ~/pg-norm-floor/rescan/p100 \
    --new final/p100 --out final/compare_v11.json
python3 -I scripts/summarize.py --curve ~/pg-curve --old ~/pg-norm-floor/rescan/p100 \
    --new final/p100 --calibration calibrate/calibration.json --out final/summary
python3 -I scripts/shared_files_check.py --packguard bin/packguard --packages calibrate/packages.csv \
    --malware ~/pg-curve/seed20261114/p100/malware --benign ~/pg-curve/seed20261114/p100/benign \
    --tests ~/pg-curve/test --work shared --out shared_files_check.json
```

Start each tmux session after the one before it has finished.
