# Spec: minimum length for normalised chunks

Status: confirmed 2026-12-11, done 2026-12-11. Result: [`experiments/v11/`](../experiments/v11/README.md).
Plan item: `docs/stage1-improvement-plan.md`, section 5 (short-chunk bias), chosen from the
false-alarm triage in [`experiments/v10/`](../experiments/v10/README.md).

## Purpose

Stage 1 known mode (`--mode known -B`) flags 69 of 600 held-out benign packages at 100%
references (11.5%) and 92 of 600 at 125% (15.3%). The triage found that 36 of the 69
(45 of the 92) are flagged **only** by normalised-view chunks under 256 bytes. Raw
JavaScript chunks under 256 bytes are already left out of the verdict (`-m`, default
256), but normalised chunks, including normalised decoded payloads, have no minimum.

This task adds that minimum, measures its effect on recall and false alarms, and makes it
the known-mode default. The results serve both the scanner (new default) and the ISEF
write-up (before/after numbers with a short method).

## Deliverable type

Measured code change, full version: measurement, code, tests, one real re-scan, write-up,
PR.

## Work

1. **Sweep from existing reports, no scan.** A Python script (standard library only) reads
   the existing step 6 reports on the VPS for p100 and p125 (`~/pg-curve/seed20261114/p100/reports/`
   and `p125/reports/`, all six categories: `benign` plus the five malware categories) and
   recomputes each package's verdict for a normalised minimum of 0, 32, 64, 128 and 256 bytes:
   a package is flagged when a non-ignored raw chunk is flagged, a normalised chunk of at least
   the minimum is flagged, or the primitive rule fires. Minimum 0 must reproduce every
   package's original `"flagged"` value (1,810/1,846 malware and 69/600 benign at p100; 92/600
   benign at p125), or the script exits with an error. Output: recall and false alarms per
   minimum and run, with 95% intervals, and the list of packages that change verdict.
2. **Pick the value.** 256 bytes if it loses at most 18 malware packages at p100 (recall stays
   at or above 1,792/1,846, a cost of at most 1 point). Otherwise the largest swept value that
   stays within that budget. If none does, stop and ask.
3. **Code (`src/`).**
   - New option `-M <bytes>`: leave normalised-view chunks shorter than this out of the
     verdict. Same range check as `-m` (0 to `SPLIT_THRESHOLD`). Default 0. `--mode known`
     sets it to the chosen value; options after `--mode` override it, as for the others.
     `-M 0` reproduces the old v6 behaviour.
   - A normalised chunk under the minimum gets `"ignored": true` in the report and is left out
     of the package verdict, `score_normalized`, the normalised match fields and the
     `benign_vetoed` count, as raw ignored chunks are.
   - New report field `ignored_small_norm_chunks` (count). The existing `ignored_small_chunks`
     keeps its meaning (raw chunks only).
   - No fallback for the normalised view: when every normalised chunk of a package is short,
     the view adds nothing for that package. The existing raw fallback (largest short raw
     chunk, low confidence) is unchanged.
   - Usage text lists `-M` and the known-mode value.
4. **Tests.** Extend `tests/write_package_test/` (a package flagged only by a short
   normalised chunk: flagged with `-M 0`, not flagged and marked ignored with the chosen
   value, count field correct). Add a parse test for `-M` in `tests/<function>_test/` named
   after the C function that parses options. Inputs and generated files stay in the test
   folder (CLAUDE.md).
5. **Re-scan.** Build the new binary into `~/pg-norm-floor/` on the VPS (the installed
   `packguard` is not touched). Re-scan p100, all six test sets, with the p100 references, the
   same command as `experiments/v9/scripts/run_curve.sh` (`--mode known -j 3 -B`), in its own
   tmux session. Reports go to `~/pg-norm-floor/`.
6. **Write-up.** `experiments/v11/`: scripts, results (sweep table, re-scan table,
   before/after) and README with method and limits. Short update to
   `docs/stage1-false-alarms.md` (result of the next step). One link line in plan section 5.
   The owner's uncommitted edit to plan section 1 ("finished") is committed with a note that
   real obfuscators and bundlers (`javascript-obfuscator`, `terser`, webpack, esbuild) are
   still untested.

## Definition of done

1. The sweep table exists for p100 and p125; minimum 0 reproduces every original verdict.
2. With the chosen value, p100 recall is at least 1,792/1,846.
3. The re-scan's package verdicts match the sweep's for the chosen value, package by package,
   in all six sets.
4. The new tests and all existing tests pass; the build shows no warnings.
5. A PR from `stage1/norm-chunk-floor` into `main` is open.

Expected, not a target: about 33 to 40 of 600 benign flagged at p100.

## Verification

- Sweep script: exits non-zero unless minimum 0 reproduces the original verdicts.
- `make` on the VPS with no warnings; the test folders' scripts print PASS for every check.
- A comparison script reads the re-scan reports and the sweep's expected verdicts and prints
  any package that differs (must be none).
- Report: the commands and their actual output.

## Scope

- Allowed: `src/`, `tests/`, `experiments/v11/`, `docs/`, `specs/`.
- Not allowed: the `stage 2 LLM Model` folder, dataset changes, changes to existing files on
  the server.
- CLAUDE.md rules: purpose comments only (function and one-line struct comments; docstrings in
  Python), test-file layout, no Claude credit in commits or the PR, owner's git identity.

## Pause conditions

- Ask before deleting or overwriting any existing file on the VPS, including the installed
  `packguard` binary.
- Stop and ask if no swept minimum stays within the 1-point recall budget.
- If the re-scan and the sweep disagree: investigate; if the cause is not a bug in this
  change, stop and ask.
- No approval needed: building in `~/pg-norm-floor/`, analysis scripts, the re-scan in tmux,
  commit, push, opening the PR. Never merge.

## Server

VPS access: `docs/server.md`. 3 cores, free for this task: scan with 3 threads.

## Priority

Correct numbers over speed.
