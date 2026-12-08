# Spec: Stage 1 false-alarm triage

Status: confirmed 2026-12-08, done 2026-12-08. Result: [`experiments/v10/`](../experiments/v10/README.md).
Plan item: `docs/stage1-improvement-plan.md`, section 1 ("Measure first").

## Purpose

Step 6 of the plan (the learning curve, `experiments/v8/` and `experiments/v9/`) showed two things:

- Recall is flat at 98.0% from 100% of the references up, so more data no longer helps.
- 69 of 600 held-out benign packages are flagged at 100% references (11.5%), and 92 of 600 at 125% (15.3%).

This task finds out **why** each benign package was flagged, so that:

1. the next plan step can be chosen on evidence: reference cleaning, k-nearest scoring and a length-based threshold (section 5), or the AST view (section 4);
2. the ISEF write-up gets a table of false-alarm causes.

## Deliverable type

Analysis and report. No change to detection. After the report, stop and wait for the owner's decision on the next step.

## Data

Existing scan reports on the VPS (access: `docs/server.md`), produced by `experiments/v9/scripts/run_curve.sh` with `packguard --mode known -B <benign refs>`:

| Run | Folder | References | Benign flagged |
|---|---|---|---|
| 100% | `~/pg-curve/seed20261114/p100/` | `malware/` 8,440 folders, `benign/` 1,949 packages (both still on disk) | 69/600 |
| 125% | `~/pg-curve/seed20261114/p125/` | reference folders deleted with the v9 additions; only `reports/` remains | 92/600 |

- Benign reports: `<run>/reports/benign/<package>@<version>.json`, 600 per run.
- Benign test packages: `~/pg-curve/test/benign/` (600 folders).
- "Flagged" means the package-level `"flagged": true`, as `experiments/v9/scripts/summarize_curve.py` counts it. (Some unflagged reports contain chunk-level `"flagged": true`; those do not count.)
- Union of flagged packages: **98** = 63 flagged in both runs, 6 only at 100%, 29 only at 125%.
- Report fields useful for the triage: `score_raw`, `score_normalized`, `score_view`, `normalized_match`, `matched_packages` (package, ncd, chunks), `benign_vetoed`, `ignored_small_chunks`, and per chunk `file`, `kind`, `start`, `ncd`, `match`, `benign_ncd`, `benign_match`, `text`, `ignored`; per normalised chunk `length`, `ncd`, `match`, `benign_ncd`, `benign_match`.
- The 29 packages flagged only at 125% are judged from the report alone (benign chunk text, matched malware package name, scores), because the malware text they matched is no longer on the server. Mark them "malware ref text unavailable" in the table. No downloads to recover it.

## Approach

1. A Python script (standard library only) reads both runs' benign reports, reproduces the totals (fails if they are not 69/600 and 92/600), and for each of the 98 packages records measurable signals: chunk length, number of malware references and chunks matched, gap between the malware NCD and the benign NCD, raw vs normalised view, minified or bundled code, and whether the matched malware reference was added at 125%. From these it proposes a cause.
2. Every one of the 98 packages is then read by hand (benign chunk text, and for the 100% run the matched malware chunk on the server) and its cause confirmed or corrected. Every correction is noted.

### Cause categories

1. Shared template or config boilerplate that a malware reference also ships (example found: a 4-line Next.js `next.config.mjs` matched `garducctv-tool@1.1.4`).
2. One accidental match: a single reference and a single chunk.
3. Short chunk near the 256-byte floor.
4. Minified or bundled code.
5. Benign label may be wrong: the package itself looks malicious.
6. New reference added at 125%.

More categories may be added if the data shows one. Each package gets exactly one main cause.

## Outputs

- `experiments/v10/scripts/`: the triage script(s).
- `experiments/v10/results/`: per-package table (package, version, run(s) flagged, file, matched malware reference, scores, cause, hand-check note) as Markdown and CSV, and a cause-count table for 100% and 125%.
- `experiments/v10/README.md`: method and findings.
- `docs/stage1-false-alarms.md`: short summary for the write-up, table only (no figure).
- One link line in `docs/stage1-improvement-plan.md` pointing to the result.

## Definition of done

1. Each of the 98 packages has one main cause.
2. Counts per cause add up to exactly 69 (100% run) and 92 (125% run).
3. A per-package table lists package, file, matched malware reference and cause.
4. Benign-labelled packages that look actually malicious are listed separately, with the evidence.
5. A recommended next step names the plan section and the largest number of false alarms it could remove.

## Verification

1. The script reproduces 69/600 and 92/600 from the reports, or exits with an error.
2. The cause counts sum to those totals.
3. All 98 packages were read by hand; every change from the script's proposed cause is noted in the table.

## Scope

- New files listed under Outputs.
- Small edits found along the way are allowed anywhere except the `stage 2 LLM Model` folder, and each is listed in the report.
  - In `src/`: only bug fixes that change no flagged/not-flagged verdict. Each gets a test in `tests/<function>_test/` (CLAUDE.md test-file rules).
- No dataset changes. No change to existing files on the server; new server output goes to `~/pg-fa-triage/`.
- Follow CLAUDE.md: comments only as function purpose comments (docstrings in Python), no other comments.

## Malware text in the repository

Only lines from a matched malware chunk that are shared boilerplate (like the Next.js config), at most about 5 lines per case. Never the malicious part, payloads, URLs or credentials. All other malware text is read on the server only and never copied to Windows. Extracted samples are never committed.

## Pause conditions

- Ask before deleting or overwriting any file on the server.
- No approval needed: `packguard` rescans (each in its own tmux session, per CLAUDE.md), commit, push, opening the PR. Short analysis scripts run directly on the server.

## Git

Branch `stage1/fa-triage` from `origin/main`. Commit, push and open a PR into `main`. Owner's git identity; no Claude credit in commits or the PR (CLAUDE.md).

## Priority

Thorough over fast: all 98 packages read by hand, even if it takes about a full day.
