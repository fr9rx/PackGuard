# Spec: Stage 1 study guide for the fair

Status: **done** 2026-12-20 (confirmed the same day). The fair is about a month away (around
mid-January 2027).

**Refreshed 2026-12-25** to v18, the end of the planned Stage 1 features, as the owner asked: all twelve
files, about 58,000 words. The owner lifted the word limit below for this: outdated text goes, everything
useful stays. The k-nearest rules, the AST view, the de-obfuscator, the count model and the grammar moved from
chapter 10 to chapter 5; chapter 10 now holds the owner's next plans.

First result (2026-12-20): `docs/stage1-guide/`, twelve files, 38,787 words (`wc -w`). The exercises use benign
inputs in `docs/stage1-guide/lab/` (an addition inside the same folder) plus existing files from
`tests/`; every exercise command was run on Windows with `build\packguard.exe`.

## Purpose

A study guide so the owner can explain every part of PackGuard Stage 1 confidently at
the fair. The reader is a systems and software engineer (computer engineering
background, loves math, newer to theoretical computer science). The guide is for the
owner, not for judges or visitors.

## Style

- Software-engineering side first: code, data structures, threads, memory, build,
  command-line options, reports, experiments.
- Theory terms are named and explained briefly (NCD, Kolmogorov complexity, entropy,
  LZ78, Jaccard), without proofs or long derivations.
- One hardware or systems analogy per new concept where it helps (caches, pipelines,
  CAMs, branch predictors, shift registers), followed by the software reality.
- Plain words, short paragraphs, one concept at a time.
- Correctness over length.

## Deliverable

`docs/stage1-guide/`, Markdown, about 40,000 words in total (±10%):

| File | Content |
|---|---|
| `README.md` | Contents and a reading plan for one day |
| `01-problem.md` | npm supply-chain malware: what it is, how it gets in, why it is hard |
| `02-core-idea.md` | Compression as similarity: NCD, light theory |
| `03-architecture.md` | How one scan flows from command line to report |
| `04-code-walkthrough.md` | File by file through `src/`: `main.c`, `chunker.c`, `compresser.c`, `normalise.c`, `boilerplate.c`, `prefilter.c`, `scanner.c`, `primitives.c`, `manifest.c`, `report.c`, `platform.c`; key functions, data structures, threads, memory handling, short excerpts |
| `05-features.md` | Raw and normalised views, CDC, payload decoding, repeat collapsing, install scripts, benign check, behavioural primitives, modes, `-M 256` |
| `06-measuring.md` | Recall, false alarms, 95% intervals, time split, leakage |
| `07-dataset.md` | Sources, filters, sizes, limits (from `dataset_index.md`) |
| `08-history.md` | v1 to v11: the experiment behind each feature |
| `09-results.md` | Results today and limits |
| `10-future.md` | k-nearest with calibrate mode, AST/grammar/count-model layers, compressor stages |
| `11-glossary.md` | Every technical term, one or two lines each |

Exercises go at the end of chapters. They run on **Windows** with
`build\packguard.exe` (built by `scripts\build-windows.ps1`) on **benign code only**;
no malware sample is ever extracted on Windows.

## Sources

`src/`, `README.md`, `docs/` (including `stage1-improvement-plan.md`,
`stage1-false-alarms.md`, `running-guide.md`), `experiments/v1` to `v11` READMEs and
results, `dataset_index.md`, `specs/stage1-k-nearest.md`.

## Scope

- Only `docs/stage1-guide/` and this spec.
- No code changes; no Stage 2 files touched.
- Nothing committed until the owner says.

## Definition of done

- All twelve files written; total word count between 36,000 and 44,000.
- Every number traced to an experiment README, results file or `dataset_index.md`.
- Every function and file name in the guide exists in `src/` (checked by search).
- Every exercise command run on Windows and works as described.

## Later

Before the fair, when the owner says so, refresh `09-results.md` and `10-future.md`
with any new results (for example the merged mode or the light mode).
