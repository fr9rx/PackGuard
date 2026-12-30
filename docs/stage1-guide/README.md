# PackGuard Stage 1: a study guide

This guide explains every part of PackGuard Stage 1, the compression scanner written in C,
so that you can answer any question about it at the fair. It is written for you, the
owner, not for visitors. It assumes you know C, threads, memory and hardware well, and
that compression theory and malware are newer ground.

**State:** 2026-12-30, version v22. Every feature planned for Stage 1 is built and measured. What
comes next (one mode, one shipped file) is in chapter 10 and is not built yet. Light mode (v21) is
built: how it works is in chapter 4, sections 4.25 to 4.27, and how well in chapter 10, section 10.3.
Its 47 rules and Stage 2 on every package (v22) are in chapter 8, section 8.22.

Stage 2 (the small language models) is out of scope. It is mentioned only where the two stages work
together.

## How the guide is written

- **Software first.** Each idea is shown in the code: the function, the data structure,
  the thread that runs it, where the memory comes from and where it is freed.
- **Light theory.** Terms such as NCD, Kolmogorov complexity, entropy, LZ78 and Jaccard
  are named and explained in a few lines, without proofs.
- **One analogy per concept.** A new idea gets one hardware or systems picture (a cache,
  a pipeline, a CAM, a branch predictor, a shift register), followed straight away by
  what the software really does. The analogy is a hook for memory, not the truth.
- **Every number has a source.** Each figure comes from an experiment README or results
  file under `experiments/`, or from `dataset_index.md`. The source is named next to it.
  If you are asked about a number and cannot find its source in the guide, do not quote it.

## Contents

| File | What it covers | Time |
|---|---|---|
| [01-problem.md](01-problem.md) | npm supply-chain malware: what it is, how it gets in, why it is hard to catch | 35 min |
| [02-core-idea.md](02-core-idea.md) | Compression as similarity: NCD and the theory behind it; compression as prediction | 60 min |
| [03-architecture.md](03-architecture.md) | One scan from the command line to the JSON report | 60 min |
| [04-code-walkthrough.md](04-code-walkthrough.md) | File by file through `src/`, with data structures, threads and memory | 130 min |
| [05-features.md](05-features.md) | Every option: why it exists, how it works, what it changed. From the two views to the count models and install tracing | 130 min |
| [06-measuring.md](06-measuring.md) | Recall, false alarms, 95% intervals, time split, leakage | 50 min |
| [07-dataset.md](07-dataset.md) | Where the data comes from, how it was filtered, what is missing | 40 min |
| [08-history.md](08-history.md) | v1 to v22: the experiment behind each feature | 60 min |
| [09-results.md](09-results.md) | Results today, their limits, and the questions you will be asked | 45 min |
| [10-future.md](10-future.md) | One mode, one big file, what light mode reached, and everything else that is open | 35 min |
| [11-glossary.md](11-glossary.md) | Every technical term in one or two lines | reference |

The times are estimates for reading plus the exercises, between 10 and 11 hours in total.

## A reading plan for six days

About two hours a day, which leaves time to build and leaves a night between two hard chapters.

| Day | Read | Goal at the end of the day |
|---|---|---|
| 1 | 01 and 02 | Explain why compression can find malware, and the difference between a distance and a predictor |
| 2 | 03, then 04 up to section 4.6 | Draw the whole scan on one sheet of paper |
| 3 | Rest of 04, one source file at a time, with the file open next to the guide | Name the function that does each step |
| 4 | 05, doing each exercise | Say why each option exists, what it costs, and why five of them are off |
| 5 | 06, 07 and 08 | Defend every number against "how do you know?", and tell the story from v1 to v22 in five minutes |
| 6 | 09 and 10, then skim 11 | Say the two-minute script of section 9.11 aloud, without notes |

## If you only have one day

Read 02, 03, 05 and 09: they hold the ideas and the results, about five hours. Chapter 04 is the deepest; it is
there for questions such as "how is it parallel?" or "how do you make it fast?". On the day before the fair, read only
chapter 9 again and do exercise 9.3.

## The exercises

Most chapters end with a few exercises. They follow these rules:

- They run on **Windows** in PowerShell, from the repository root, with
  `build\packguard.exe`. Build it once with:

  ```powershell
  .\scripts\build-windows.ps1
  ```

- They use **benign code only**. The inputs are in [`lab/`](lab/): small hand-written
  JavaScript files that play the part of "malware references", "benign references" and
  "targets", plus a few existing test inputs from `tests/`. No malware sample is ever
  extracted on Windows; the real reference sets stay in their encrypted zips and are
  used only inside WSL or on the server.
- Reports are read with PowerShell's `ConvertFrom-Json`, so no extra tools are needed.

The lab folder:

```
lab/
├── refs/                         stand-in "malware" references
│   ├── groupA/invoice@1.0.0/     an invoice calculator
│   ├── groupB/calendar@2.0.0/    calendar helpers plus an install_scripts.txt
│   └── groupC/reexport@1.0.0/    a compiled TypeScript re-export stub
├── benign/                       stand-in benign references (for -B)
│   ├── calendar@2.0.0/           the same calendar code: a "copied library"
│   └── slugs@1.4.0/              unrelated text helpers
└── targets/                      packages to scan
    ├── copy@1.0.0/               byte-identical copy of invoice
    ├── renamed@1.0.0/            invoice with new names, strings, numbers and layout
    ├── restructured@1.0.0/       invoice rewritten the way a minifier does it
    ├── obfuscated@1.0.0/         invoice after javascript-obfuscator 5.12.2, default options
    ├── padded@1.0.0/             renamed invoice with 40 dead functions inserted
    ├── encoded@1.0.0/            calendar hidden in a base64 string
    ├── calendar-clone@2.0.1/     byte-identical copy of calendar
    ├── unrelated@1.0.0/          word-count helpers, similar to nothing
    ├── tiny@1.0.0/               a one-line file under 256 bytes
    ├── withscript@1.0.0/         only a package.json with an inert postinstall
    └── pinger@1.0.0/             a status checker that uses https and os.hostname()
```

Git on Windows may check these files out with CRLF line endings. That can move the raw
scores in the exercises by a few thousandths, and in one case by much more (exercise 5.3 explains why). The
normalised scores do not change, because the normalised view drops whitespace.

## Where the sources are

| Topic | Source |
|---|---|
| Code | `src/*.c`, `src/*.h` |
| Options and report format | `README.md`, `docs/running-guide.md` |
| Each version's experiment | `experiments/v1/` to `experiments/v22/` (v8 and v9 have no README, only scripts and results) |
| Datasets | `dataset_index.md` |
| False-alarm causes | `docs/stage1-false-alarms.md`, `experiments/v10/` |
| How each feature since v12 was planned | `specs/stage1-k-nearest.md`, `specs/stage1-ast-view.md`, `specs/stage1-deobfuscator.md`, `specs/stage1-count-models.md`, `specs/stage1-install-scripts.md`, `specs/stage1-js-count-model.md`, `specs/stage1-grammar.md`, `specs/stage1-install-tracing.md`, `specs/stage1-fixed-names.md` |
| Plans | `docs/stage1-improvement-plan.md`, `specs/light-mode-data.md` |
| Checks of the C code | `docs/memory-safety.md` |
| The Windows app | `docs/packguard-app.md`, `frontend/README.md` |

## The headline in one paragraph

Stage 1 compares each piece of a package with a library of known malware by asking how
much better the two compress together than apart (the normalised compression distance,
NCD). It does this on the raw bytes and on a normalised copy in which the names, strings and
numbers that an author can choose are replaced by placeholders, and it vetoes a match when the same code is just as
close to known benign code. Two more checks need no similar sample: pairs of count tables that say
whether JavaScript, or a command that npm runs at install, looks more like malware or like
harmless code. In its current form (known mode, all 8,440 malware reference folders), it flags
**98.7% of 1,846 malicious test packages (1,822)**, **97.1% of the 662 among them that share no name
and no file with the references (643)**, and **7.3% of 600 ordinary npm packages that are not among its references (44)**
(`experiments/v20/README.md`). Chapter 9 explains exactly what those test
packages are, and why neither of the first two numbers is a measure of catching brand-new malware
families.
