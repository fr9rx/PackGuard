# PackGuard Stage 1: a study guide

This guide explains every part of PackGuard Stage 1, the compression scanner written in C,
so that you can answer any question about it at the fair. It is written for you, the
owner, not for visitors. It assumes you know C, threads, memory and hardware well, and
that compression theory and malware are newer ground.

Stage 2 (the ModernBERT filter) is out of scope. It is mentioned only where Stage 1
hands work to it.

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
| [02-core-idea.md](02-core-idea.md) | Compression as similarity: NCD and the theory behind it | 50 min |
| [03-architecture.md](03-architecture.md) | One scan from the command line to the JSON report | 45 min |
| [04-code-walkthrough.md](04-code-walkthrough.md) | File by file through `src/`, with data structures, threads and memory | 100 min |
| [05-features.md](05-features.md) | Views, chunking, payload decoding, repeat collapsing, install scripts, the benign check, primitives, modes, `-M 256`, the AST view, de-obfuscation | 75 min |
| [06-measuring.md](06-measuring.md) | Recall, false alarms, 95% intervals, time split, leakage | 40 min |
| [07-dataset.md](07-dataset.md) | Where the data comes from, how it was filtered, what is missing | 35 min |
| [08-history.md](08-history.md) | v1 to v11: the experiment behind each feature | 50 min |
| [09-results.md](09-results.md) | Results today and their limits | 30 min |
| [10-future.md](10-future.md) | k-nearest with a calibrate mode, deeper code views, compressor stages | 40 min |
| [11-glossary.md](11-glossary.md) | Every technical term in one or two lines | reference |

The times are reading times plus the exercises, about 8 hours in total.

## A reading plan for one day

| Block | Time | Read | Goal at the end of the block |
|---|---|---|---|
| 1 | 08:30–09:30 | 01, then 02 up to "Why NCD is not a perfect metric" | Explain why a byte-level similarity can find malware |
| Break | 09:30–09:45 | | |
| 2 | 09:45–11:00 | Rest of 02, all of 03 | Draw the whole scan on one sheet of paper |
| Break | 11:00–11:15 | | |
| 3 | 11:15–13:00 | 04, one source file at a time, with the file open next to the guide | Name the function that does each step |
| Lunch | 13:00–14:00 | | |
| 4 | 14:00–15:15 | 05, doing each exercise | Say why each option exists and what it costs |
| Break | 15:15–15:30 | | |
| 5 | 15:30–16:45 | 06 and 07 | Defend every number against "how do you know?" |
| Break | 16:45–17:00 | | |
| 6 | 17:00–18:15 | 08 and 09 | Tell the story from v1 to v11 in five minutes |
| 7 | 18:15–19:00 | 10, then skim 11 | Answer "what next?" and "why not a neural network?" |

If you have less time, read 02, 03, 05 and 09: they hold the ideas and the results.
Chapter 04 is the deepest; it is there for questions such as "how is it parallel?" or
"how do you make it fast?".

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
scores in the exercises by a few thousandths; the normalised scores do not change,
because the normalised view drops whitespace.

## Where the sources are

| Topic | Source |
|---|---|
| Code | `src/*.c`, `src/*.h` |
| Options and report format | `README.md`, `docs/running-guide.md` |
| Each version's experiment | `experiments/v1/` to `experiments/v14/` (v8 and v9 keep only `results/`) |
| Datasets | `dataset_index.md` |
| False-alarm causes | `docs/stage1-false-alarms.md`, `experiments/v10/` |
| Plans | `docs/stage1-improvement-plan.md`, `specs/stage1-k-nearest.md`, `specs/stage1-ast-view.md`, `specs/stage1-deobfuscator.md` |

## The headline in one paragraph

Stage 1 compares each piece of a package with a library of known malware by asking how
much better the two compress together than apart (the normalised compression distance,
NCD). It does this on the raw bytes and on a normalised copy in which names, strings and
numbers are replaced by placeholders, and it vetoes a match when the same code is just as
close to known benign code. In its current form (v11, known mode, all 8,440 malware
reference folders), it flags **97.6% of 1,846 malicious test packages (1,802)** and
**5.5% of 600 held-out benign packages (33)** (`experiments/v11/README.md`). Chapter 9
explains exactly what those test packages are, and why the first number is not a
measure of catching brand-new malware families.
