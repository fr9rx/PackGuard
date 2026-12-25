# Spec: count-model trial (Stage 1, plan section 4), experiment v15

Status: **done 2026-12-24, passed** (confirmed by the owner the same day). Branch:
`stage1/count-models`. 219 of 498 missed malware packages caught, 13 of 1,949 more benign ones
flagged, 0.6% of benign install scripts flagged. 189 of the 219 come from install scripts, where
the scanner's own rule, off in known mode, already catches 173. Results:
[`experiments/v15/`](../experiments/v15/README.md). What followed: the scanner's own rule for install
scripts ([`stage1-install-scripts.md`](stage1-install-scripts.md)), and the JavaScript model in the
scanner and the app ([`stage1-js-count-model.md`](stage1-js-count-model.md)).

## Purpose

Catch malware that has no close copy in the references. Stage 1 cannot do that by design: it
flags code that is near known malware. A count model instead learns which token usually follows
which, once from malware and once from benign code, and scores how much better the malware
model predicts a package.

This is a **trial**. It answers one question: is the idea good enough to build into the scanner?

**Order.** The owner moved the count models ahead of the grammar layer on 2026-12-24. They work
on the AST tokens of v13 without it, and they give the baseline the grammar has to beat.

## What to build

A standalone C program in `experiments/v15/`, outside the scanner. Nothing under `src/` changes;
the program may link the existing sources (`ast_js()`, `collapse_repeats()`, `collect_files()`).

| | JavaScript model | Install-script model |
|---|---|---|
| Reads | AST token stream (`src/ast_view.h`), one symbol per token | `install_scripts.txt`, one symbol per byte |
| Tables | one of malware, one of benign code | one of malware, one of benign scripts |
| Threshold | its own | its own |

- **PPM-style context counts**: predict from the longest context seen, fall back to shorter ones.
  No neural network, no learned weights.
- **Score** = bits under the benign model − bits under the malware model, per token. A package
  gets the score of its worst window, so padding does not hide a small payload.
- **Balance:** both sides are counted from the same number of symbols, because the references
  hold 8,440 malware but only 1,949 benign packages. A smaller benign table would find all
  benign code surprising.
- Every free setting (longest context, window length) is chosen inside the counted parts, from a
  short list written down before the first scoring run.

## Data

- **References:** p100, seed 20261114, in `~/pg-curve/` on the server. Read only.
- **Yardstick:** `experiments/v13/results/calibrate/packages.csv`: 2,000 malware and 1,949 benign
  packages. With rule R1 and the AST view off, Stage 1 misses **498** of the 2,000 and flags
  **121** of the 1,949, each judged without its own package name in the references.
- **Benign install scripts:** the benign test sets hold none, so without new data the script
  model has nothing to count and its false alarms would look like zero. First count how many the
  p100 benign references hold. Then fetch what is missing from the public npm registry:
  **metadata only** (the `scripts` field), no package code, at most 20 connections (raised from 10
  by the owner on 2026-12-24), obeying `429` and `Retry-After`. Use the benign rules of [`light-mode-data.md`](light-mode-data.md): version
  at least 6 months old, not deprecated, recorded downloads, name on no malware list. Extract
  the hooks with `install_scripts()` from `experiments/v2/scripts/build_dataset.py`.

## Test

1. **Five parts.** Packages that share a normalised name or a whole file (64 bytes or more,
   whitespace ignored) stay in the same part. Count on four parts, score the fifth, five times.
2. **Thresholds and settings come from the four counted parts only**, never from the part being
   scored.
3. **Alarm limit:** at most 1 point more benign packages flagged than Stage 1 flags alone, for
   both models together: 19 of 1,949. Script alarms are measured separately, on benign packages
   that have install scripts, and reported with that number of packages.
   **Settings, written down on 2026-12-24 before the first scoring run:**

   | Setting | Value |
   |---|---|
   | Prediction | PPM, escape method C, blended; contexts of 0 to 6 symbols |
   | Longest context tried | 3, 4, 6 |
   | Window tried, in symbols | JavaScript 64, 256, 1,024; install scripts 16, 64, 256 |
   | Score of a window | sum of its bits / full window length, so short files need stronger evidence |
   | Counting | one copy of each file per side; files both sides hold are left out; the larger side is cut to the smaller one's size by capping big packages |
   | Threshold | from scores inside the four counted parts (count on three, score the fourth): the lowest one that flags at most **0.6%** more benign packages there |
   | Longest context and window | those that catch most missed malware there, at that threshold; ties go to the shorter context, then the shorter window |
   | Seed of the parts | 1 |

   The threshold aims at 0.6%, not at the limit of 1%, because a threshold set exactly at the limit
   would exceed it on new packages about half of the time. Install commands that only start a local
   `.js` file are neither counted nor scored: the references leave them out on the malware side.

   **Made exact after the code review, also before the first scoring run:**

   - The 0.6% is taken of the benign packages Stage 1 does not already flag, and a threshold is
     never below 0.
   - A capped package gives the same share of each of its blocks of 512 symbols.
   - npm adds `node-gyp rebuild` to the registry's copy of a package with a `.gyp` file. That line
     is removed, because the package's own `package.json` lacks it.
   - "On no malware list" means the names in v9's index (DataDog `malicious_intent` and the two
     other sources), the references and the test sets. The OpenSSF list is not used: fetching it was
     not approved. Downloads have a lower limit of 50 a month and no upper one.
   - The benign references hold only files up to 64 KiB and packages up to 128 KiB; the malware
     references go higher. Catches within those limits are also reported on their own, because
     larger benign code was never tested for false alarms.
   - The check by time sets its thresholds with the malware from 64% to 80% by date and reports
     the newest 20%: all of it, and the part Stage 1 is known to miss. A package is only scored when
     nothing of its group was counted.
   **Added after the counting log of the first run, before any score was opened or judged:** the
   benign install scripts hold so little text (28 to 31 KB in four parts) that balancing cuts every
   malware script to its first 19 to 21 bytes. That is what the settings above say, so it stays the
   version that decides pass or fail. A second script model that counts both sides whole, without
   balancing, is run next to it with the same rules for thresholds. It is reported as **secondary**
   and cannot turn a fail into a pass. JavaScript is not affected (cap 6,496 to 8,549 tokens).
4. **Second check, by time:** count the older packages, score the newest. Reported, not part of
   the pass rule. The benign references have no publish dates (found 2026-12-24), so only the
   malware is split by date (oldest 80% counted, newest 20% scored); the benign packages scored are
   one of the five parts. Malware without a date is only counted.
5. The six test sets and the 600 held-out benign packages are **not touched**.

## Pass or fail, fixed before any run

**Pass:** at least **50 of the 498** missed malware packages are caught, with at most **19 of
1,949** more benign packages flagged, and the script model flags at most 1% of the benign
packages with install scripts.

- **Pass:** write the spec of the scanner version and leave it for the owner to confirm.
- **Fail:** write it up and stop. No second try with other settings on the same yardstick.

Also report, whatever the outcome: 95% intervals, each model alone, how many of the 498 have only
an install script, the best-scoring windows of some catches and of every false alarm, table size,
and time.

## Rules

- Runs on the server only, below `~/pg-count/`. Every run has its own tmux session under
  `systemd-run` with a memory limit of 3,500 MB. Do not touch other folders or services.
- Malware is read as text. It is never run and never leaves the server.
- The repository is public: no server address, SSH command or name of another service in any
  commit. How to connect is in the owner's private notes.
- No change under `stage 2 LLM Model/`. The project's `CLAUDE.md` holds for comments, test
  folders and commits.
- **Approved by the owner:** the metadata download above, the server folder, commits, push and a
  pull request to `main`. The session does not wait for answers. Any other risky step (deleting
  what this task did not make, another download, scoring the test sets, merging) is skipped and
  reported.
- If goals conflict, honest numbers come before speed.

## Done when

- The program is built without warnings, its tests pass, and AddressSanitizer and
  UndefinedBehaviorSanitizer find nothing.
- A test shows that the probabilities of all symbols add up to 1 in any context. Otherwise the
  scores are not bits.
- A second script, sharing no code with the first, confirms that no name and no file is shared
  between parts.
- The five-part and the time test have run and are judged by the rule above.
- An independent Opus review against this spec has no open finding.
- `experiments/v15/` holds the write-up, scripts and results; `dataset_index.md`, the improvement
  plan and this status line are updated; the pull request is open.

## Limits to state in the results

- "Missed by Stage 1" means missed without the package's own name in the references. Some of the
  498 may still belong to a family the models have counted under another name.
- The 498 come from one sample of the references, collected the same way as the counted malware.
- An attacker who knows the tables can write code that the benign model likes.

## Later, not part of this trial

The scanner version (model file, command line, report, calibrate), the grammar layer, light and
full mode, and the light-mode data set.
