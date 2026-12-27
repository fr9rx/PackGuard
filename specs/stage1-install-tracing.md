# Spec: install scripts, traced and counted (v19)

Status: **built and measured on 2026-12-27** (confirmed by the owner on 2026-12-26). The count model and files under any name passed and are on in known
mode; the keyword rule on started files failed and has no vote. Results: [`experiments/v19/`](../experiments/v19/README.md). Branch:
`stage1/install-tracing`, made from `main` after pull request 52. The text below is the one that was confirmed before the first measurement.

## Goal

Stage 1 judges every command that npm runs at install (`preinstall`, `install`, `postinstall`) by what it does, also when
the command only starts a file.

**Why.** Install scripts are where Stage 1 still misses malware: 24 of the 25 packages missed on the test sets have one. Today the keyword rule
reads only the command line. An attack moved into a started file gets past it, and a file not called `.js`, `.cjs` or `.mjs` is not read at all.

**The decision to build is made.** The owner had the idea argued for and against. The judge advised a trial first; the owner overruled that,
because only a finished build shows the gain. Don't reopen the question. The limits below are the test.

## What it does

Every command is sorted on its own, since one line can hold several (`node a.js && curl ...`):

| The install command | What checks it |
|---|---|
| A command (`curl ...`) | A **count model of install scripts**, which takes over the keyword rule's vote. The keywords stay in the report as explanation |
| Starts a JavaScript file, whatever its name | **Tracing:** the file is compared and counted like any `.js` file, and judged by the keyword rule with its JavaScript setting, together with the local files it loads |
| Starts a shell file | Its content is treated as more commands |
| `npm run x` and its short forms | Followed to the script `x` of the same `package.json` |
| Anything else (Python, a program) | A report line that the package runs something Stage 1 cannot read. It never flags |

- Following goes at most 3 steps deep, reads each file once and never leaves the package.
- Everything Stage 1 checks today stays.
- Tracing and the model each get their own switch, in `packguard scan` and in the Windows app. With the model off, the keyword rule votes on
  commands as today, also on commands that tracing found.
- The model is built into the program as C source, like the JavaScript one. No extra file to ship.

Names, code structure and report fields are up to you.

## Limits, fixed before the first measurement

Each part is judged alone, once. No setting, keyword or limit changes after its first result.

| Part | Must catch | May flag |
|---|---|---|
| Count model | at least 183 of the 207 missed calibrate packages with a script text, in v15's five parts (keyword rule: 173) | no more benign packages than the keyword rule on the same scripts (18 of 1,302), and at most 1% of the newly collected ones that were not counted |
| Keyword rule on started files | at least 20 malware packages of the calibrate sample that all of today's checks miss | at most 35 of the 620 benign packages that only start a `.js` file |
| Files under any name | a copy of a reference named `build.dat` and started with `node` gets the verdict it gets as `build.js` | counted in the row above |

**A part that passes** is on by default in known mode. **A part that misses its limit** stays in the scanner behind its switch, off by default. If the
model fails, the keyword rule keeps its vote. If only the rule on started files fails, tracing still loads files under any name and the rule's
result is reported without a vote.

## Not allowed

- Neural networks or learned weights in Stage 1.
- Tuning on the six test sets, or opening their missed packages to design something. They are scored once, at the end.
- Any change under `stage 2 LLM Model/`.
- Malware on Windows. Samples stay on the server, are read as text, and no package code is ever run, benign or not.
- The server's address, the SSH command or the names of other services in any commit. The repository is public: search the branch's whole
  history before each push.
- Any mention of Claude in commits or the pull request.

## Approved, no need to ask again

- **Downloads, kept on the server only:**
  1. registry metadata of 100,000 npm names drawn at random, not by keyword. Half of the harmless commands found may be counted, the other half
     only measures false alarms;
  2. the packages of the 620 benign install scripts that only start a `.js` file, at most 20 MB each;
  3. the original archives of the calibrate packages that are still missed and only start a `.js` file, at most 97, from the three sources in
     `experiments/v9/providers.md`;
  4. the packages of the saved benign install scripts that start a shell file (51) or run `node` on a name without its ending (94), so up to 145, at most
     20 MB each. They measure false alarms only and are never counted into the model.
- Commits on this branch, pushing it, and a pull request to `main`. The owner merges.

**Anything else that is risky, or any other download, is not approved.** Skip it, go on with the rest and name it in the report; don't wait for an answer.

## What is known

| Fact | Source |
|---|---|
| Of 42,000 malware packages (test-set names left out), 11,341 only start a local `.js` file, 6,206 have another install script, 24,453 have none | counted 2026-12-26 from `index_cache.json` on the server |
| Calibrate sample, 2,000 malware packages with their own name hidden: 498 missed by distance. Of those 97 only start a `.js` file (of 897 such packages), 223 have another script (of 492), 171 have none, 7 are not in the index | the same index with `experiments/v13/results/calibrate/packages.csv` |
| The keyword rule catches 173 of the 498, which leaves 325. The JavaScript count model catches 30 of those, which leaves 295. How many of the 30 are among the 97 is not known | `experiments/v16/`, `experiments/v18/` |
| v15 already tried a count model of install scripts: 189 of 207 caught, 8 of 1,302 benign flagged; on newer malware 200 of 235 | `experiments/v15/README.md` |
| All 8 of those false alarms are among the 640 benign scripts whose text no other part held: 1.3%, above the 1% limit here | the same |
| Counting whole malware scripts barely helped (193 of 207). The benign side is the short one: about 30 KB of text | the same |
| In v5 the keyword rule alone flagged at least 49 of 400 ordinary packages when it read all their JavaScript | `experiments/v5/README.md` |
| 2.8% of npm packages found by search have an install script, 2.1% without those where npm added `node-gyp rebuild` itself | `dataset_index.md`, v15 |

Harmless test packages scanned with today's build: not flagged are `node build.dat` with a copy of a reference inside, `node setup.js` that sends the host name,
`sh setup.sh` with a flagged command inside, `npm run setup` with the `curl` line under `setup`, `curl` without `https://`, and a started file that only loads
the real one with `require`. All of these belong in the tests.

## Traps

- **Packages as `.tgz`:** `archive_open_tgz()` drops every file that `is_scanned_name()` refuses before anything is read. A started file with another name is
  gone by the time tracing wants it. Folder and `.tgz` must give the same verdict.
- **`node install` and `node .`** start `install.js` and the package's main file. 94 of the 2,592 saved benign scripts name a file without its ending.
- **The count model code reads words, install scripts are bytes.** `src/count_model.c` splits its input at spaces and finds each piece in a word list.
  v15 counted one symbol per byte.
- **A score is divided by the full window length,** so a short command scores lower than the whole text it came from. v15's numbers are for whole
  texts. Measure the form that the scanner uses, and choose order, window and threshold from the references only.
- **The stored malware copies are incomplete.** They lack commands that only start a `.js` file, and files that another reference already held. Measure tracing on the
  original archives, or a missing file looks like a miss of the rule.
- **The test sets hold only `.js`, `.cjs`, `.mjs` and install scripts,** and none of the 600 benign packages has an install script. They cannot show the renaming
  trick or a false alarm of this feature.
- **npm adds `node-gyp rebuild`** to the registry's copy of a package with a `.gyp` file. v15 removed it from the benign scripts; do the same.
- **The app and Stage 2 read the reports.** Add fields, don't change the ones that exist.
- **Shell files, `node` on other names and `npm run` need their own false-alarm numbers.** The 620 packages in the limits only start a `.js` file. Report the 51, the
  94 and the 142 that use `npm run` each on their own, next to what the keyword rule flags on the same text. They don't change the limits above. For
  `npm run` the `scripts` part of the `package.json` is enough, and registry metadata holds it. The three numbers come from the 2,592 scripts as saved, before
  v15's cleaning, so a few may drop out.

## Where things are

| | |
|---|---|
| Server access | `docs/server.md`. Git-ignored, so it exists only in the main checkout, not in a worktree. The firewall limits new connections: bundle work into few |
| Malware references | `~/pg-curve/seed20261114/p100` |
| Test sets and their names | `~/pg-curve/test/` and `manifest.json` in it |
| Index of all raw samples | `~/packguard-data/v9/index_cache.json`. It has the length and kind of each install script, not its text. The archives were deleted; its keys hold the path at the source |
| v15's data and saved benign scripts | `~/pg-count/` (`data/`, `scripts-data/`) |
| v18's work, with the list of the 325 missed packages | `~/pg-grammar/`, made by `experiments/v18/scripts/pick_targets.py` |
| Code to reuse, not copy | `experiments/v15/` (counting, five parts, benign scripts), `experiments/v17/src/write_model.c` (counts as C source), `experiments/v16/scripts/measure.py` (test sets without a full scan) |
| The debate, with harmless test packages | `build/install-script-debate/`, git-ignored |

Work on the server in a new folder, `~/pg-install-trace/`. Read the other folders, never change them. Each long job runs in its own tmux session with a memory limit of
3,500 MB, as in `experiments/v13/scripts/`.

`docs/stage1-guide/01-problem.md` has an uncommitted edit by the owner. Leave it as it is and out of your commits.

## Measurement

- Commit and push this spec before the first score is opened, so that the order can be proven from outside. v15 could not.
- The calibrate sample is v13's, each package judged with its own name taken out of the references.
- Report a 95% interval with every rate, and name flagged benign packages that are on the most-downloaded list.
- Report how many packages both parts catch together, on top of today's checks, and what the scan time costs.
- Every result is reported, also a bad one.

## Done when

- Both parts are measured against the limits and written up in `experiments/v19/`, with scripts that repeat it.
- With both switches off every report is as it is today, apart from `seconds`.
- The six harmless cases above are tests, and all tests pass on Windows and Linux. AddressSanitizer and UndefinedBehaviorSanitizer are clean, also on damaged and
  hostile input (endless loops of files that start each other, paths that leave the package, very long commands).
- The Windows app builds and has both switches.
- One independent Opus review of the change against this spec has no open finding.
- `README.md`, `dataset_index.md` and the study guide (`docs/stage1-guide/`) describe the result, this file's status is updated, and the pull request is open.

**Stop on 2026-12-30.** Training for the science fair starts about 2026-12-31 and needs a finished version. What is not finished by then stays off.

## Report to the owner

In plain words, for someone who was not watching: what passed and what failed with its numbers, what is on by default, what was not measured, and what is left to decide.
