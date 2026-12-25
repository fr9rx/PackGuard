# Spec: the grammar layer (Stage 1, plan section 4), v18

Status: **done 2026-12-25** ([`experiments/v18/`](../experiments/v18/README.md)). Gain not proven: 37 against 16 of 278
deciding packages, 95% interval of the difference −8 to +39. The default in known mode is `--grammar 0`. Branch:
`stage1/grammar`, made from `main` after [pull request 50](https://github.com/fr9rx/PackGuard/pull/50) (the count model, v17)
was merged. The owner asked the building session to open the pull request itself.

## Purpose

The count model reads JavaScript token by token and sees three tokens back. The grammar first joins pairs of
tokens that often occur together into **rules**, and pairs of rules into larger ones (Re-Pair). The count model
then reads whole code shapes, so the same three steps back cover much more code.

Two things should get better:

1. **Catch more malware that Stage 1 misses today.** The count model alone adds little: 31 of 498 missed
   packages in [v15](../experiments/v15/README.md), nothing on the test sets in
   [v17](../experiments/v17/README.md).
2. **Explain a hit.** The count model gives a number and a file. A rule is a code shape a person can read.

This is the last planned feature of Stage 1. It is built into the scanner and the app right away, and the
measurement decides only whether it is switched on.

## Done when

| Check | Pass |
|---|---|
| `packguard scan --grammar 0\|1` works and needs no file or folder next to the program | yes |
| With `--grammar 0`, reports against the build before this task, on 60 packages from the six test sets and the real-tools packages | identical apart from `seconds` |
| Joining and then expanding a file's tokens gives the same tokens | every p100 file |
| Probabilities of all symbols add up to 1 in any context, otherwise the scores are not bits | tested |
| The scanner's scores equal those of the experiment's own code | every package of the v17 comparison |
| Building the grammar and the counts twice; reports with 1 and 3 threads; Linux against Windows on harmless input | identical |
| No package name and no file shared between the five parts | confirmed by a second script that shares no code with the first |
| The comparison below has run and set the default | yes, whatever comes out |
| Six test sets, real tools and `--clean` measured, next to v17's figures | yes |
| Hostile input of 1 MiB each (one token repeated, pairs that join at every level, no pair that fits) | under 1 s each |
| AddressSanitizer and UndefinedBehaviorSanitizer (tests, damaged tables, one scan), ThreadSanitizer (one scan) | no finding |
| Makefile, `scripts/build-windows.ps1`, all existing tests, the app's tests | pass, no warnings |
| Review by an independent Opus subagent against this spec | no open finding |
| Write-up and documents (see "Deliver"), everything committed and pushed to `stage1/grammar` | done |

## What to build

### The grammar

- **Input:** the token stream the count model reads today, `ast_js()` with decode 1 and then
  `collapse_repeats()`. JavaScript only.
- **Learning** happens offline, in `experiments/v18/`, never during a scan. The most frequent pair becomes a
  rule, again and again, until the wanted number of rules is reached.
- **One grammar for both sides**, learned from malware and benign code together, from the same balanced files
  and shares the counts use. The two models must read the same symbols, or their bits cannot be compared.
- **Frozen.** A scan applies the rules in the order they were made and never adds one. The same input gives the
  same symbols on every machine.
- **No rule reaches across two files.** A rule only ever holds words of the fixed token list, never text of a
  package, so a shape can be printed safely.

### In the scanner

- **The grammar feeds the count model and has no vote of its own.** With `--grammar 1` the model reads rules in
  place of tokens; it is still one score against one limit. The same evidence must not be counted twice.
- **Windows stay measured in tokens**, and a score stays bits per token. A rule's bits are spread evenly over the
  tokens it covers.
- `--grammar 1` needs the count model. Given together with `--count-model 0` it is an error. When known mode
  switched the grammar on by itself, `--count-model 0` simply switches both off.
- It follows `--clean` exactly as the count model does, including code that only cleaning brings to light.
- Rules and counts are built into the program next to v17's table, which stays for `--grammar 0`. Today's table
  packs a token into one byte; rules need more, and v17's scores must not change.
- **Size does not matter** (owner's decision): take the setting that catches most and drop no entries to save
  space. GitHub's limit of 100 MB per file still holds. If the C source gets near it, embed the table in another
  way. Report program size, memory and time per package, with and without the grammar.
- **Not in `calibrate`**, like the count model.

### What the user sees

- **Report**, only with `--grammar 1`: that the grammar was on, and for a package the count model flags, up to 5
  shapes of its best window that weighed most towards malware. Each has its readable form, its bits and how often
  it occurs there.
- **Readable** means close to code, for example `I.exec(S)` for a call with a string, with `…` where a shape is cut
  off. A legend in the documentation explains `I`, `S` and `N`.
- **App:** a switch in the scan panel and on the Advanced page, like the count model's, and the shapes in the box
  of a flagged package. Settings stored by an older version get the default of their mode; v17 had a fault there.
- Shapes explain a hit. They never decide one, and the texts must not suggest otherwise.

## The comparison: rules against tokens

It asks one question: at the same number of false alarms, does the count model catch more missed malware with
the grammar than without it?

### Data

- p100, seed 20261114, in `~/pg-curve/` on the server: 8,440 malware and 1,949 benign packages.
- **Which packages Stage 1 misses:** taken from v13's calibrate run,
  `experiments/v13/results/calibrate/packages.csv`: 2,000 malware and all 1,949 benign packages, each judged without
  its own name in the references. Rules and counts are still learned from all 8,440 malware packages, apart from the
  part being scored. **No new calibrate run:** the owner ruled out the 6 to 7 hours that judging all 8,440 would take.
- **Missed** means: not flagged there (498 packages) **and** not flagged by the install-script rule of
  [v16](../experiments/v16/README.md). That is today's known mode without the count model.
- **The deciding packages** are the missed ones that have JavaScript and **no output of `javascript-obfuscator`**
  (names like `_0x1a2b`, `_0x[0-9a-f]{4,6}`, 20 times or more in one file, as in
  `experiments/v14/scripts/count_tricks.py`). Otherwise the grammar could win by recognising the tool, which the
  count model already does for harmless packages too (200 of 200).

### Fixed before any run

| Setting | Value |
|---|---|
| Parts | v15's five parts, seed 1; packages that share a name or a file stay together |
| Learned and counted on | the four other parts only: **rules as well as counts and thresholds**, never the part being scored |
| Model | v15's: PPM, escape method C, blended, both sides balanced, files that both sides hold left out |
| Both variants, windows in tokens | 64, 256, 1,024 |
| Tokens: longest context | 3, 4, 6 |
| Rules: longest context, in symbols | 1, 2, 3 |
| Rules: how many | 256, 1,024, 4,096; a smaller grammar is the beginning of a larger one |
| A pair can become a rule when | it occurs in at least 5 groups of related packages, so that one campaign cannot write the grammar; ties go to the lower symbol numbers |
| Choice of setting | inside the four counted parts, for each variant: the one that catches most deciding packages when 0.6% of the benign packages not already flagged are flagged; ties go to fewer rules, then the shorter context, then the shorter window |
| Equal false alarms | in each scored part, each variant's limit is set so that both flag the same number of benign packages, 0.6% rounded down |
| Interval | 10,000 resamples of whole groups of related packages, malware and benign, limits set anew each time; seed 1 |

### Proven gain

Both must hold:

1. At equal false alarms, rules catch more of the deciding packages than tokens, and the **95% interval of the
   difference lies above 0**.
2. With limits taken only from the four counted parts, as a real scan would have them, the grammar variant flags
   **at most 19 of the 1,949** benign packages in addition to Stage 1.

| Result | Default in known mode |
|---|---|
| Proven gain | `--grammar 1` |
| No proven gain | `--grammar 0`. The feature stays in the scanner and the app, switched off |

Outside known mode the default is 0 either way. **One try:** no other settings on the same packages afterwards. A fault
in the code may be fixed and the run repeated; report both runs and the fault.

Also report: the same comparison on all missed malware and on those with the tool's output, v17's shipped setting
(order 3, window 1,024), every setting's inner result, v15's check by time, the 20 most frequent rules and the 20
that point most clearly to each side.

## The shipped model and the final run

- Choose the setting as v17 did, by the rule above, from scores each package got while it was not counted. Then
  learn the rules and count from all of p100.
- Score the test sets **once**, with the grammar on, whatever the default is. Nothing is changed because of them.

| Figure to report next to v17 | v17 |
|---|---|
| Six test sets, malware caught | 1,821 of 1,846 |
| ... the 662 that share nothing with the references | 642 |
| Benign test packages flagged | 34 of 600 |
| Harmless packages flagged after `javascript-obfuscator`, default and high preset | 200 and 200 of 200 |
| ... with `--clean only`, count model alone | 18 and 200 of 200 |
| Malware caught after `terser` and `esbuild` | 199 and 199 of 200 |

Reuse the scripts of `experiments/v15/` to `v17/`; do not copy them.

## Limits

- **Stage 1 stays compression-only:** counts and fixed rules, no neural network, no learned weights.
- **Nothing is tuned on the test sets.** The 600 benign test packages are not used before the final run.
- **No install scripts.** The owner does not want a count model for them; `--script-rule` covers them.
- Distances, their thresholds, the script rule and the count model with `--grammar 0` stay as they are.
- **No file in `stage 2 LLM Model/` is added, changed or removed.** Documentation goes into `docs/`.
- No new dependency in the scanner.
- When goals conflict, honest numbers come first, then a correct scanner, then speed.

**Free to decide:** file names and data structures, how the table is packed and embedded, how shapes are written
and laid out in the app, names of report fields, how the work is split up.

## Deliver

- Code in `src/` and `frontend/`, tests in `tests/<function>_test/`, harmless input only.
- `experiments/v18/`: `README.md` with the result first, `scripts/`, `src/`, `results/`.
- Updated: `README.md` and `frontend/README.md` (option, switch), `docs/running-guide.md` (report fields, legend),
  `docs/stage1-guide/05-features.md`, `docs/memory-safety.md`, `docs/stage1-improvement-plan.md` (grammar layer and
  queue), this status line. `dataset_index.md` only if a data set changes. Guide chapters 9 and 10 wait for the owner.
- The finished branch, pushed. **The owner opens the pull request to `main`.** The final report gives a text for it that
  says in its first lines whether the gain was proven and what the default is.

## How to work

- One session on Opus 5.6 as orchestrator. Sonnet 5.6 for defined pieces and tests, Haiku 5.5 for searches, Opus for
  the review. Number of agents: the budget in the owner's global rules.
- If another session uses the same folder, work in a separate git worktree.
- **Never wait for the owner.** Approved: the server folder `~/pg-grammar/`, commits, the push, and
  a second scoring of the test sets if a fault spoiled the first (report both).
- **Skipped and named in the report:** other downloads, deleting anything this task did not make, opening or merging a pull
  request, a release or a new installer, and any other risky step. Carry on with the rest.
- The project's `CLAUDE.md` holds: comment rules, test folders, no mention of Claude in commits or the pull request.

## Server and safety

- Work only in `~/pg-grammar/`. Read, never change, `~/pg-curve/`, `~/pg-count/`, `~/pg-ast/`, `~/pg-deobf/`,
  `~/pg-k-nearest/` and `~/packguard-data/`. The owner's other services are not touched.
- Every long job runs in its own tmux session under `systemd-run` with a memory limit of 3,500 MB, as in
  `experiments/v14/scripts/`. The server has 3 cores, 8 GB and no swap: check what is running first.
- Malware is read as text, on the server only. It is never run and never copied to Windows or into the repository.
- The repository is public: no server address, SSH command or name of another service in any commit, also not in one
  that is later changed. Search the branch's whole history before the push. How to connect is in the owner's private
  notes (`docs/server.md`, git-ignored, so only in the main checkout). The firewall limits new SSH connections:
  bundle work into few of them.

## Limits to state in the results

- **A gain may be hard to prove.** v15's model caught 13 packages without the tool's output among 498 missed ones.
  With so few catches only a large gain can be proven. "No proven gain" is not "no gain".
- The same 498 missed packages already judged v15 and chose v17's setting. They are not a fresh sample.
- Malware and references come from one collection, and "missed" means missed without the package's own name.
- The 1,949 benign packages hold no output of the obfuscator, so false alarms on such code show only in the real-tools
  test.
- An attacker who knows the rules can write code in shapes the benign counts like.

## Later, not part of this task

Light and full mode and their data set ([`light-mode-data.md`](light-mode-data.md)); obfuscated benign references,
which start only when the owner says so; pointing Stage 2 to the shapes.
