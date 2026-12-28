# Spec: names that stay visible, and points for telling words (v20)

Status: **done 2026-12-28.** Part 1 passed (1,753 of 2,000 malware and 152 of 1,949 harmless packages) and is on by default. Part 2 failed (13 caught, 20 needed) and is off behind its switch.
Results: [`experiments/v20/`](../experiments/v20/README.md). Confirmed by the owner on 2026-12-27 and built on the branch `stage1/fixed-names`, which the owner allowed to be created from `main` after
[pull request 53](https://github.com/fr9rx/PackGuard/pull/53) was merged.

## Goal

Stage 1 stops hiding the names that show what a program does, such as `hostname`, `exec` and `child_process`. In a second part, it adds up points for
words that malware uses much more often than harmless packages do.

**Why.** The normalised view turns every name except 54 words into `I`, so that a renamed copy of known malware still matches. But an attacker can only rename
names of their own. `hostname` belongs to Node, and code that renames it stops working. Hiding it protects against nothing and makes `dns.lookup(os.hostname())`
look like any harmless `I.I(I.I())`.

**The decision to fix the view is made.** The owner sees it as an error in the app and rejected leaving the main detector alone because of its good test results:
that would be optimising for the test sets. Don't reopen it. Only the limits below can stop it.

## Part 1: the fixed view

- **Rule: hide only what the author can choose, keep what Node or the browser fixes.** Kept are names from the network, files, processes and commands,
  information about the computer, running code, and encoding and decoding. General language names (`map`, `push`, `join`) stay hidden.
- **The list comes from Node and the browser platform themselves**, through a script that repeats it. It is never picked from our malware, because then it would be fitted to it.
- **Inside strings:** names of built-in modules stay readable (`'child_process'`). Web addresses, IP addresses, shell commands and paths of secrets
  (`.npmrc`, `.ssh`) become a label for their kind, without their text. All other strings stay `S`.
- It applies to the normalised view and to the syntax tree (AST), and so to the main detector and to the JavaScript count models.

## Part 2: points for telling words (JavaScript)

- **Points of a word = log2(share of malware packages that use it / share of harmless packages that use it).** They are counted, never set by hand.
- Each word counts once per package, so a big tool does not score higher for using it 200 times.
- A word must appear in at least 5 unrelated groups of packages. Special cases are ignored on purpose.
- No word has fewer than 0 points, so an attacker cannot lower a score by adding harmless words.
- The report lists the words found and their points. The part has its own switch in `packguard scan` and in the Windows app.

Names of options and report fields, code structure, how the list is stored and how shares of 0 are handled are up to you.

## Limits, fixed before the first measurement

Sample: v13's calibrate sample, 2,000 malware and 1,949 harmless packages, each judged with its own name taken out of the references. The figures of v19 as it ships are
**1,717 of 2,000** caught and **134 of 1,949** flagged (121 by distance, 13 by the JavaScript count model in v15's five parts). If the old view gives other numbers when
measured in the same way as the new one, the limits move with it: 20 below and 19 above.

| Part | Malware | Harmless |
|---|---|---|
| 1. Fixed view, with the count model counted again | at least 1,697 of 2,000 (a loss of 1 point is accepted) | at most 153 of 1,949 |
| 2. Points | at least 20 packages that everything else misses | at most 19 of 1,949 more than without it, **and** at most 33 of the 591 packages that start a file at install |

- **Part 1 within its limits replaces the old view**, also when it gains nothing. Outside them the old view stays the default, the new one stays behind a switch, and the
  owner decides.
- **Part 2 within its limits is on by default in known mode.** Outside them it stays behind its switch, off.
- Part 2 is judged next to the view that part 1 leaves as the default.
- Each part is judged once. Words, points and thresholds come only from the four counted parts of v15's five, never from the part being scored. Settings to try are written down
  before the first score, and nothing changes after a result.

**Also measured, decides nothing:** old and new scanner on the newly downloaded packages; the six test sets, once, at the end; the packages rewritten by real tools (v13); and
a new test of renamed malware (see "Traps").

## Not allowed

- Neural networks or learned weights in Stage 1. The points are plain ratios of counts, like the count models.
- Tuning on the six test sets, or opening their missed packages to design something.
- Any change under `stage 2 LLM Model/`.
- Malware on Windows. Samples stay on the server, are read as text, and no package code is ever run, harmless or not.
- The server's address, the SSH command or the names of other services in any commit. The repository is public: search the branch's whole history before each push.
- Any mention of Claude in commits or the pull request.

## Approved, no need to ask again

- **Downloads, kept on the server only:**
  1. up to 500 malware packages that DataDog added to `malicious_intent` since the download of November 2026, as single files, whose names are in neither the references nor the
     test sets;
  2. up to 1,000 harmless npm packages, drawn at random from all names, at most 20 MB each, known malware left out.
- Both only measure. Nothing of them is counted or used as a reference.
- Commits on the branch, pushing it, and a pull request to `main`. The owner merges.

**Anything else that is risky, or any other download, is not approved.** Skip it, go on with the rest and name it in the report; don't wait for an answer.

## What is known

| Fact | Source |
|---|---|
| In v4's packages with JavaScript: `os.hostname` 33.2% of malware and 0.2% of harmless, DNS 6.2% and 0.2%, `child_process` 48.7% and 4.0%, `exec` 42.9% and 11.5%. For orientation only, not as points | `docs/v4-suggestions.md` |
| 278 missed malware packages hold JavaScript without obfuscator output. At equal false alarms the token model catches 16 of them, the grammar 37 | `experiments/v18/README.md` |
| A hand-written word list as judge flagged 99 of the 591 packages that start a file at install, among them `ffmpeg-static` and `ngrok` | `experiments/v19/README.md` |
| Of the 33 harmless test packages flagged since v11, 12 are library code that malware copied and 8 are shared templates. Visible names will not fix those | `experiments/v10/README.md` |
| 24 of the 25 malware packages that the test sets missed before v19 have an install script, so these sets can hardly show a gain | `experiments/v16/README.md` |
| None of the 1,949 harmless references holds output of `javascript-obfuscator`, so obfuscated harmless code is flagged. This version does not solve that | `experiments/v13/README.md` |

## Traps

- **The old test of renamed malware (T2) cannot judge this.** `experiments/v4/scripts/mangle.py` renames every word outside the same 54, so also `hostname`, and it scrambles
  strings such as `'child_process'`. Such code could not run. The 90% of v4 comes from it. The new test must rename only what the author chose.
- **Names over 10 characters are refused today:** `is_kept_name()` in `src/normalise.c` and `KEPT_NAME_MAX` in `src/ast_view.c`. `child_process` has 13.
- **The word limit of the count model:** without grammar rules, `count_model_open()` in `src/count_model.c` gives a word 8 bits, so it refuses more than 253 words. With 16 bits per
  word the order can be 3 at most.
- **Every model belongs to the text it was counted from.** Token model and grammar both read the AST stream. Neither may ever read a stream of the other kind; count both again, or
  keep the old stream for the one that is not.
- **A saved `calibration.json` does not know the view.** Its fingerprint covers only the reference files, so an old one would load without a word next to the new view.
  The encoding in `src/ast_view.h` is marked as frozen for that reason.
- **Visible names make the text longer.** The minimum of 256 bytes for normalised chunks (`-M`) then lets shorter code through, which v11 found to cause false alarms.
- **Harmless references are small:** files up to 64 KiB, packages up to 128 KiB. A large harmless package holds more different words and gathers more points, and the sample cannot
  show it. Report false alarms by package size on the new packages and on the 591.
- **Packages of one campaign are not independent.** Take shares over unrelated groups, or one campaign sets the points.
- **Authors use such names too:** a function of their own may be called `exec`, and `exec` is also JavaScript's text search. The counts have to carry that.
- **Hidden names** (`os['host' + 'name']`) show up only after `--clean`, which is off by default. Report it as a limit.
- **The app and Stage 2 read the reports.** Add fields, don't change the ones that exist. Tests, code shapes in reports and pictures of the app show the old text in places.

## Where things are

| | |
|---|---|
| Server access | `docs/server.md`, git-ignored, only in the main checkout. The firewall limits new connections: bundle work into few and wait inside one |
| Malware and harmless references | `~/pg-curve/seed20261114/p100` |
| Test sets | `~/pg-curve/test/` |
| Calibrate sample and its results | `experiments/v13/results/calibrate/packages.csv`; a full run took 2.5 to 3 hours (`experiments/v13/scripts/run_calibrate.sh`) |
| Five parts, counting, missed packages | `~/pg-count/`, `~/pg-grammar/`; code in `experiments/v15/`, `experiments/v17/src/write_model.c`, `experiments/v18/scripts/pick_targets.py` |
| The 591 packages that start a file at install | `~/pg-install-trace/benign_tgz/` (`fetch_starters.json` in `experiments/v19/results/` names them) |
| Packages rewritten by real tools | `~/pg-ast/realtools/targets/` |
| Fetching random npm packages | `experiments/v19/scripts/fetch_random_scripts.py`, `fetch_benign_packages.py` |
| Names already downloaded in November | `~/packguard-data/v9/index_cache.json` |

Work on the server in a new folder, `~/pg-fixed-names/`. Read the other folders, never change them. Each long job runs in its own tmux session with a memory limit of 3,500 MB.

`docs/stage1-guide/01-problem.md` has an uncommitted edit by the owner, and `tests/app-test/` is the owner's too. Leave both as they are and out of your commits.

## Done when

- This spec was committed and pushed before the first score was opened.
- Both parts are measured against the limits and written up in `experiments/v20/`, with scripts that repeat it, a 95% interval for every rate and every bad result included.
- All tests pass on Windows and Linux, with new ones for the kept names, the labels of strings and the points. AddressSanitizer and UndefinedBehaviorSanitizer are clean,
  also on damaged and hostile input.
- What a scan costs in time and memory is measured before and after.
- The Windows app builds, shows the points and has the switch.
- One independent Opus review of the change against this spec has no open finding.
- `README.md`, `dataset_index.md` and the study guide (`docs/stage1-guide/`) describe the result, this file's status is updated, and the pull request is open.

**Stop on 2026-12-30.** The owner's training for the science fair starts about 2026-12-31 and needs a finished version. If time runs short, finish part 1 first. What is not finished
by then stays off.

## Report to the owner

In plain words, for someone who was not watching: what passed and what failed with its numbers, what is on by default, what was not measured, and what is left to decide.
