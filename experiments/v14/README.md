# v14: de-obfuscator

`javascript-obfuscator` moves a program's strings into a shuffled table and hides its operators
in lookup objects. Stage 1 then compares the tool's code more than the program's: in
[v13](../v13/README.md) it flagged 81% of benign packages once the tool had rewritten them. This
experiment takes the tool's work off before the views compare anything. The spec is
[`specs/stage1-deobfuscator.md`](../../specs/stage1-deobfuscator.md) (plan section 4).

**Result: the cleaner takes the tool's work off almost completely, and the test sets hardly change:
3 fewer of 1,846 malware packages caught, the same benign ones flagged.**

| | Cleaning off (v13) | `only` |
|---|---|---|
| Strings of obfuscated benign code in their place | 22.1% | **99.5%** |
| Malware references with a rotated table, solved | | **609 of 634** |
| Six test sets, malware caught | 1,802 of 1,846 | 1,799 of 1,846 |
| Benign test packages flagged | 33 of 600 | 33 of 600 |
| Scan time, half of the packages obfuscated | 117 s | **77 s** |
| Loading the references | 88 s | 113 s |

Cleaning is **off by default** (`--clean off|only|both`). The owner decides from these results.

## Change

- **Cleaner** (`src/clean*.c`, `src/jsscope.c`, `src/jsconst.c`): own C code, no new dependency.
  It never runs the package's code; it recognises the tool's patterns in the syntax tree and does
  their arithmetic itself. Code it does not touch keeps its bytes.
  - *String tables.* Finds the table, its decoder, aliases and wrappers; rotates the table until
    the checksum fits; decodes plain, base64 and RC4 entries; puts every string back; removes the
    tool's code when nothing needs it any more.
  - *Lookup objects.* `o['x'](run, o['y'](a, b))` becomes `run(a + b)`.
  - *Small tricks, in every file.* `'chi'+'ld_'`, `['a','b'].join('')`,
    `'cexe'.split('').reverse().join('')`, `String.fromCharCode(…)` and XORed number lists become
    one string.
  - *Hidden code.* A constant string given to `eval`, `Function`, `vm.run…` or `module._compile`
    is scanned as a file of its own.
- **Nothing readable is dropped.** Before the cleaner removes code it proves that the code is the
  tool's own: every name, key, call and text in it must be one the tool writes. Anything else, a
  single foreign word included, and the code stays. Table entries that no code reads are written
  out decoded at the end of the file.
- **Parser** (`src/jsparse.c`): every node now has its exact range. The AST view's streams are
  unchanged on all 45,704 reference files.
- **`packguard clean <file>`** prints the cleaned code. **`--clean`** works for `scan` and
  `calibrate`: `only` judges the cleaned code, `both` judges the original as well.

## Fixed before the run

| Setting | Value |
|---|---|
| References | p100, seed 20261114: 8,440 malware and 1,949 benign packages |
| Calibrate sample | 2,000 malware packages and all 1,949 benign references, seed 1, as in v12 and v13 |
| Rule, thresholds, margins | R1 and those of v13, unchanged; AST view off |
| Choice of mode (set by the repository owner) | `only` if it catches at least 1,482 of the 2,000, at most 1 point less than without cleaning; otherwise `both` |
| Test sets | Scored once, with that mode, whatever comes out |
| Tool versions | `javascript-obfuscator` 5.12.2, 4.1.1, 2.19.1 and 2.18.1, the newest that writes the table as a plain variable with a checksum |
| Tool settings | default; base64 table; RC4 table; default with control flow flattening |

## How well does it clean?

**Strings of benign code come back.** The 200 benign packages of the real-tools test, obfuscated
with every version and setting (12,384 files). A string counts when the original has it with 4 or
more characters and it stands in its place again:

| Setting, four versions together | Before cleaning | After |
|---|---|---|
| default | 25.3% | 100% |
| base64 table | 25.3% | 100% |
| RC4 table | 25.0% | 100% |
| default with control flow flattening | 12.9% | 97.8% |
| **all** | 22.1% | **99.5%** (176,450 of 177,408) |

The tool's code is gone from all 12,320 files that had a string table, and no cleaned file stopped
parsing. All 958 missing strings are in flattened files, where 498 of 11,745 lookup objects
stay; a string inside one does not count as back. The figures cover 199 of the 200 packages; the script stopped at the last one and is being run again
([`quality.log`](results/quality/quality.log)).

**Real malware: 609 of 634 packages with a rotated table are solved** (96.1%; 94.2–97.3%): the
checksum fits, no decoder call is left and the table is gone. The other 25
([`solved.json`](results/solved/solved.json)):

| Reason | Packages |
|---|---|
| No decoder was recognised | 9 |
| The table's code does something else too, so it is not dropped | 4 |
| The file does not parse | 4 |
| The table is used by other code | 3 |
| Table solved, but some decoder calls have no constant argument | 2 |
| No table found | 2 |
| The checksum was not understood | 1 |

**A calculator for unknown decoders is not worth a task of its own on this data.** At most the 9
packages without a recognised decoder and the one with the unknown checksum could need it. They
come from 4 package names and are 0.12% of the malware references.

## Is the meaning kept?

| Check | Result |
|---|---|
| Our own 51 programs, plain and obfuscated with every version and setting, cleaned and run with Node | 853 of 853 print the same (the tool itself breaks or refuses 14 more) |
| 314 small cases, original and cleaned code run side by side | 0 differ |
| Cleaned code parses with acorn whenever the original did, all 45,704 reference files | no file broken |
| Benign references that cleaning changes | 511 of 24,096 files, almost all because a joined string is written as one |
| … the program after folding constants is the same tree (`same_meaning.js`) | 503 of 511; the other 8 were read by hand and are correct |
| … 50 of the 511, drawn at random, compared by hand | 50 of 50 keep their meaning |
| 10,002 mutated files and one scan under AddressSanitizer and UndefinedBehaviorSanitizer, one scan under ThreadSanitizer | no finding |
| Hostile input, 1 MiB each | all under 1 s |

More is in [`docs/memory-safety.md`](../../docs/memory-safety.md) and `tests/clean_js_test/`.

**What the reviews found.** Reviews by independent Opus subagents found about 80 faults before the
measuring runs, and two later rounds about 20 ways to hide malicious code in what the cleaner
drops: in the rotation loop, in the decoder, in comments, names and property keys. That led to the
rule that nothing readable is dropped. All are fixed, with a test each, or listed under
"Limits". The last fixes were checked with the reviewer's own attack cases and the new tests, but
not reviewed once more.

One of those fixes was too strict: it no longer accepted the RC4 decoder of version 5.12.2, and
the strings back fell to 94.8%. The rerun before calibrating showed it, the pattern was fixed, and
`check_behaviour.js` now fails when a program stays unsolved.

## With cleaning off, nothing changed

60 packages from the six test sets, scanned with v13's binary and with this one: all 60 reports
are identical apart from `seconds` ([`off60.json`](results/checks/off60.json)).

With `only`, the reports do not depend on the machine either: 60 of 60 real-tools packages give the
same report with 1 and with 3 threads ([`threads.json`](results/checks/threads.json)), and 210 of 210
harmless packages the same on Linux and on Windows, also with `both`
([`platforms.json`](results/checks/platforms.json)).

## The mode: `only`

| Cleaning | Malware caught (95% interval) | Benign flagged (95% interval) |
|---|---|---|
| off (v13) | 75.1% (1,502/2,000; 73.2–76.9%) | 6.2% (121/1,949; 5.2–7.4%) |
| **`only`** | **74.6%** (1,492/2,000; 72.6–76.5%) | **6.3%** (122/1,949; 5.3–7.4%) |

`only` loses 10 packages, fewer than the 20 the rule allows, so `both` was not measured. Calibrate
again chose R1. It took 8,610 s; v12 without cleaning took 8,968 s.

Behind the 10 are 20 packages lost and 10 won. **16 of the 20 lost ones are solved completely**: they
were caught only because the tool's code in them matched the tool's code in some other malware. The
spec expected that loss. Benign: 2 new false alarms, 1 gone, none of them with obfuscated files.

## Final test run

One run on 2026-12-24 with `only` and its calibration file:

| | Recall (95% interval) | Benign flagged (95% interval) | Recall on the 662 that share nothing with the references |
|---|---|---|---|
| v13, cleaning off | 97.6% (1,802/1,846; 96.8–98.2%) | 5.5% (33/600; 3.9–7.6%) | 94.1% (623/662; 92.0–95.7%) |
| **v14, `only`** | **97.5%** (1,799/1,846; 96.6–98.1%) | **5.5%** (33/600; 3.9–7.6%) | **94.1%** (623/662; 92.0–95.7%) |

| Test set | v13 | v14 |
|---|---|---|
| `known_mal_newname` | 481/500 | 481/500 |
| `new_mal_encoded` | 335/336 | 333/336 |
| `new_mal_scripts` | 280/285 | 280/285 |
| `new_mal_shape` | 214/225 | 213/225 |
| `new_mal_stream` | 492/500 | 492/500 |
| `benign` | 33/600 | 33/600 |

No package is newly caught, and no benign verdict changed. The benign test packages hold no
output of the tool, so they could not show the gain that cleaning is for.

**The three lost packages show a weakness of `only`.** `chai-await-utils@2.2.6`,
`cookie-validate@2.2.4` and `chai-async-flow@2.2.6` ship the same obfuscated file. It does not
parse (acorn rejects it too), so the cleaner leaves it as it is. Its near-copies in the references
do parse and were cleaned. One side is now clean and the other is not:

| Distance of that file | Cleaning off | `only` | Threshold |
|---|---|---|---|
| Raw | 0.012 | 0.716 | 0.70 |
| Normalised | 0.000 | 0.659 | 0.65 |

So an unsolved file does **not** scan as it did before, as the spec expected: with `only` it is
compared with references whose tool code is gone. Anyone can use that: a syntax error is enough to
keep a file from being cleaned, although such a file does not run either. `both` keeps the original
chunks on both sides and should not have this problem; it was not measured. Nothing was changed after
seeing this, because the test sets are not for tuning.

## Real tools

Still running at the time of this commit. This section follows.

## Cost

100 benign originals and 100 malware packages after the 5.12.2 default, both from the real-tools
test, p100, 3 threads, two runs each, nothing else running
([`cost.log`](results/cost/cost.log)). Means:

| | Whole run | Loading the references | Scanning | Peak memory |
|---|---|---|---|---|
| Cleaning off | 204 s | 88 s | 117 s | 1,567 MiB |
| `only` | 190 s | 113 s | 77 s | 1,425 MiB |
| Difference | −7% | **+29%** | **−34%** | −9% |

- **Scanning gets faster**, because an obfuscated file is much shorter once its table and decoder are
  gone: the malware half takes 60% less time. The benign half takes 9% less; why was not looked into.
- **Loading takes 26 s longer**, because every reference file is parsed and cleaned at every start.
  A scan of a few packages is therefore slower with cleaning. Cleaned references could be stored
  once; that is not built.
- The scan times of the six test sets are not compared with v13's: the Linux and Windows check ran on
  the server at the same time and took part of the processor.

## Limits

- The malware of the real-tools test has its originals in the references: known malware,
  rewritten, not new families.
- The benign packages were obfuscated on purpose. How many real npm packages are obfuscated is
  still not measured. None of the 1,949 benign references and none of the 600 benign test packages
  is.
- **An attacker can change the tool's output slightly** so that a pattern no longer fits. With `both`
  the file then scans as it does without cleaning; with `only` it can do worse, because its copies in
  the references were cleaned (see "Final test run").
- The six test sets are almost full and overlap with the references, hence the separate figure for
  the 662 packages that share nothing with them.
- Only `javascript-obfuscator` and the small string tricks are covered. Shuffled code blocks and
  fake branches stay, so cleaned code of the high preset is for comparing, not for running: some of
  it hangs.
- Code can still be hidden from the cleaned text where it could not be read in the original either:
  cut into pieces of 4 characters or fewer, or written as number codes, inside the tool's own code.
- The meaning can change in rare code: a variable changed by an `eval` whose text is not constant,
  a `let` read before its declaration, replaced built-ins such as `String.prototype.split`, script
  variables read through `globalThis['name']`, and code that reads its own text with `toString()`.
- Constant arithmetic is only folded inside strings and table code. Files that need more than 3
  passes, and quoted keys and computed method names in classes, stay as they are.
- With `both`, a file that cleaning leaves unchanged but that runs a constant string is reported
  as `<path>#clean#payload<n>` without a `<path>#clean` entry.
- Valgrind was not rerun, and the test in which every `malloc()` fails once was not repeated on the
  final code.

## Related work

- Moog et al., "Statically Detecting JavaScript Obfuscation and Minification Techniques in the
  Wild" (DSN 2021): how common these tools are, and how to recognise their output. From the plan's
  reading list; not checked again here.

## Reproduce

On the VPS, with the references and test sets in `~/pg-curve/`, v13's reports with the view off in
`~/pg-ast/off/`, builds of this code and of v13 in `~/pg-deobf/bin/`, and each version of the
obfuscator installed with `--ignore-scripts` in `~/pg-deobf/tools/v<version>/`:

```bash
cp experiments/v14/scripts/* ~/pg-deobf/scripts/
cd ~/pg-deobf
python3 -I scripts/disjoint.py --tests ~/pg-curve/test --references ~/pg-curve/seed20261114/p100 \
    --reports ~/pg-ast/off --out disjoint.json
unshare -n node scripts/rewrite_tools.js --tools tools --out realtools/targets \
    --skip-manifest ~/pg-ast/realtools/manifest.json \
    --malware ~/pg-curve/seed20261114/p100/malware --benign ~/pg-curve/test/benign
tmux new-session -d -s pg-deobf-all "bash scripts/run_all.sh 2>&1 | tee -a logs/run_all.log"
```

`disjoint.py` finds the 662 packages and `rewrite_tools.js` draws and rewrites the real-tools
packages, with the network cut off. `run_all.sh` then does the rest one step after the other and
skips steps that are done: the check with cleaning off, the solved packages, the strings, the
sanitizer scans, the calibration, the test sets, the threads, the cost, the real tools and the
acorn check. `summarize.py` makes [`summary.md`](results/summary.md). Malware is read and cleaned
as text, never run.
