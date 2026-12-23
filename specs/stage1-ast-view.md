# Spec: AST view (Stage 1, plan section 4), experiment v13

Status: **done 2026-12-23**, branch `stage1/ast-view`. Calibrate chose 0.45; no gain on the test
sets or on obfuscated code, and 2 more of 200 malware packages caught after minifying, too few
to prove a gain. The view is off by default, and whether to turn it on is the owner's decision. Results:
[`experiments/v13/`](../experiments/v13/README.md).

## Purpose

The normalised view hides names, strings and numbers, but keeps how the code is written.
A minifier or obfuscator that rewrites structure (`if` into `&&`, statements into comma
expressions, `a.b` into `a["b"]`) changes that view even though the program is the same.
This spec adds a third view: parse the JavaScript into a syntax tree, write the tree out in
one standard form, and compare it with xz as the normalised view does today.

**Rules for the whole spec:**

- Stage 1 stays compression-only: no neural network, no learned weights.
- The AST view is added next to the raw and the normalised view. It replaces neither.
- It is **off by default**. The owner decides later whether to turn it on.
- Its threshold is chosen only by `packguard calibrate`, from the references, by the rule
  below. Nothing is tuned on the test sets, which are scored **once**, at the end.
- The result is reported whatever it is, "no gain" included.

## Who does what

| Part | Who | Files |
|---|---|---|
| A. Build and test the view | Build session, Opus 5.6 as orchestrator | `src/`, `tests/`, `Makefile`, `scripts/` |
| B. Experiment, write-up, docs, PR | Planning session, Opus 5.6 | `experiments/v13/`, `docs/`, `README.md`, this spec |

Both work in the same checkout on the same branch. Each touches only its own files, stages
them by path (never `git add -A` or `git add .`), and never switches branch or rewrites
history. Subagents: Sonnet 5.6 for a defined piece or tests, Haiku 5.5 for searches and
boilerplate. The parser core and every review stay with Opus 5.6.

## Part A: the view

### A1. Parser

Own parser in C, no new dependency. Suggested files: `src/jslex.c/.h`, `src/jsparse.c/.h`,
`src/ast_view.c/.h`.

- **Language:** current ECMAScript, as script or module, without the caller saying which:
  classes with fields, private names and static blocks, async functions and generators,
  arrow functions, destructuring, spread, optional chaining, `??`, logical assignment,
  tagged templates, dynamic `import()`, `import.meta`, BigInt, numeric separators, regular
  expressions (including the `v` flag), automatic semicolon insertion, `#!` lines, top-level
  `await` and top-level `return` (CommonJS). JSX, TypeScript and Flow are not supported and
  become error nodes.
- **Node kinds follow ESTree**, so the tree can be compared directly with acorn's.
- **Never fails on bad input.** Something it cannot parse becomes an error node; it skips to
  a safe point and carries on. The only failure is running out of memory.
- **Always finishes, in time linear in the input.** No unbounded backtracking. Nesting is
  limited (deeper code becomes an error node), so hostile input cannot overflow the stack
  on a worker thread or on Windows' 1 MiB main stack.
- Whether `/` starts a regular expression is decided by the parser's position, not by the
  previous character.

### A2. Standard form

Applied to the tree before it is written out. Every rule keeps the order of evaluation.

| # | Written as | Becomes |
|---|---|---|
| 1 | brackets, layout, comments, `;`, trailing commas, empty statements | nothing |
| 2 | `a["b"]` with an identifier name as the string; `{"b": 1}` | `a.b`; `{b: 1}` |
| 3 | `var`, `let`, `const`; `var a, b` | one kind of declaration; one declaration each |
| 4 | a single statement as the body of `if`, `else` or a loop | a block |
| 5 | `a, b;` · `return a, b` · `throw a, b` · `if (a, b)` · `for (a, b; …)` | `a;` before the statement that uses `b` |
| 6 | statement `a && b` · `a \|\| b` · `a ? b : c` | `if (a) {b}` · `if (!a) {b}` · `if (a) {b} else {c}` |
| 7 | `return a ? b : c` | `if (a) {return b} else {return c}` |
| 8 | `else` after a branch that ends in `return`, `throw`, `break` or `continue` | the else body follows the `if` |
| 9 | `if (!a) b else c` | `if (a) c else b` |
| 10 | `!0`, `!1`, `void 0`, `new F` | `true`, `false`, `undefined`, `new F()` |
| 11 | `a > b`, `a >= b`; a literal on the left of an equality; `===`, `!==` | `b < a`, `b <= a`; literal on the right; `==`, `!=` |
| 12 | arrow function; expression body; method; `{a}` | function; block with `return`; property with a function; `{a: a}` |
| 13 | `a += b` and the other compound assignments, when `a` is a plain name | `a = a + b` |
| 14 | `while (a)` | `for (; a; )` |

Rule 11 swaps two operands. That is allowed here because the stream is a fingerprint, not a
program; state it in the function's comment.

**Not in v13** (de-obfuscation, a later version): constant folding, joining string pieces,
string-array unpacking, dead-code removal, undoing control-flow flattening.

### A3. Stream

- The tree in pre-order as short tokens separated by spaces, with `{` and `}` around
  function bodies and blocks and `function ` at the start of every function, so
  `collapse_repeats()` works on it unchanged.
- Strings are `S`, numbers `N`, regular expressions `R`, names `I`, except the names that
  `normalise_js()` keeps today. Operators stay. An error node is `?`.
- The encoding is written down in the header comment and frozen before calibrate runs.

```c
unsigned char *ast_js(const unsigned char *data, size_t len, int decode, size_t *out_len);
```

It has the contract of `normalise_js()`, including encoded payloads: a whole-file payload is
decoded and parsed instead of the file, and an encoded string literal is parsed and written
just before its `S`. Share the decoding code; do not copy it. `normalise_js()` must keep
giving exactly the same bytes as today.

### A4. Scanner, command line, report

- The view is read like the normalised one: JavaScript only, content-defined chunks,
  `-e` and `-x` as set, payload files with `-e 2`, exact hash on, no boilerplate dropping.
- **`-a <threshold>`** turns the view on for `scan` and sets its threshold. It needs
  `--mode known` or `-n 1 -t`. AST chunks use the normalised view's margin (`-G`, 0.07) and
  minimum length (`-M`, 256 bytes): neither gets a setting of its own.
- **`-C calibration.json`** turns it on when the file holds an AST threshold; `-a` given
  after `-C` overrides it. A v12 file has none, so the view stays off.
- An AST chunk is judged like a normalised one: at or below its threshold and closer to
  malware than to benign code by the margin, with the distance of the calibrated k-nearest
  rule. A package is flagged when any view flags it.
- **Report, only when the view is on:** `score_ast`, `ast_threshold`, `ast_flagged` (an AST
  chunk is flagged), `ast_match` (as `normalized_match`), `ignored_small_ast_chunks` and
  `ast_chunks` (as `normalized_chunks`). `score`, `score_view` and `benign_vetoed` keep
  counting the raw and normalised views only, so they stay comparable with earlier versions.
- **With the view off, every report is byte for byte v12's apart from `seconds`**, no AST
  reference set is loaded, and time and memory do not grow.

### A5. Calibrate

`packguard calibrate` gains `--ast 0|1` (default 0) and `--alarm-tolerance <points>`
(default 1). With `--ast 1`:

1. Choose the k-nearest rule from the raw and normalised views exactly as in v12.
2. For that rule, measure the package verdict without the AST view (the base) and with it at
   each threshold in **0.10, 0.15, … 0.65** (12 values).
3. A threshold qualifies when its false-alarm rate is at most the base plus the tolerance.
   Among those, take the highest package recall; ties go to the lower threshold.
4. If none qualifies, or none catches more than the base, the answer is **off**.

`calibration.json` gains one object, after the fields v12 wrote:

```json
"ast": {"threshold": 0.35, "margin": 0.07, "min_bytes": 256, "alarm_tolerance": 1.0,
        "base": {"package_recall": {}, "false_alarms": {}},
        "candidates": [{"threshold": 0.10, "package_recall": {}, "false_alarms": {}}]}
```

`threshold` is `null` for off; the rates use the format of `rules`. `--packages` gains one
column `ast_<threshold>` per candidate (`ast_0.10` …) with the package verdict. Without
`--ast 1` both files are exactly v12's.

### A6. Tests

Inputs go in `tests/<function>_test/` and stay there. They are written for the test and
benign: **no malware in the repository or on Windows**.

- `ast_js()`: for every rule in A2, pairs that must give the same stream, and pairs that must
  not (different programs that look alike).
- Parser: every language feature in A1, broken and cut-off code, and hostile input (1 MiB
  each of `(`, `[`, `{`, `` ` ``, `a=>`, `/`, `!`, `a?`, nested templates), each under 1 s.
- Threshold choice: nothing qualifies, nothing improves, ties, the exact limit.
- Command line, reading old and new calibration files, report fields with the view on and off.
- Every existing test still passes.

**Checks on the server** (`~/pg-ast/`, own tmux session per long run):

| Check | Pass |
|---|---|
| Tree against acorn 8.15.0 on the p100 benign references: same node types in the same order | at least 99% of the files acorn accepts |
| The same on the p100 malware references (parsed as text only) | reported, no limit |
| AddressSanitizer and UndefinedBehaviorSanitizer: tests, 10,000 mutated files, one scan with the view on | 0 errors |
| ThreadSanitizer: one scan with the view on | 0 data races |
| Reports with 1 and 3 threads, and Linux against Windows on benign input | identical |
| View off against v12's binary on 60 packages | identical apart from `seconds` |
| Peak memory and time of one scan on p100, view off and on | reported |

For the acorn comparison add a small test program that prints the tree; the scanner itself
gets no debug option.

### Definition of done, part A

- Everything in A1–A6 is built, the checks pass, and both builds (Makefile and
  `scripts/build-windows.ps1`) compile without warnings.
- The work is committed on `stage1/ast-view` in sensible commits. Not pushed.
- The final message gives: commits, how each check was run and its real numbers, the binary
  left at `~/pg-ast/bin/packguard`, and anything not done or not verified.

## Part B: the experiment

Fixed before any run:

| Setting | Value |
|---|---|
| References | p100, seed 20261114: 8,440 malware and 1,949 benign packages |
| Calibrate sample | 2,000 malware and all 1,949 benign packages, seed 1, as in v12 |
| Recall tolerance (k-nearest rule) | 1 point, as in v12 |
| Alarm tolerance (AST threshold) | 1 point, set by the owner on 2026-12-23 |
| AST thresholds tried | 0.10 to 0.65 in steps of 0.05 |
| AST margin and minimum length | 0.07 and 256 bytes, those of the normalised view |

Steps, each in its own tmux session:

1. **View off:** scan the six test sets with the new code and compare all 2,446 reports with
   v12's. Stop and fix if one differs.
2. **Calibrate** with `--ast 1`.
3. **Final run:** the six test sets once, with that `calibration.json`. If calibrate says
   off, step 1 is the final run and the AST view is not scored on the test sets.
4. **Real tools:** 200 malware packages from the p100 references and 200 of the 600 benign
   test packages (seed 1; only packages every tool can process), each rewritten by
   terser 5.51.4 (`--compress --mangle`), esbuild 0.28.2 (`--minify`) and
   javascript-obfuscator 5.12.2 (default options, and the `high-obfuscation` preset). Scan
   them once, next to the unchanged originals, and count flagged packages with and without
   the AST view. Only packages with 512 bytes to 64 KiB of JavaScript are drawn, and only
   their JavaScript is scanned: an install script would flag the package whatever the tools
   did to its code. Nothing is chosen from this result.

Report recall and benign flagged with 95% intervals next to v12, which packages the view
adds, scan time and memory.

Results go in `experiments/v13/` (README, scripts, results), like v12. Then update the
improvement plan (section 4, and the "still open" note in section 1), `README.md` and the
Stage 1 guide where they describe the views, mark this spec done, push, and open a pull
request to `main`. The owner merges.

## Working on the server

- 3 cores, 8 GB, no swap; how to connect is in the owner's private notes, not in this
  repository. It also runs the owner's own services. **Never touch them.** Before the
  first full scan, measure peak memory; run every heavy job under
  `systemd-run --scope -p MemoryMax=…` so that a job, not a service, is stopped when memory
  runs short.
- Write only below `~/pg-ast/`. Read `~/pg-curve/` and `~/pg-k-nearest/`. Delete or change
  nothing that was there before.
- npm tools: only the three above and what they depend on (acorn comes with them), in
  `~/pg-ast/tools/`, installed with `--ignore-scripts` and run with the network cut off
  (`unshare -n`). Nothing else is downloaded.
- Malware is only read or rewritten as text. It is never run, and never leaves the server.
- Runs that do not depend on each other may share the three cores. A run whose time is
  reported runs alone.

## Scope and pause points

- No change to `stage 2 LLM Model/`, to known-mode defaults, or to thresholds and margins of
  the existing views.
- Follow the project's `CLAUDE.md`: comment rules, test folders, and no mention of Claude in
  commits or the pull request.
- The owner is asleep and has approved everything above. Do not wait for them. The build
  session asks the planning session when something in this spec is wrong or missing.
- Stop, leave the state as it is and report when: a step would need a deletion outside
  `~/pg-ast/`, another download, a second scoring of the test sets, or a merge.

## Limits to state in the results

- The six test sets are almost full (97.6% recall), so they can show little gain.
- The benign packages of the real-tools test come from the 600 test packages, and its malware
  has its originals in the references: it measures known malware that was rewritten, not new
  families.
- Hiding a package by name is easier than a real new version (as in v12).
- The parser is new. Its agreement with acorn is measured, not proven.

## Papers to check before citing

- Fass et al., "JaSt" (DIMVA 2018) and "JStap" (ACSAC 2019): syntactic features from the AST.
- Fass et al., "HideNoSeek" (CCS 2019): malware rewritten to have a benign AST. This is the
  attack on this view.
