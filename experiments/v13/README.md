# v13: AST view

The normalised view hides names, strings and numbers, but keeps how the code is written, and
that is what a minifier changes. This experiment adds a third view to Stage 1: PackGuard's own
parser turns the JavaScript into a syntax tree, the tree is written out in one standard form,
and xz compares it as it compares the normalised view today. The spec is
[`specs/stage1-ast-view.md`](../../specs/stage1-ast-view.md) (plan section 4).

**Result: no gain on the test sets, none on obfuscated code, and 2 more of 200 malware packages
caught after minifying, which is too few to prove a gain.**

| | View off (v12) | View on, threshold 0.45 |
|---|---|---|
| Six test sets, malware caught | 1,802 of 1,846 | 1,802 of 1,846 |
| Benign test packages flagged | 33 of 600 | 35 of 600 |
| Malware minified by terser, caught | 195 of 200 | 197 of 200 |
| Malware minified by esbuild, caught | 197 of 200 | 199 of 200 |
| Scan time, six test sets | 1,769 s | 2,212 s |

The view is **off by default**. The same test also showed a weakness that Stage 1 had before
v13: it flags 81% of benign packages once `javascript-obfuscator` has rewritten them (see
"Obfuscated benign code is flagged").

## Change

- **Parser** (`src/jslex.c`, `src/jsparse.c`): current ECMAScript, no dependency, node kinds of
  ESTree. Code it cannot read becomes an error node and parsing goes on. Nesting is limited to
  500 steps.
- **Standard form** (`src/ast_view.c`): 14 rules, for example `a && b();` and
  `if (a) { b(); }`, `x["y"]` and `x.y`, `a, b;` and two statements. The rules and the encoding
  are in `src/ast_view.h`. No de-obfuscation: strings are not joined, string tables not
  unpacked, flattened control flow not restored.
- **Scan.** `-a <threshold>`, or a calibration file with an AST threshold, turns the view on. It
  is chunked and judged like the normalised view, with that view's margin (0.07) and minimum
  length (256 bytes), next to the other two views and never in their place.
- **Calibrate.** `packguard calibrate --ast 1` picks the threshold from the references.
- **A bug fixed on the way.** In v12 a package that failed to load in one view shifted the
  scores of the packages after it in the same batch. No package of the six test sets was
  affected.

## Fixed before the run

| Setting | Value |
|---|---|
| References | p100, seed 20261114: 8,440 malware and 1,949 benign packages |
| Calibrate sample | 2,000 malware packages and all 1,949 benign references, seed 1, as in v12 |
| AST thresholds tried | 0.10 to 0.65 in steps of 0.05 |
| Choice | Highest package recall among the thresholds that add at most 1 point of false alarms (set by the repository owner); ties to the lower threshold; off when none improves recall |
| Rule, thresholds and margins of the other views | As in v12 |
| Test sets | Scored once, with the threshold calibrate chose, whatever comes out |

## Is the parser right?

| Check | Result |
|---|---|
| Node types and their order against acorn 8.15.0, p100 benign references | 23,786 of 23,786 files that acorn accepts are identical |
| The same, p100 malware references (read as text) | 20,785 of 20,785 |
| Deeper comparison on the final code: also operators, names and flags | 2,625 of 2,625 accepted files identical |
| 10,000 mutated files under AddressSanitizer and UndefinedBehaviorSanitizer | no finding |
| Hostile input, 1 MiB each | all under 0.1 s |

Rows 1, 2 and 4 are from [`results/parser/`](results/parser/checks.log). The deeper comparison
and the hostile-input times were read off by hand and have no stored log; the tests in
`tests/js_parse_test/` and `tests/ast_js_test/` run such inputs with a 1 s limit each. More
sanitizer and thread checks are in [`docs/memory-safety.md`](../../docs/memory-safety.md).

An independent review before the experiment found five faults, all fixed with a test each. The
worst was a quadratic step: a crafted 400 KB file took 43 to 58 s, depending on the machine, and
now takes under 0.1 s. The fixes changed the stream of 69 of 21,608 malware files and of no
benign file on p100. Everything below that uses the view was measured after them.

## With the view off, nothing changed

The new code scanned the six test sets with the view off. **All 2,446 reports equal v12's**
apart from the time ([`view_off_compare.json`](results/final/view_off_compare.json)). That run
used the build before the review's fixes, which touch only the parser and the AST view. The
final build was compared by hand on 30 of those packages: all 30 are the same, apart from the
rule labels, which need a calibration file and that scan had none.

## Calibrate's result: 0.45

It took 11,052 s (3 h 4 min; v12 without the AST view: 8,968 s). The k-nearest rule stays R1,
and every verdict without the AST view equals v12's.

| AST threshold | Package recall (95% interval) | False alarms (95% interval) | Added |
|---|---|---|---|
| off | 75.10% (1,502/2,000; 73.2–76.9%) | 6.21% (121/1,949; 5.2–7.4%) | |
| 0.10 | 75.10% (1,502) | 6.31% (123) | +0.10 points |
| 0.20 | 75.10% (1,502) | 6.36% (124) | +0.15 |
| 0.30 | 75.10% (1,502) | 6.52% (127) | +0.31 |
| 0.40 | 75.10% (1,502) | 6.82% (133) | +0.62 |
| **0.45, chosen** | **75.25%** (1,505; 73.3–77.1%) | **7.08%** (138; 6.0–8.3%) | **+0.87** |
| 0.50 | 75.55% (1,511) | 7.64% (149) | +1.44 |
| 0.55 | 75.60% (1,512) | 8.06% (157) | +1.85 |
| 0.60 | 75.95% (1,519) | 8.52% (166) | +2.31 |
| 0.65 | 76.35% (1,527) | 9.18% (179) | +2.98 |

All 12 are in [`results/summary.md`](results/summary.md). **On the references this is a poor
trade:** 3 more malware packages for 17 more false alarms. Below 0.45 the view adds only false
alarms.

## Final test run

One run on 2026-12-23 with the `calibration.json` above:

| | Recall (95% interval) | Benign flagged (95% interval) | Scan time |
|---|---|---|---|
| v12, view off | 97.6% (1,802/1,846; 96.8–98.2%) | 5.5% (33/600; 3.9–7.6%) | 1,769 s |
| **v13, view on at 0.45** | **97.6%** (1,802/1,846; 96.8–98.2%) | **5.8%** (35/600; 4.2–8.0%) | 2,212 s |

| Test set | v12 | v13 |
|---|---|---|
| `known_mal_newname` | 481/500 | 481/500 |
| `new_mal_encoded` | 335/336 | 335/336 |
| `new_mal_scripts` | 280/285 | 280/285 |
| `new_mal_shape` | 214/225 | 214/225 |
| `new_mal_stream` | 492/500 | 492/500 |
| `benign` | 33/600 | 35/600 |

- **Only the AST view's own fields and its two extra flags differ from v12**, in all 2,446
  reports ([`view_on_compare.json`](results/final/view_on_compare.json)).
- **These sets could not have shown a gain.** None of the 44 missed malware packages has an AST
  chunk of 256 bytes, so the view never judged one. 30 of them have no JavaScript at all, only
  an install script; the other 14 have at most 702 bytes of JavaScript. What Stage 1 still
  misses on these sets is mostly install scripts, not rewritten code.
- **The two new false alarms** ([`explain.json`](results/final/explain.json)):
  `@rushstack/package-deps-hash`, whose 361-byte list of re-exports has the same tree as one in
  a malware package, and `tslib`, whose helper functions are close (0.43) to a file in a malware
  package.

## Real tools

200 malware packages from the references and 200 of the 600 benign test packages, each
rewritten by terser 5.51.4 (`--compress --mangle`), esbuild 0.28.2 (`--minify`) and
javascript-obfuscator 5.12.2 (default options, and the `high-obfuscation` preset). Only
JavaScript is scanned, no install scripts. Nothing was chosen from this result. There was one
scan with the view on; "view off" is the verdict of its raw and normalised chunks alone, which
the view does not change.

| Rewritten by | Malware caught, view off | View on | Benign flagged, view off | View on |
|---|---|---|---|---|
| nothing | 200/200 (98.1–100%) | 200/200 | 6/200 (1.4–6.4%) | 6/200 |
| terser | 195/200 (94.3–98.9%) | **197/200** (95.7–99.5%) | 12/200 (3.5–10.2%) | 12/200 |
| esbuild | 197/200 (95.7–99.5%) | **199/200** (97.2–99.9%) | 10/200 (2.7–9.0%) | 10/200 |
| obfuscator, default | 169/200 (78.8–88.9%) | 169/200 | 162/200 (75.0–85.8%) | 162/200 |
| obfuscator, high | 108/200 (47.1–60.8%) | 108/200 | 114/200 (50.1–63.7%) | 114/200 |

How many of the 200 each view flags on its own (the views overlap):

| | Raw | Normalised | AST |
|---|---|---|---|
| Malware, terser | 168 | 174 | **186** |
| Malware, esbuild | 164 | 175 | **189** |
| Malware, obfuscator, default | 46 | 168 | 88 |
| Malware, obfuscator, high | 1 | 108 | 0 |
| Benign, terser | 7 | 9 | **2** |
| Benign, esbuild | 5 | 5 | **2** |
| Benign, obfuscator, default | 1 | 162 | 106 |
| Benign, obfuscator, high | 0 | 114 | 0 |

**Minified code: the view works, but the other two leave little for it to add.** It is the
strongest single view and raises the fewest false alarms, yet raw and normalised together
already reach 195 and 197 of 200. It adds the same two packages after both tools, too few to
prove a gain ([`explain.json`](results/realtools/explain.json)):

- `tree-sitter-iec61131-3-st@0.1.2`: AST distance 0.08, where the normalised view just misses
  its 0.65 with 0.656. This is what the view was built for.
- `react-toast-cold@2.6.0`: the normalised view has no chunk of 256 bytes to judge. The AST
  stream is a little longer (265 and 281 bytes) and passes that limit, so this catch owes as
  much to length as to structure.

**Obfuscated code: no gain.** String tables and flattened control flow change the tree itself,
which v13 does not undo.

### Obfuscated benign code is flagged

After `javascript-obfuscator` with default options Stage 1 flags **81% of benign packages** and
84.5% of malware, and with the high preset 57% and 54%. The figures are the same with the AST
view off, so v12 does this too: it comes from the normalised view. The AST view has the same
weakness (106 benign packages on its own); it adds none only because the normalised view flags
them already. **Both mostly recognise the tool, not the program:**

- 713 of the 8,440 malware reference packages contain this tool's output (names such as
  `_0x1a2b` occur 20 times or more in one file). **None of the 1,949 benign ones do**, so the
  benign check has nothing to compare the tool's own code with.
- Of the 162 flagged benign packages, 161 match nothing but references among those 713; with the
  high preset it is all 114.
- Of the 169 flagged malware packages, only 37 match a reference with their own package name.
  Before rewriting, all 200 do.

The raw view is the exception. With default options it flags 46 malware packages and 1 benign
one, and 33 of the 46 match their own name.

So "169 of 200 obfuscated malware packages caught" says little about detecting the malware. How
often this hurts in practice depends on how many benign npm packages are obfuscated, which was
not measured. The counts are in
[`results/realtools/matches.json`](results/realtools/matches.json).

## Cost

The six test sets took 2,212 s with the view on, v12 took 1,769 s: **+25%**, one run each. Five
packages from each test set, p100, 3 threads, two runs each, nothing else running
([`cost.log`](results/cost/cost.log), [`loading.log`](results/cost/loading.log)):

| | Whole run | Of that, loading the references (second run) | Peak memory |
|---|---|---|---|
| View off | 112 s, 105 s | 84 s | 1,561 MiB |
| View on | 135 s, 132 s | 104 s | 1,813 MiB |
| Difference | +23% | +24% | **+16%** |

With so few packages most of the time is loading, so these runs show the start-up cost and the
memory; the six sets above show the cost of scanning.

## Decision: off by default

Decided by the repository owner on 2026-12-23. The view stays in the code and **off by
default**; `-a` or a calibration file with an AST threshold turns it on. The measurements behind
it:

- On the test sets it costs 2 false alarms and about a quarter more time, and catches nothing
  new. On the references it costs 17 false alarms for 3 catches.
- On minified code it is the strongest single view, and may matter more on references or packages
  where the other two do worse. As in v12, no gain on this dataset is no reason to take a
  general feature out.
- Its threshold was chosen by the rule fixed beforehand. Changing the rule now would be fitting
  it to a result already seen.

What the results suggest next, in this order:

1. **Obfuscated benign references.** Run part of the benign references through
   `javascript-obfuscator` and add the output, so that the benign check can cancel the tool's own
   code. Little work, and aimed at the 81%. Expect the 169 caught malware packages to drop as
   well, since most of them are flagged for the same reason. Not tried.
2. **De-obfuscation before the AST view:** join strings and unpack string tables. The view can
   only help on obfuscated code after that.
3. **Install scripts**, where most of the misses left on the test sets are (30 of 44 packages
   have nothing else).

## Limits

- The six test sets are almost full (97.6% recall), and none of their misses has enough
  JavaScript for this view.
- The real-tools malware has its originals in the references. It measures known malware that was
  rewritten, not new families. Its benign packages are 200 of the 600 test packages.
- It covers packages with 512 bytes to 64 KiB of JavaScript that all tools could process; 17
  malware and 16 benign packages were skipped because a tool failed on them.
- "Matches its own package" is a lower bound for recognising a program: copies of one campaign
  are published under many names.
- Hiding a package by name, as calibrate does, is easier than a real new version (as in v12).
- The parser's agreement with acorn is measured, not proven. Valgrind was not rerun.
- An attacker who knows the design can give malware the tree of benign code: Fass et al.,
  "HideNoSeek" (CCS 2019). Not tested here.
- Two rewrites terser makes are not covered by the rules: `if (!a) return b; return c` against
  `return a ? c : b`, and moving a statement into the head of a `for` loop.
- `normalise_js()`, the older view, is quadratic on some crafted input: 400 KB of repeated `/[`
  takes 23 s. Found during the review, not changed here.
- The cost measurement scanned 30 of the test packages again with the same settings, for time
  and memory only.

## Related work

Checked on 2026-12-23:

- Fass et al., ["JaSt: Fully Syntactic Detection of Malicious (Obfuscated) JavaScript"](https://link.springer.com/10.1007/978-3-319-93411-2_14) (DIMVA 2018): syntax-tree n-grams with a random forest.
- Fass, Backes and Stock, ["JStap: A Static Pre-Filter for Malicious JavaScript Detection"](https://doi.org/10.1145/3359789.3359813) (ACSAC 2019): adds control and data flow.
- Fass, Backes and Stock, ["HideNoSeek: Camouflaging Malicious JavaScript in Benign ASTs"](https://doi.org/10.1145/3319535.3345656) (CCS 2019): the attack on views like this one.

All three train a classifier or attack one. PackGuard only borrows the idea of comparing syntax.

## Reproduce

On the VPS, with the references and test sets in `~/pg-curve/`, the v12 reports in
`~/pg-k-nearest/final/p100/`, a build of this code in `~/pg-ast/bin/packguard`, and terser,
esbuild and javascript-obfuscator installed with `--ignore-scripts` in `~/pg-ast/tools/`:

```bash
mkdir -p ~/pg-ast/scripts ~/pg-ast/logs
cp experiments/v13/scripts/* ~/pg-ast/scripts/
cd ~/pg-ast
tmux new-session -d -s pg-ast-off "OUT=~/pg-ast/off CALIBRATION=~/pg-k-nearest/calibrate/calibration.json bash scripts/run_sets.sh 2>&1 | tee logs/off.log"
python3 -I scripts/compare_v12.py --tests ~/pg-curve/test --old ~/pg-k-nearest/final/p100 \
    --new off --out off_compare.json
tmux new-session -d -s pg-ast-calibrate "bash scripts/run_calibrate.sh 2>&1 | tee logs/calibrate_run.log"
tmux new-session -d -s pg-ast-final "OUT=~/pg-ast/final CALIBRATION=~/pg-ast/calibrate/calibration.json bash scripts/run_sets.sh 2>&1 | tee logs/final.log"
python3 -I scripts/compare_v12.py --tests ~/pg-curve/test --old ~/pg-k-nearest/final/p100 \
    --new final --ast --out final_compare.json
python3 -I scripts/explain_ast.py --reports final --targets ~/pg-curve/test --out final_explain.json
```

The real-tools test. The rewriting runs with the network cut off and only reads and writes the
code as text; what it chose and skipped is in
[`manifest.json`](results/realtools/manifest.json):

```bash
unshare -n node scripts/rewrite_tools.js --tools tools --out realtools/targets \
    --malware ~/pg-curve/seed20261114/p100/malware --benign ~/pg-curve/test/benign
tmux new-session -d -s pg-ast-realtools "SETS=~/pg-ast/realtools/targets OUT=~/pg-ast/realtools/reports CALIBRATION=~/pg-ast/calibrate/calibration.json bash scripts/run_sets.sh 2>&1 | tee logs/realtools_scan.log"
python3 -I scripts/explain_ast.py --reports realtools/reports --targets realtools/targets \
    --out realtools/explain.json
python3 -I scripts/tool_matches.py --reports realtools/reports --targets realtools/targets \
    --references ~/pg-curve/seed20261114/p100 --out realtools/matches.json
tmux new-session -d -s pg-ast-cost "AST_THRESHOLD=0.45 bash scripts/measure_cost.sh 2>&1 | tee logs/cost.log"
python3 -I scripts/summarize.py --calibration calibrate/calibration.json --final final \
    --tools realtools/reports --out summary
```

Start each tmux session after the one before it has finished. The acorn comparison is
`tests/js_parse_test/compare_acorn.py`. The high preset makes files about
30 times larger, so its two sets take more than three hours of the real-tools scan.
