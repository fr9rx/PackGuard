# Spec: de-obfuscator (Stage 1, plan section 4), experiment v14

Status: **confirmed by the owner on 2026-12-23, not started.** Branch: `stage1/deobfuscator`. The
build session continues on this branch, so one pull request brings the spec and the code.

## Purpose

Malware hides its words and operators behind a tool. Stage 1 then recognises the tool more than
the malware: in [v13](../experiments/v13/README.md) it flagged 169 of 200 malware packages after
`javascript-obfuscator`, but only 37 of them matched their own original, and it also flagged 162
of 200 harmless packages rewritten by the same tool. The de-obfuscator takes the tool's work off
first, so that the views compare what the code does.

**Rules for the whole spec:**

- PackGuard never runs a package's code. The de-obfuscator recognises known patterns and does
  their arithmetic itself, in own C code without a new dependency.
- What it does not recognise stays exactly as it was, and is counted.
- Stage 1 stays compression-only. No threshold, margin or k-nearest rule changes.
- **Off by default.** The owner decides from the results.
- Nothing is tuned on the test sets. The result is reported whatever it is.

## What real malware uses

Counted in the p100 references, as text, with
[`experiments/v14/scripts/count_tricks.py`](../experiments/v14/scripts/count_tricks.py):

| Trick | Malware (8,440) | Benign (1,949) | In this task |
|---|---|---|---|
| Output of `javascript-obfuscator` (`_0x…` names, 20 or more in a file) | 707 | 0 | |
| String table, rotated until a checksum fits | 634 | 0 | **yes** |
| … table strings in base64, of these also RC4 | 214, 62 | 0 | **yes** |
| … extra functions wrapped around the decoder | 85 | 0 | **yes** |
| Operators or calls hidden in a lookup object | 307 | 0 | **yes** |
| Shuffled code blocks (`switch (order[i++])`) | 50 | 0 | no |
| Joined, reversed or XORed strings, number lists, outside that tool's output | 172 | 37 | **yes** |
| Decryption (`createDecipher…`) | 141 | 21 | no |

These are pattern counts, so treat them as close, not exact.

**What to expect.** In v13's calibrate sample Stage 1 already catches 159 of the 178 malware
packages that hold the tool's output (75.1% of the whole sample). There is little recall to win
there and some to lose, because part of those catches rest on the tool's own code. The clear gain
should be fewer false alarms on obfuscated harmless code, and matches that name the real malware.

## Part A: the cleaner

Suggested files: `src/clean.c/.h`. It works on the tree of `js_parse()` and returns new source
text:

```c
unsigned char *clean_js(const unsigned char *data, size_t len, clean_stats *stats, size_t *out_len);
```

Unchanged code keeps its bytes: replace or drop ranges of the source instead of printing the tree
again. `js_node.end` is exact only for names, literals and template elements today. Dropping a
call, function or statement needs its exact end, so extend the parser and keep `ast_js()` giving
the same bytes as v13.

### A1. String tables

The tool moves strings into one array, rotates it at start, and reads it through a decoder:

```js
function T(){const a=['3FuCLIV','exec',…];T=function(){return a;};return T();}
function D(i,k){i=i-0x17a;const a=T();let v=a[i];return v;}
(function(f,sum){const d=D,a=f();while(!![]){try{const n=-parseInt(d(0x17c))/0x1+…;
  if(n===sum)break;else a['push'](a['shift']());}catch(e){a['push'](a['shift']());}}}(T,0x5b183));
cp[D(0x182)](D(0x180));
```

1. **Find** the table, as a function (400 packages) or as a plain variable (older versions), the
   decoder with its offset, its aliases (`const d = D`), functions wrapped around it (arguments
   swapped or shifted by a constant), and offsets kept in an object.
2. **Rotate.** Work out the checksum expression (`parseInt`, `+ - * /`, constants) for each
   rotation until it equals the constant. **A fitting checksum proves the table was read
   correctly**; without one, leave the file as it is. Some versions rotate a fixed number of times
   instead (`while(--n)`), and some output has no rotation.
3. **Decode** plain strings, base64 (both alphabet orders: `a-z` first and `A-Z` first) and RC4
   with the key from the call.
4. **Replace** every call with constant arguments by its string.
5. **Remove** the table, the decoder, the rotation, the wrappers and the tool's self-defending
   block, each only when nothing refers to it any more.

### A2. Lookup objects

```js
const o={'kQwXz':function(a,b){return a+b;},'pLmTr':function(f,x){return f(x);},'aBcDe':'exec'};
o['pLmTr'](run,o['kQwXz'](a,b));      →      run(a+b);
```

Only when the object is declared once, never changed, never passed on, and every use has a known
key. Brackets are added where the operator order needs them. An entry can point into another
lookup object. Remove the object when nothing refers to it any more.

### A3. Tidying

Only in files where A1 or A2 recognised the tool: `a['b']` → `a.b`, `!![]` → `true`,
`![]` → `false`, `'\x20'` → `' '`. Names such as `_0x1a2b` stay; the normalised view hides them.

### A4. Small string tricks, in every file

| Written as | Becomes |
|---|---|
| `'chi'+'ld_'+'process'`, `['a','b'].join('')`, `'a'.concat('b')` | one string |
| `'cexe'.split('').reverse().join('')` | `'exec'` |
| `String.fromCharCode(104,105)`, a constant number list mapped through it | the string |
| the same with `^`, `+` or `-` and a constant key | the string |

Constants may sit in a variable that is assigned once. An unknown part ends the join: `'a'+'b'+x`
becomes `'ab'+x`. Joining must keep the meaning: `x+'a'+'b'` may become `x+'ab'`, but `1+2+'a'`
is not `'12a'`.

**Hidden code must reach the views.** After cleaning, the existing payload search runs on the
cleaned text, so base64 that was cut into pieces is found. A string passed directly to `eval`,
`Function`, `vm.run…` or `module._compile` becomes a payload too. Payloads are cleaned as well,
within the existing depth of 2.

### A5. Limits

- Time grows linearly with the input, apart from the rotation (table length × terms of the
  checksum). Cache decoded entries.
- Output at most 4 × the input + 64 KiB: one long string used many times must not fill the memory.
- At most 3 passes over a file, for code obfuscated more than once.
- When a limit is hit, use the original file and count it as unsolved. Never fail a scan for it.

### A6. Command line, scanner, report

- **`packguard clean <file>`** prints the cleaned code to standard output and a one-line summary
  (what was solved, what was not) to standard error.
- **`--clean off|only|both`** for `scan` (default `off`) and `calibrate`. `only`: references and
  scanned packages are cleaned and only the cleaned code is judged. `both`: the original chunks
  are judged too, and either can flag. A file that cleaning does not change is read once.
- Cleaning comes before every view: raw, normalised and AST.
- **Report, only when cleaning is on:** `clean` with the mode and the number of files changed,
  solved and unsolved. A file is **unsolved** when it shows the tool's pattern but its table was
  not read.
- **With `off`, every report is byte for byte v13's apart from `seconds`**, and time and memory do
  not grow.

### A7. Tests

Inputs go in `tests/clean_js_test/` and the like, written for the test and harmless. **No malware
in the repository or on Windows.**

- Each pattern of A1 to A4: what must be solved, and lookalikes that must stay unchanged (a table
  that is changed later, a shadowed name, a key that is not known, a checksum that never fits).
- **Same behaviour:** 50 small programs of our own, each printing a result, obfuscated with every
  version and setting below, cleaned, and run with Node: original and cleaned must print the same.
  Only these programs are ever run.
- Hostile input of 1 MiB each, under 1 s: a table of 100,000 entries whose checksum never fits,
  decoders and aliases that point at each other, long wrapper chains, a lookup object that
  contains itself, `'a'+'a'+…`, a long string used 10,000 times, cut-off files.
- Command line, report fields for all three modes, and every existing test.

## Part B: the experiment

Fixed before any run:

| Setting | Value |
|---|---|
| References | p100, seed 20261114: 8,440 malware and 1,949 benign packages |
| Calibrate sample | 2,000 malware and all 1,949 benign packages, seed 1, as in v12 and v13 |
| Rule, thresholds, margins | R1 and those of v13, unchanged; AST view off |
| Baseline, cleaning off | 1,502 of 2,000 malware caught, 121 of 1,949 benign flagged (v13) |
| Tool versions | `javascript-obfuscator` 5.12.2, 4.1.1, 2.19.1, and the newest one that still writes the table as a plain variable with a checksum (find it between 2.0.0 and 2.19.1) |
| Tool settings | default; base64 table; RC4 table; default with control flow flattening |

1. **How well does it clean?** Obfuscate the 200 benign packages of step 4 with every version and
   setting. Count which strings of the original (4 characters or more, compared with acorn) are
   back, and whether the tool's code is gone. Then clean the 634 real malware references with a
   rotated table: a package is solved when its checksum fits, no decoder call is left and the
   table is gone.
2. **Choose the mode, on the references only.** Calibrate with `only`. If it catches at least
   1,482 of the 2,000 (at most 1 point less), the mode is `only`. Otherwise calibrate with `both`,
   and that is the mode. The rule was set by the owner.
3. **Final run:** the six test sets, once, with that mode. Report recall and benign flagged with
   95% intervals next to v13's view-off figures (1,802 of 1,846; 33 of 600), also for the 662
   malware packages that share no name and no file with the references (623 caught today). Write
   the script that finds those 662; it is right when it gives 662 and 623. How names and files are
   compared is in [`light-mode-data.md`](light-mode-data.md).
4. **Real tools again, on packages v13 did not use.** 200 malware packages from the references and
   200 of the 247 benign test packages left (463 of a fitting size, minus v13's 200 drawn and 16
   failed). Extend `rewrite_tools.js` so that it skips the packages in v13's manifest. Variants:
   original, 5.12.2 default, 2.19.1 default, 5.12.2 with a base64 table and control flow
   flattening, and the high preset for the first 100 of each side. Scan each with cleaning off and
   with the chosen mode, with `-a 0.45` in both, which also gives the verdict without the AST view.
   Report flagged packages per side, and how many malware packages match their own original
   (`tool_matches.py`).
5. **Cost:** from step 4, the first 100 benign originals and the first 100 malware packages after
   the 5.12.2 default, cleaning off and on, two runs each, with nothing else running on the
   server. Report scan time, loading time and peak memory. (Unchanged reference packages would not
   do: an exact copy is found by its hash and skips the comparison.)

Results go in `experiments/v14/` (README, scripts, results), like v13. List what stayed unsolved,
grouped by reason: that number decides whether a small calculator for unknown decoders gets its
own task.

## Done when

| Check | Pass |
|---|---|
| Strings back in place, benign packages, over all versions and settings | at least 95% |
| Real malware packages with a rotated table solved | at least 90% of the 634 |
| Our own 50 programs behave the same after cleaning | all |
| Cleaned code parses with acorn whenever the original did, on all references and rewritten packages | all |
| Cleaning off, against v13's binary, on 60 packages | identical apart from `seconds` |
| Benign references that cleaning changes | counted; 50 of them compared by hand, none with a changed meaning |
| AddressSanitizer and UndefinedBehaviorSanitizer (tests, 10,000 mutated files, one scan), ThreadSanitizer (one scan) | 0 findings |
| Reports with 1 and 3 threads, and Linux against Windows on harmless input | identical |
| Scan time with cleaning, without loading the references | at most 10% more |
| Makefile and `scripts/build-windows.ps1` | no warnings |
| Review by an independent Opus subagent against this spec | no open finding |
| Write-up, plan, `README.md`, `dataset_index.md`, `docs/memory-safety.md`, the Stage 1 guide where it describes the views | done |

When a target is missed: find out why, fix what is a pattern, and report the rest with the reason.
Never lower a target quietly. Guide chapters 9 and 10 are refreshed only when the owner says so.

## How to work

- One session on Opus 5.6 as orchestrator, alone up to an open pull request to `main`. **The owner
  merges.** Sonnet 5.6 for defined pieces and tests, Haiku 5.5 for searches. The cleaner itself and
  every review stay with Opus.
- If another session uses the same folder, work in a separate git worktree.
- **Never wait for the owner.** They approved the server folder, the commits, the push, the pull
  request, and also:
  - installing npm developer tools below `~/pg-deobf/tools/`, with `--ignore-scripts`;
  - scoring the test sets a second time if a bug spoiled the first run. Report both runs and the
    bug.
- Any other risky step is left out: carry on with the rest and name it in the report. That covers
  deleting anything this task did not make, other downloads, and changing defaults or thresholds.
- Follow the project's `CLAUDE.md`: comment rules, test folders, no change under
  `stage 2 LLM Model/`, no mention of Claude in commits or the pull request.

## Server and safety

- Work only in `~/pg-deobf/`. Read, never change, `~/pg-curve/` and `~/pg-ast/`. The owner's own
  services on the server are not touched.
- Every long job runs in its own tmux session under `systemd-run` with a memory limit, as in
  `experiments/v13/scripts/`. The server has 3 cores, 8 GB and no swap, and the light-mode data
  session may run at the same time. Check free memory and running sessions first, and wait when
  there is not enough.
- Malware is read and cleaned as text, on the server only. It is never run, not even by Node, and
  cleaned malware is still malware: none of it goes to Windows or into the repository.
- The obfuscating tools run with the network cut off (`unshare -n`).
- The repository is public. No server address, SSH command or name of the owner's other services in
  any commit, also not in one that is later changed; search the branch's whole history before the
  push. How to connect is in the owner's private notes (`docs/server.md`, git-ignored, so only in
  the main checkout). The firewall limits new SSH connections: bundle work into few of them.

The measuring runs take roughly 5 to 9 hours, going by v12 and v13: 2.5 hours per calibrate mode,
half an hour for the six sets, and the rest mostly for the high preset.

## Limits to state in the results

- The malware of the real-tools test has its originals in the references: known malware,
  rewritten, not new families.
- The benign packages were obfuscated on purpose. How many real npm packages are obfuscated is
  still not measured.
- An attacker can change the tool's output slightly so that a pattern no longer fits. The file then
  scans as it does today.
- The six test sets are almost full and overlap with the references, hence the separate figure for
  the 662.

## Later, not part of this task

- **Calculator** for unknown decoders: a small interpreter that can only compute with text and
  numbers. Decided from the unsolved count.
- **Shuffled code blocks**, fake branches: 50 packages.
- **Real decryption** (AES): of the 141 packages, 25 run code they made from text and 22 have a
  literal key in the file. Most decrypt something that is not in the package.
- **Obfuscated benign references:** only when the owner says so. This idea was once called v14; it
  gets the next free number.
- Handing cleaned code to Stage 2, which has its own de-obfuscator.
