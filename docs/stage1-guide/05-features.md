# 5. Features: what each option does and why it exists

Chapter 2 gave the core: NCD of chunks against references, nearest neighbour, LZJD to pick
candidates. Every feature in this chapter was added because an experiment showed a specific
weakness of that core. For each one: the problem, the idea (with one picture), what the code
does, which option controls it, and what it changed in the measurements. Chapter 8 tells the
same story in time order.

| Feature | Option | Default | In `--mode known` | Added in |
|---|---|---|---|---|
| Normalised view | `-n` | 0 | 1 | v4 |
| Content-defined chunking | `-c` | 0 | 2 (normalised view only) | v4 |
| Payload decoding | `-e` | 1 | 2 (payload files) | v4, files in v6 |
| Repeat collapsing | `-x` | 0 | 1 | v6 |
| Tiny raw chunks left out | `-m` | 256 | 256 | v3 |
| Install scripts | always | | | v2, own threshold in v3 |
| Boilerplate references dropped | `-b` | 1 | 1 | v3 |
| Benign check | `-B`, `-g`, `-G`, `-q` | off | margins 0.10 / 0.07, `-q 64` | v6 |
| Behavioural primitives | `--mode new` | off | off | v5 |
| Tiny normalised chunks left out | `-M` | 0 | 256 | v11 |
| Closest groups | `-k` | 0 | 0 | v1 |
| AST view | `-a`, or `-C` | off | off | v13 |
| De-obfuscation | `--clean` | off | off | v14 |
| Install-script rule | `--script-rule` | 0 | 1 | v16 |
| JavaScript count model | `--count-model` | 0 | 1 | v17 |
| Code shapes for the count model | `--grammar` | 0 | 0 | v18 |

## 5.1 Two views: raw and normalised

### Problem

Renaming identifiers, changing strings and numbers, and reformatting change most bytes of a
file without changing what it does. On raw bytes a renamed copy looks almost foreign: in the
lab, the renamed invoice scores 0.77 against the original, close to the 0.87 of unrelated code
(exercise 2.1). In v4's benchmark, the rename transform T2 cut raw-view recall at 0.19 to 0.8%
(`experiments/v4/README.md`).

### Idea

Compare a second, simplified copy of the code in which everything an attacker can change for
free is replaced by a placeholder.

**Hardware picture: comparing netlists, not layouts.** Two chips can have the same netlist
(the same gates wired the same way) with different placement, different wire names and
different routing. Comparing layouts says they differ; comparing netlists says they are the
same design.

**Software reality.** The normalised view (`normalise_js()`, chapter 4, section 4.4) drops
comments, whitespace and `;`, turns strings into `S`, numbers into `N`, ordinary identifiers into
`I`, and regular expressions into `R`, and keeps keywords and a few behaviour-revealing names
(`require`, `process`, `Buffer`, `module`, `exports`, …). The renamed invoice and the original
produce the **same** token stream, so the exact hash gives a distance of 0.0000 without running
the compressor (exercise 5.1).

### What the code does

With `-n 1` the scanner loads a second malware reference set from the normalised streams of the
same files (`load_references_ex()` with `norm_view_options()`), with an exact hash table, and
scores each JavaScript file's normalised chunks against it. The package score is the lower of
the two views. Install scripts are not normalised: the normalised view collects JavaScript only.

The report adds `score_raw`, `score_normalized`, `score_view` (`raw` or `normalized`),
`normalized_match`, and a `normalized_chunks` array with each normalised chunk's length,
distances and verdict.

### The cost of the idea

A normalised stream is much less specific. Small generic shapes such as `module .exports ={I :S }`
(24 bytes) are shared by thousands of files, benign ones included. That cost showed up later as
false alarms (section 5.11). The improvement plan states the general trade-off: deeper
normalisation is harder to fool but "make[s] more programs look alike, benign ones included"
(`docs/stage1-improvement-plan.md`, section 4). That is why the raw view stays: the normalised
view is added next to it, not in its place.

### What it changed

v4, on 480 transformed malware variants and 232 benign controls, threshold 0.19: overall recall
from 9.8% to 64.8%; T1 (reformatting) from 15.8% to 90.8%; T2 (renaming) from 0.8% to 90.0%.
Benign false alarms rose from 0% to 2.6%. The normalised view set the package score for 405 of
the 480 malware variants (`experiments/v4/README.md`).

## 5.2 Content-defined chunking

### Problem

Fixed windows start every 4 KiB. Insert junk at the top of a file and every later window
starts at a different place in the code, so no target window lines up with a reference window.

### Idea

Choose cut points by content, so that a cut stays attached to the code around it when bytes are
inserted or deleted elsewhere.

**Hardware picture: frame sync on a serial line.** A receiver does not count bits from power-up
to find frame boundaries; it looks for a sync pattern in the data. If bits are inserted
upstream, it still re-locks on the next sync pattern.

**Software reality.** `split_buffer_cdc()` cuts where the low 13 bits of a gear rolling hash
are zero, with chunks between 2 and 16 KiB (chapter 4, section 4.2). The "sync pattern" is any
13-byte window whose hash has those bits clear.

### Options

- `-c 0`: fixed windows in both views (default).
- `-c 1`: CDC in both views.
- `-c 2`: CDC in the normalised view only; known mode uses this.

### Why only the normalised view

v4 tried both. CDC on the raw view made the run faster (reference chunks fell from 190,939 to
97,927) but **lost** recall on padded files: T3 at 0.19 fell from 22.5% to 16.7%. The reason
was that fixed overlapping windows had kept "a mostly-original chunk after the 18 KiB insertion"
(`experiments/v4/README.md`), and CDC's larger, non-overlapping chunks did not. With CDC only on
the normalised view (`-c 2`), T3 became a small gain instead (30.0%). The lesson: a technique
that is right in theory can lose to the overlap of the simple version. It is measured, not
assumed.

## 5.3 Payload decoding

### Problem

Attackers hide code in base64 or hex strings and decode it at run time, for example
`eval(Buffer.from("…", "base64").toString())`. The bytes of the encoded string look like nothing
in the references. v4's T4 transform does exactly this to a whole file, and the raw view caught
0% of T4 variants at any threshold (`experiments/v4/README.md`).

### Idea

Decode what looks encoded, and compare the decoded text.

**Hardware picture: decompress the firmware image before diffing.** Two firmware files that
differ only in their compression look completely different as bytes. You unpack both, then
compare.

**Software reality.** Chapter 4, section 4.4 shows the decoders. A candidate is a whole file
or a string literal of at least 16 characters that is pure base64 (with at most two `=`) or
pure even-length hex, and whose decoded bytes are at least 85% printable text (UTF-8 allowed).
Decoded payloads are searched again for nested payloads, up to two levels.

### Options

- `-e 0`: no decoding.
- `-e 1` (default): decoded text is normalised and **inserted** into the normalised stream,
  just before the string's `S`; a file that is one payload is replaced by its decoded text. The
  raw view is unchanged.
- `-e 2` (known mode): as `-e 1`, and every payload also becomes a **file of its own**,
  `<file>#payload<n>`, in both views: the decoded bytes in the raw view, their normalised copy in
  the normalised view.

Note: `-e` matters only where something decodes. With `-n 0` and `-e 1`, nothing is decoded,
because inline decoding lives in the normalised view. `--mode new` sets `-e 0`.

### Why payload files

With inline decoding only, the wrapper stays in the same stream as the decoded code. For a
small file, the wrapper (`eval`, `Buffer.from`, the `S` marker) is a large share of the bytes and
dilutes the match. As a file of its own, the decoded code is compared on its own. v6 credits
payload files with lifting T4 from 93.3% to 96.7% in known mode (`experiments/v6/README.md`,
"Ablation"). In the lab, the inline view of `encoded@1.0.0` scores 0.158 and the payload file
0.0000 (exercise 5.3).

## 5.4 Repeat collapsing

### Problem

v4's T3 transform pads a file with 18 KiB of generated dead code. Even with the normalised view,
the padding dilutes the real code. In v5's known mode, T3 was the weakest tier at 79.2%
(`experiments/v6/README.md`, table "Result").

### Idea

Generated padding repeats. After normalisation, dead functions with different names become the
same token block many times over. Remove blocks that repeat.

**Hardware picture: removing NOP padding before comparing two binaries.** Two builds of the same
program may differ by alignment padding, runs of NOPs between functions. Strip the runs and the
code lines up.

**Software reality.** `collapse_repeats()` cuts the normalised stream after every `}` and
before every `function` token, and drops every block of 16 bytes or more that occurs 3 or more
times in the file, in references and targets alike (chapter 4, section 4.4). With `-x 1`, a
padded file "normalises to almost exactly its original code" (`experiments/v6/README.md`).

### What it changed

T3 rose from 79.2% to 94.2% in v6, attributed to repeat collapsing (`experiments/v6/README.md`,
"Ablation"). In the lab, the padded invoice (40 inserted dead functions) scores 0.218 in the
normalised view without collapsing and 0.0000 with it (exercise 5.2).

### Its limit

It removes **repeated** filler. v6 says it plainly: "varied, unique dead code would not be
removed". An attacker who generates distinct dead code defeats it. This is one of the
robustness questions in chapter 10.

## 5.5 Tiny raw chunks: `-m 256`

### Problem

NCD is unreliable on small inputs (chapter 2, section 2.5). In v2, the 10 benign false alarms
at 0.19 came from two sources: compiled-TypeScript stubs of 44 to 200 bytes that matched equally
generic stubs in malware, and libraries copied by typosquats (`experiments/v2/README.md`).

### Idea

Do not let a chunk too short to measure decide a package.

**Hardware picture: a signal shorter than the noise.** A pulse a few samples long cannot be told
from noise, however good the receiver. You need a minimum integration window before you trust a
detection.

**Software reality.** In `write_package()`, a JavaScript chunk shorter than `-m` bytes (default
256) is marked `"ignored": true`. It is still scored and still in the report, with its text and
match, but it does not set the package score, does not appear in `matched_packages` and cannot
flag the package. Install-script chunks are never ignored, whatever their size: a one-line
`curl … | sh` is short by nature.

If every chunk of a package is an ignored JavaScript chunk, the largest one is un-ignored, sets
the score, and the report adds `"low_confidence": true`. Every package with JavaScript still
gets a score for Stage 2. Exercise 5.4 shows it with the one-line `tiny` target.

### What it changed

In v3: benign false alarms at 0.19 from 10 to 5 of 400, at a cost of recall on the new-campaign
sets from 10.3% to 9.0% (`mal_shape`) and 12.0% to 11.5% (`mal_stream`) (`experiments/v3/README.md`).

## 5.6 Install scripts

### Problem

Many attacks live only in `package.json` (chapter 1, section 1.4). v1 kept only JavaScript and
had to drop 2,970 such packages (`dataset_index.md`).

### Idea

Treat the install-script commands as one more small "file" to compare.

**Hardware picture: the reset vector.** The code at the reset vector runs at power-up, before
anything else, whether or not anyone calls it. Install scripts are npm's reset vector: they run
on install, before the developer imports anything.

**Software reality.**

- In a target package, `collect()` reads only the root `package.json` and passes it to
  `install_scripts()` (chapter 4, section 4.6), which returns the `preinstall`, `install` and
  `postinstall` commands, one per line. That text is scored like a file and reported as
  `package.json` with `kind` `install_script`.
- Reference sets never contain `package.json` (that would be dangerous to store and could run if
  someone ran npm in the folder). They store the same text as `install_scripts.txt`, which the
  scanner reads whole and also tags as an install script.
- The v2 dataset left out commands that only launch a local `.js` file (`node index.js`), since
  the file itself is kept and the command alone matches benign packages (`dataset_index.md`).

### A separate threshold

Script texts are short (28 to 450 bytes in v2, `experiments/v2/README.md`), so their NCDs run
higher than JavaScript's, and a single threshold either misses scripts or flags too much
JavaScript. `-s` sets the install-script threshold (default 0.45; 0.50 in both modes). In v3, at
`-t 0.19 -s 0.45`, script-only malicious packages recalled rose from 2 of 36 to 7 of 36, with 0
of 64 popular benign packages with install scripts flagged (`experiments/v3/README.md`). The 0.45
came from the v2 measurement, where the lowest benign script scored 0.462, not from the test set.

Install-script chunks skip the benign check (section 5.8): they are judged on their malware
distance alone.

## 5.7 Boilerplate references: `-b`

### Problem

Malware packages carry the same compiled stubs as benign packages: `"use strict"`, an
`__esModule` marker, `__exportStar(require(…), exports)`. A benign package that re-exports a
library then looks close to malware for no reason.

### Idea

Remove reference chunks that contain nothing but a stub.

**Hardware picture: ignore the pad ring.** Every chip has a pad ring and a power grid built from
the same standard cells. Two chips that share only those are not related designs; you compare
the cores.

**Software reality.** With `-b 1` (default), `load_references_ex()` drops raw malware reference
chunks for which `is_boilerplate()` returns 1 (chapter 4, section 4.5). It applies only to the
raw malware set: the normalised and benign sets keep every chunk. The load line reports the count,
`(1 boilerplate dropped)` in the lab.

### What it changed

v3: 322 of 51,351 distinct reference chunks dropped; benign false alarms at 0.19 fell from 5 to 1
of 400, for 0.3 points of recall on `mal_shape` (`experiments/v3/README.md`).

## 5.8 The benign check: `-B`

### Problem

Even after the fixes above, a nearest-neighbour search against malware alone flags benign code
whenever malware contains similar code. And malware often does: many malicious packages ship a
full copy of a real library, templates, configs or bundler output. In v5's known mode at 0.62,
82 of 232 benign controls (35.3%) were flagged (`experiments/v6/README.md`).

### Idea

Also measure how close each chunk is to known **benign** code, and only count it when it is
clearly closer to malware.

**Hardware picture: common-mode rejection.** A differential amplifier does not look at one wire;
it looks at the difference between two. Noise that appears on both wires (common mode) cancels,
and only the signal that differs between them is amplified.

**Software reality.** Code that is equally close to malware and to benign code (a copied library,
a template, a stub) is "common mode": it says nothing about malice. The rule only lets a chunk
count when the malware side wins by a margin:

```
flagged  ⇔  ncd_malware ≤ threshold  and  ncd_malware + margin < ncd_benign
```

In code, `chunk_flagged()` in `src/main.c` (chapter 4, section 4.11).

### Options

- `-B <dir>`: the benign reference directory. Flat layout: `<package>@<version>/<file>`.
- `-g`: the raw margin (default 0; 0.10 in known mode).
- `-G`: the normalised margin (default 0; 0.07 in known mode).
- `-q`: LZJD candidates for the benign sets (default: the `-p` value; 64 in known mode).

With `-B`, the scanner loads a benign raw set and, with `-n 1`, a benign normalised set, both with
exact hashing. Every raw and normalised chunk is scored against them. Install scripts are not
vetoed.

The report adds, per chunk, `benign_ncd` and `benign_match` (the closest benign file), and per
package `benign_vetoed`: how many chunks were within their threshold but lost to the benign side.

### What it changed

The v6 ablation on the test benchmark at thresholds 0.70 / 0.65 (`experiments/v6/README.md`):

| Benign veto | T1 | T2 | T3 | T4 | Benign flagged |
|---|---|---|---|---|---|
| Off | 97.5 | 95.0 | 94.2 | 97.5 | 59.1% |
| Margin 0 | 97.5 | 94.2 | 94.2 | 96.7 | 8.6% |
| Margins 0.10 / 0.07 | 97.5 | 94.2 | 94.2 | 96.7 | 1.3% |

The veto is what made high thresholds (0.70) usable: they catch disguised malware, and the veto
removes the benign code they would otherwise catch. It cost one T2 and one T4 package.

### `-q 64` versus `-q 256`

The benign sets are large, so their prefilter dominates the extra cost. With `-q 64` the v6 run
took 469 s instead of 700 s, with the same recall and 5 instead of 3 of 232 benign controls
flagged: two packages lost their veto because their closest benign chunk was not among the 64
candidates (`experiments/v6/README.md`). 64 is the known-mode default.

### Its limits

- The false-alarm rate depends on the benign set. A real library that malware copies and that is
  missing from the benign references still raises an alarm (`mime-db` in v6).
- An attacker who knows the rule could hide malicious lines inside a copy of a popular library to
  make the chunk closer to benign code. The improvement plan lists this as an open robustness
  test (`docs/stage1-improvement-plan.md`, section 7).

## 5.9 Behavioural primitives: `--mode new`

### Problem

Known mode cannot see a family that has no reference. On the v2 time split, where most test
packages share no code shape with older malware, the v4-style settings recalled 33.2% at 0.19
(`experiments/v5/README.md`, "New-campaign mode").

### Idea

Add a second, independent signal that does not depend on references: look for the combinations
of behaviours that stealers and droppers need (chapter 1, section 1.5: collect, encode, send).

**Hardware picture: a watchdog with a combinational trip condition.** A watchdog does not
understand the program; it trips when certain signals are asserted together (for example
"writing to flash" while "not in update mode").

**Software reality.** `primitives_scan()` looks for 68 case-insensitive needles in 10 categories,
and `primitives_flagged()` applies combinations such as "network and host name" or "evaluation
and decoding" (chapter 4, section 4.9). The package is flagged if the NCD rule **or** the
primitive rule fires. The report adds `primitive_score` (how many categories are present),
`primitive_flagged` and `primitive_hits` (their names).

### What it changed and what it costs

v5, new-campaign set (500 malware, 464 benign), at the deployed 0.50 threshold: 375/500 (75.0%)
recall with 77/464 (16.6%) benign flagged. The primitive channel alone flagged 353 of 500 malware
packages (`experiments/v5/README.md`).

The cost is false alarms: it is keyword matching. v5 found that the `eval` plus `decode` rule
fired on every one of the 58 base64-wrapped benign controls in T4, and ordinary code that uses
`child_process` plus network can trigger it (`docs/stage1-improvement-plan.md`). Exercise 1.2 shows
a harmless status checker flagged by "network plus host name". New mode also has no benign veto.

### For install scripts in known mode: `--script-rule`

Known mode uses the install-script half of this rule too (v16, on by default; `--script-rule 0` turns it off). It does not read
JavaScript with it, which is where most of the false alarms above come from. On the test sets it catches
1,821 instead of 1,802 of 1,846 malware packages, and it flags 18 of 1,922 benign packages that have
an install script (`experiments/v16/README.md`).

### For JavaScript in known mode: `--count-model`

**Problem.** Every view so far asks "is this close to a known sample?". Code without a relative among
the references gets no answer.

**Idea.** Count, once, which piece of a syntax tree follows which, in malware and in harmless code, and
ask which of the two tables predicts the scanned code better.

**Hardware picture: two branch predictors.** One was warmed up on malware, the other on harmless
programs. Run the new program through both and compare the mispredictions. The predictor that is wrong less
often was warmed up on the more similar kind of code.

**Software reality.** `count_model_score()` reads the AST stream of each file (section on the AST view) and
gives every token a probability from the three tokens before it (PPM, order 3, escape method C). A
probability p costs −log2 p bits. The score of a window of 1,024 tokens is the malware table's saving in bits
per token, and the package takes its best window. Above 0.1852 it is flagged. The tables hold plain counts:
nothing is trained.

**What it changed and what it costs** (v17, `experiments/v17/README.md`). On the six test sets nothing
is gained: 1,821 of 1,846 malware packages with and without it, and 34 instead of 33 of 600 benign ones
flagged. It recognises above all the output of `javascript-obfuscator`: 200 instead of 169 of 200 known malware
packages rewritten by the tool are caught, but 200 instead of 162 of 200 harmless ones are flagged too, and
Stage 2 called all 24 of 24 of those it was asked about malicious. `--count-model 0` turns it off.

### Whole code shapes for the count model: `--grammar`

**Problem.** Three tokens of context are very little code. A call such as `os.hostname()` already takes five
(`( . I I )`), so the model never sees one call together with the next. And its answer is a number: it cannot say
*which* code looked like malware.

**Idea.** Join pieces that often stand together into one bigger piece first, and let the count model read the bigger
pieces. One step back can then cover a whole call, and each piece is something a person can read. (The shipped model
looks back exactly one piece: that caught as much as two and more than three.)

**Hardware picture: macro-op fusion.** A decoder sees that a compare is nearly always followed by a branch and passes
the two on as one operation. The program is the same; the units behind the decoder see fewer, larger steps, and the
same history buffer reaches further back. Here the fused pairs can be fused again, so one step can stand for
a whole statement.

**Software reality.** The rules were made once, offline, by **Re-Pair** over malware and harmless code together: take
the pair of neighbours that occurs most often, give it a new number, replace it everywhere, repeat. Rule 200 may join
rule 7 with rule 31. A pair may only become a rule when it occurs in at least 5 unrelated groups of packages, so that
one malware campaign cannot write the grammar. The rules are built into the program and never change during
a scan; `grammar_join()` applies them in the order they were made, which gives the same result on every machine.

Two details keep the score honest:

- **One score, not two.** The model reads rules *in place of* tokens. If both had a vote, the same evidence would
  count twice.
- **Still bits per token.** A rule that stands for 8 tokens and costs 4 bits puts half a bit on each of them. So a
  window of the same number of tokens is judged by the same measure, however many rules it was joined into.

For a flagged package the report lists `count_shapes`, up to 5 shapes that weighed most, for example `I.I(S)` for a
call with a string ([legend](../running-guide.md#reading-code-shapes)). They explain the score and decide nothing.

**What it changed, and a lesson about small numbers** (v18, `experiments/v18/README.md`). The test was fixed before the
first run: 278 malware packages that Stage 1 misses, the same number of false alarms for both variants, and a 95% interval of the
difference that must lie above 0. Rules caught 37, tokens 16. That looks like a clear win, but the interval
reaches from −8 to +39, so **the gain is not proven and the option is off by default**. The reason is the measuring
setup: only 2 of about 365 harmless packages per part may be flagged, so the limit hangs on two or three packages. In
hardware terms, a trip level set by the third-highest noise peak of one capture moves when you take another
capture, and every count that depends on it moves along.

On the test sets the result stays 1,821 of 1,846 malware packages, and 36 instead of 34 of 600 harmless ones are flagged. The
model alone catches more than before, 295 instead of 160, but the other checks already had all of those.

## 5.10 The two modes

```
--mode known  =  -c 2 -n 1 -e 2 -x 1 -b 1 -t 0.70 -u 0.65 -s 0.50 -g 0.10 -G 0.07 -q 64 -M 256
--mode new    =  -c 0 -n 0 -e 0 -b 1 -t 0.50 -s 0.50, primitives on
```

| | `--mode known` | `--mode new` |
|---|---|---|
| For | renamed and mangled relatives of known malware | campaigns with no reference |
| Views | raw and normalised | raw only |
| References | malware and benign (`-B`; warns without it) | malware only |
| Thresholds | 0.70 raw, 0.65 normalised, 0.50 scripts | 0.50 raw and scripts |
| Extra signal | benign veto | behavioural primitives |

Options after `--mode` override it (chapter 3, section 3.2). Known mode prints a warning when
`-B` is missing, because without the veto its high thresholds flag a lot of benign code.

Why two modes instead of one? Because the trade-offs pull in opposite directions: known mode
wants high thresholds plus a veto, new mode wants keyword rules that would add false alarms to
known mode. The improvement plan proposes merging them into one pass with a tiered verdict
(`"known"`, `"new"`, `"clean"`) and a veto on the new channel too (section 2 of the plan); that is
not built.

## 5.11 Tiny normalised chunks: `-M 256`

### Problem

The 256-byte floor of section 5.5 covered raw chunks only. Normalised chunks, including the
normalised copies of decoded payloads, had no floor, and CDC on the normalised view produces many
small chunks. The v10 triage found that 36 of the 69 benign false alarms at 100% references were
caused **only** by normalised chunks of 6 to 236 bytes, 13 of them at NCD 0.00, on shapes such as
`module .exports ={I :S }` (24 B), `S require (S )` (14 B) and `I I I` (6 B). The benign veto did
not catch them, because the benign references rarely held the exact same tiny shape
(`experiments/v10/README.md`).

### Idea

Apply the same floor to the normalised view: the same "signal shorter than the noise" picture as
section 5.5.

**Software reality.** `-M <bytes>` marks normalised chunks shorter than this `"ignored": true`.
They are still scored and reported but do not count towards the verdict, `score_normalized`,
`normalized_match` or `benign_vetoed`; the package gets `ignored_small_norm_chunks`. Unlike the raw
view, there is no fallback: when every normalised chunk is short, the raw view decides alone
(which has its own fallback). Default 0; known mode sets 256.

### How it was chosen and what it changed

v11 fixed the selection rule before looking: 256 bytes if it lost at most 18 malware packages at
p100 (one point of recall), otherwise the largest smaller value within that budget. A sweep from
the stored reports gave (`experiments/v11/README.md`):

| Minimum | p100 recall | p100 benign flagged |
|---:|---|---|
| 0 | 98.0% (1,810/1,846) | 11.50% (69/600) |
| 32 | 98.0% (1,809) | 10.33% (62) |
| 64 | 97.9% (1,807) | 9.00% (54) |
| 128 | 97.6% (1,802) | 7.17% (43) |
| **256** | **97.6% (1,802)** | **5.50% (33)** |

256 bytes lost 8 malware packages, within the budget, and removed exactly the 36 packages the
triage had blamed on short chunks. A re-scan with the new binary matched the sweep with 0
mismatches in 2,446 packages. The 8 lost malware packages were not read, so whether their short
chunks held the malicious code or matched by chance is not known.

## 5.12 Reading tools: `-t`, `-u`, `-k`

- `-t` adds thresholds and verdicts to the report: each chunk's `threshold` and `flagged`, and
  the package's `flagged`. Without `-t` (and without a mode) the report has scores only. `-u` sets
  the normalised threshold (default: the `-t` value).
- `-k <n>` lists, per chunk, the `n` closest reference **groups** with their lowest NCD, in a
  `near` array. A group is the first folder below the reference directory (the code-shape id in
  the shipped sets). It was used in v1 to compute leave-family-out scores, by reading the best
  group that is not the package's own (`experiments/v1/README.md`), and it is the starting point
  for the k-nearest plan in chapter 10. Groups whose chunks were all dropped or not among the
  candidates do not appear.

## 5.13 The AST view: `-a`

### Problem

The normalised view hides names, strings and numbers, but it keeps how the code is written. A
minifier changes exactly that. These two lines do the same thing and give different normalised
streams:

```js
if (ready) { send(data); }
ready && send(data);
```

### Idea

Parse the code into its syntax tree, write the tree out in one fixed form, and compare that.

**Hardware picture: logic equivalence after synthesis.** Two engineers write the same function in
different Verilog styles, one with `if`, one with `?:`. The source texts differ, but after synthesis to
one standard cell library the gates are the same. The standard form is that library: many ways of
writing something map to one.

**Software reality.** `ast_js()` (chapter 4, section 4.14) applies 14 rules while it writes the tree.
Some of them:

| Written as | Becomes |
|---|---|
| `a && b();` | `if (a) { b(); }` |
| `return a ? b : c` | `if (a) { return b } else { return c }`, then without the `else` |
| `x["name"]` | `x.name` |
| `a(), b();` | two statements |
| `!0`, `void 0` | `true`, `undefined` |
| `(a) => a.b` | `function (a) { return a.b }` |

Names, strings and numbers become `I`, `S` and `N` as in the normalised view. The full list and the
encoding are in `src/ast_view.h`.

The rules do not undo real obfuscation. A string moved into a lookup table, or a function flattened
into one big `switch`, gives a different tree, and the AST view sees a different program.

### What the code does

The view is built like the normalised one: JavaScript only, content-defined chunks, repeat
collapsing, payload files, exact hash, benign check with the margin of `-G`, minimum length of `-M`. An
AST chunk at or below the threshold given by `-a` flags the package, next to the other two views.
The report adds `score_ast`, `ast_threshold`, `ast_flagged`, `ast_match`, `ignored_small_ast_chunks`
and `ast_chunks`. `score` still comes from the raw and normalised views only, so it stays comparable
with earlier reports.

The view is **off by default**. Its threshold is not picked by hand: `packguard calibrate --ast 1`
measures 12 thresholds on the references and takes the one that catches the most malware without
adding more than one point of false alarms, and `-C calibration.json` applies it.

### What it changed

Calibrate chose 0.45 on the p100 references. With it (`experiments/v13/README.md`):

| | View off | View on |
|---|---|---|
| Six test sets, malware caught | 1,802 of 1,846 | 1,802 of 1,846 |
| Benign test packages flagged | 33 of 600 | 35 of 600 |
| Known malware minified by terser | 195 of 200 | 197 of 200 |
| Known malware minified by esbuild | 197 of 200 | 199 of 200 |
| The same rewritten by javascript-obfuscator | 169 of 200 | 169 of 200 |

On minified code it is the best single view: it alone catches 186 of the 200 terser packages, the
normalised view 174 and the raw view 168. But the raw and normalised views together already catch
195, so little is left to add. The test sets could not show a gain at all: every malware package
missed there has too little JavaScript for the view to judge, and most have only an install script.

**A lesson about reading results.** "169 of 200 obfuscated malware packages caught" sounds good until
you obfuscate **benign** packages the same way: 162 of 200 are flagged too, and 161 of those match
nothing but references that contain the obfuscator's own code. 713 malware reference packages do, and no
benign one, so the benign check cannot cancel it. In hardware terms, the scanner mostly detects the test
fixture, not the device under test. (The raw view is better here: it flags 46 of the malware packages
and 1 benign one.) A detection rate means something only next to the false alarms measured under the
same conditions.

## 5.14 De-obfuscation: `--clean`

### Problem

An obfuscator such as `javascript-obfuscator` moves the strings of a program into one table and reads
them through a function. This line

```js
console.log('Invoice for ' + s.customer);
```

becomes something like this, plus about a kilobyte of table, decoder and rotation loop that is the same in
every file the tool touches:

```js
console[_0x1be196(0x17f)](_0x1be196(0x178) + _0x46f4ef[_0x1be196(0x177)]);
```

No view of chapter 5 survives that. The words are gone from the raw view, and the normalised and AST views
see calls where there were properties and strings. Worse, the tool's own kilobyte is what stays the same,
so the scanner recognises the tool.

### Idea

Take the tool's work off first, then compare as before.

**Hardware picture: descrambling a link.** A serial link sends its data through a scrambler, a known shift
register with an unknown start value. You do not compare scrambled captures with each other. You find the
start value, using the frame's CRC to know when you have the right one, and compare the frames.

**Software reality.** `clean_js()` (chapter 4, section 4.15) works on the syntax tree and returns new source
text. It never runs the package's code. The rotation of the table is the unknown start value, and the
tool's own `parseInt` checksum is the CRC.

| Step | Example | Where |
|---|---|---|
| String tables, rotated, in base64 or RC4 | `d(0x17f)` → `'log'` | files that show the tool |
| Lookup objects | `o.add(a, o.key)` → `a + 'exec'` | files that show the tool |
| Tidying | `a['b']` → `a.b`, `!![]` → `true`, `'\x20'` → `' '` | files that show the tool |
| Small string tricks | `'chi' + 'ld_process'`, `[…].reverse().join('')`, `String.fromCharCode(…)` → one string | every file |
| Hidden code | a string passed to `eval` or `Function` becomes a payload file | every file, with `-e 2` |

What it does not recognise stays as it was. A file that shows the tool's table but could not be read is
**unsolved**, and the report counts it. The tool's functions are removed only when they hold nothing but the
tool's own code, so that malware cannot hide between them.

### What the code does

`--clean only` cleans every JavaScript file of the references **and** of the scanned packages before any view
reads it. Both sides must be treated the same way: a clean target compared with an obfuscated reference would
match less than before. `--clean both` keeps the original chunks as well and adds the cleaned text as
`<file>#clean`, and either can flag. The report adds one field:

```json
"clean": {"mode": "only", "changed": 1, "solved": 1, "unsolved": 0}
```

`packguard clean <file>` prints the cleaned code, which is the quickest way to see what it does.

### What it changed

Calibrate caught 1,492 of 2,000 malware packages with `only` (1,502 without), so `only` was the mode of the
experiment (`experiments/v14/README.md`):

| | Cleaning off | `only` |
|---|---|---|
| Benign packages flagged after the tool's default | 151 of 200 | 10 of 200 |
| … after its high preset | 49 of 100 | 41 of 100 |
| Known malware that matches its own original after the tool's default | 32 of 200 | 174 of 200 |
| Strings of obfuscated benign code in their place | 22% | 99.5% |
| Malware references with a string table, solved | | 609 of 634 |
| Six test sets, malware caught | 1,802 of 1,846 | 1,799 of 1,846 |
| Benign test packages flagged | 33 of 600 | 33 of 600 |
| Scanning 200 packages, half of them obfuscated | 117 s | 77 s |
| Loading the references | 88 s | 113 s |

**What the high preset shows.** It also adds code against debuggers and console output, which the cleaner does
not know. That code stays, the same parts in every file, and 41 of 100 benign packages match one malware
reference that carries it. It is the old problem again, only smaller: whatever the tool adds and the cleaner
leaves is what the scanner recognises.

**A lesson about cleaning both sides.** The three packages lost on the test sets carry an obfuscated file with
a syntax error. The cleaner cannot read it, so it stays obfuscated, while its near-copies in the references
were cleaned. Its distance to them went from 0.01 to 0.72. In hardware terms: if one end of the link
descrambles and the other does not, the frames no longer match, although the data is the same. `both` keeps
the scrambled captures too, at the price of comparing more.

## Exercises

All from the repository root.

### 5.1 The normalised view catches the renamed copy

```powershell
$lab = "docs\stage1-guide\lab"
foreach ($t in "copy@1.0.0", "renamed@1.0.0", "unrelated@1.0.0") {
  $r = build\packguard.exe -p 0 -n 1 "$lab\refs" "$lab\targets\$t" | Out-String | ConvertFrom-Json
  "{0,-16} raw {1}  normalised {2}  view {3}" -f $t, $r.score_raw, $r.score_normalized, $r.score_view
}
```

**What you should see:** `renamed` has raw about 0.77 but normalised 0.0000: its token stream is
byte-identical to the reference's, so the exact hash matched. `unrelated` stays high in both views
(normalised about 0.76). Open the two files side by side and see how different they look.

### 5.2 Repeat collapsing removes padding

```powershell
$lab = "docs\stage1-guide\lab"
foreach ($x in 0, 1) {
  $r = build\packguard.exe -p 0 -n 1 -x $x "$lab\refs" "$lab\targets\padded@1.0.0" | Out-String | ConvertFrom-Json
  "-x {0}: normalised {1}" -f $x, $r.score_normalized
}
```

**What you should see:** about 0.218 without collapsing, 0.0000 with it. The 40 dead functions
normalise to 40 copies of the block `function I (){return null }`, which repeats far more than 3
times and is dropped.

### 5.3 Payload decoding, inline and as files

```powershell
$lab = "docs\stage1-guide\lab"
foreach ($e in 1, 2) {
  $r = build\packguard.exe -p 0 -n 1 -e $e "$lab\refs" "$lab\targets\encoded@1.0.0" | Out-String | ConvertFrom-Json
  "-e $e"
  $r.chunks | ForEach-Object { "  raw  {0,-20} ncd {1}  {2}" -f $_.file, $_.ncd, $_.match.file }
  $r.normalized_chunks | ForEach-Object { "  norm {0,-20} ncd {1}  {2}" -f $_.file, $_.ncd, $_.match }
}
```

**What you should see:** with `-e 1`, one raw chunk at about 0.98 (the base64 wrapper looks like
nothing) and one normalised chunk at about 0.158 (the decoded calendar inlined next to the wrapper
tokens). With `-e 2`, an extra file `index.js#payload1` appears in both views: about 0.04 in the raw
view and 0.0000 in the normalised view, both matching `calendar`.

### 5.4 The tiny-chunk rule and its fallback

```powershell
$lab = "docs\stage1-guide\lab"
$r = build\packguard.exe -p 0 "$lab\refs" "$lab\targets\tiny@1.0.0" | Out-String | ConvertFrom-Json
$r | Select-Object score, low_confidence | Format-List
$r.chunks | Select-Object file, ncd, ignored | Format-List
```

**What you should see:** a score of about 0.98, `low_confidence` `True`, and the chunk **not**
marked ignored. The file is 44 bytes, under `-m 256`, so it was ignored at first; but it is the
package's only chunk, so the fallback un-ignored it. That is also why `ignored_small_chunks` is
missing from the report: after the fallback the count is 0.

### 5.5 The benign veto and a copied library

The target `calendar-clone@2.0.1` is a copy of the calendar code, which sits in both the
"malware" references and the benign references, like a real library copied into a malicious
package:

```powershell
$lab = "docs\stage1-guide\lab"
foreach ($t in "calendar-clone@2.0.1", "copy@1.0.0") {
  $r = build\packguard.exe --mode known -B "$lab\benign" "$lab\refs" "$lab\targets\$t" | Out-String | ConvertFrom-Json
  "{0,-22} flagged {1}  vetoed {2}  raw malware {3}  raw benign {4}" -f $t, $r.flagged, $r.benign_vetoed, $r.chunks[0].ncd, $r.chunks[0].benign_ncd
}
```

**What you should see:** `calendar-clone` has a malware NCD of about 0.04, far under 0.70, but it
is **not** flagged: its benign NCD is 0.0000, and `benign_vetoed` is 2 (one raw chunk, one
normalised chunk). `copy` is flagged: it is close to the invoice "malware" and far from every
benign file (about 0.87). Why is the benign side exactly 0 while the malware side is 0.04 for the
same bytes? The benign sets are built with the exact hash table, the raw malware set is not
(`main()` in `src/main.c`, last argument of `load_references_ex()`).

### 5.6 Closest groups

```powershell
$lab = "docs\stage1-guide\lab"
$r = build\packguard.exe -p 0 -k 3 "$lab\refs" "$lab\targets\renamed@1.0.0" | Out-String | ConvertFrom-Json
$r.chunks[0].near
```

**What you should see:** two groups, `groupA` about 0.77 and `groupB` about 0.90, although `-k 3`
asked for three. `groupC` held only the re-export stub, which `-b 1` dropped, so it has no
reference left to be close to.

### 5.7 The AST view sees through a rewritten structure

The target `restructured@1.0.0` is the invoice code rewritten the way a minifier does it: arrow
functions, comma expressions, `?:` instead of `if`, `t["price"]` instead of `item.price`. It computes
the same results.

```powershell
$lab = "docs\stage1-guide\lab"
foreach ($t in "renamed@1.0.0", "restructured@1.0.0", "unrelated@1.0.0") {
  $r = build\packguard.exe --mode known -a 0.45 "$lab\refs" "$lab\targets\$t" 2>$null | Out-String | ConvertFrom-Json
  "{0,-19} raw {1}  normalised {2}  AST {3}  AST flagged {4}" -f $t, $r.score_raw, $r.score_normalized, $r.score_ast, $r.ast_flagged
}
```

**What you should see:** for `restructured`, raw about 0.63 and normalised about 0.64, but AST about
0.19. The normalised view, which gave the renamed copy a perfect 0.0000, does no better than the raw
bytes here. `unrelated` stays high in all three (AST about 0.72). Why is it 0.19 and not 0? Exactly two
differences are left between the two trees: the rewritten file stores its functions in variables
(`L = t => …` instead of `function lineTotal(item)`), and it writes `100 * e` where the original has
`net * 100`. No rule covers either.

### 5.8 Taking an obfuscator's work off

The target `obfuscated@1.0.0` is the invoice code after `javascript-obfuscator` 5.12.2 with its default
options. Open it first: the word `Invoice` is there, but far from where it is used.

```powershell
build\packguard.exe clean "docs\stage1-guide\lab\targets\obfuscated@1.0.0\index.js"
```

**What you should see:** the invoice code on one line, with every string back in place and the table, the
decoder and the rotation loop gone. The names stay `_0x544f45`; the normalised view hides names anyway. The
last line says `tables 1, strings 26`.

Now scan it both ways, with all three views:

```powershell
$lab = "docs\stage1-guide\lab"
foreach ($m in "off", "only") {
  $r = build\packguard.exe --mode known -a 0.45 --clean $m "$lab\refs" "$lab\targets\obfuscated@1.0.0" 2>$null | Out-String | ConvertFrom-Json
  "{0,-5} raw {1}  normalised {2}  AST {3}  flagged {4}" -f $m, $r.score_raw, $r.score_normalized, $r.score_ast, $r.flagged
}
```

**What you should see:** with `off`, raw about 0.87, normalised about 0.77, AST about 0.69, and the copy is
**not** flagged. With `only`, raw about 0.67, normalised about 0.31, and AST exactly 0.0000. Why does the
normalised view stay at 0.31? The tool also joined statements with commas and moved `const` declarations
together, and only the AST view's standard form undoes that. Here the two layers need each other: cleaning
brings the words back, and the AST view ignores how the statements are written.
