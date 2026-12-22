# 10. Future work

This chapter covers what is planned for Stage 1 and why. **Nothing in it is built or measured
yet**, except where a section says so. The sources are `docs/stage1-improvement-plan.md` and
`specs/stage1-k-nearest.md`. The plan itself warns that its paper titles and years were written
from memory and must be checked before citing; the same applies here.

## 10.1 Ground rules for all future work

Three rules shape every item below. Be ready to state them, because they answer "why don't you
just…?" questions.

1. **Stage 1 stays compression-only.** No neural networks in Stage 1. Every new signal is a
   compressed size, a distance, a count or a fixed rule. The neural part of PackGuard is Stage 2.
2. **No tuning on the test sets.** Settings are chosen on references or on a validation split by a
   rule fixed in advance; the test sets are scored once, at the end, and the result is reported
   whatever it is (`specs/stage1-k-nearest.md`, "Rules for the whole spec").
3. **Measure first, and stop when it stops paying.** "Stage 1 has reached its practical ceiling when
   a new technique moves recall or false alarms by less than the noise of the test set on the
   time-split data, and the learning curve is flat" (improvement plan, "When to stop").

## 10.2 k nearest references, with a calibrate mode

### The problem

Today a chunk is judged by its **single** closest malware reference (chapter 2, section 2.7). One
accidental match, a shared config, helper or template, is enough to flag it. The v10 triage counted
9 accidental matches and 8 shared templates among the 69 benign false alarms at p100
(`experiments/v10/README.md`). Several close references **from different malware groups** would be
stronger evidence than one.

**Hardware picture: voting between redundant sensors.** A safety system with three sensors does not
trip on one sensor's spike; it trips when two out of three agree (triple modular redundancy). A single
noisy sensor cannot cause a trip on its own.

**Software reality.** For each chunk, let `d1 ≤ d2 ≤ …` be the lowest NCD per malware group, and `T`
the chunk's threshold. The spec lists candidate rules:

| Rule | Chunk flagged when |
|---|---|
| R1 (today) | `d1 ≤ T` |
| R2, R3, R5 | `dk ≤ T`: at least k different groups within T |
| M2, M3, M5 | `mean(d1..dk) ≤ T` |

The benign check uses the same statistic against the closest benign distance, with the fixed margins.
The package verdict is unchanged: any counted chunk flagged, or an install-script chunk under its
threshold, or the primitive rule. R1 must reproduce today's verdicts exactly.

### What already exists

The `-k` option already computes per-group minimum distances: `score_range()` keeps a `group_best`
array per worker, `drop_repeats()` keeps every group that held a copy of a merged chunk
(`extra_groups`), and `closest_groups()` in `src/main.c` picks the k best. So `d1..dk` are already
computed when `-k` is on.

### Gaps found in the code

The spec lists four:

1. **Exact-hash hits stop at one group.** `score_alone()` and `score_chunk()` return as soon as the
   exact hash matches, and `group_hit()` sets every other group to "no value". A chunk identical to one
   reference therefore has no second distance. Fix: when groups are wanted, still score the other
   candidates.
2. **The prefilter limit.** Only the 256 LZJD candidates get an NCD; groups outside them have no value.
   Acceptable for small k, but the spec asks to record how often the k-th group is missing.
3. **What a group is.** A group is the first folder below the reference directory. In the shipped v1 and
   v2 sets that is the code shape, but the combined p100 set is laid out `<package>@<version>/<file>`
   (`dataset_index.md`), so there the first folder is a package version. The spec asks to check this and,
   if needed, use the package key or regroup the folder; otherwise "k groups" would just be k versions of
   one package.
4. **Views.** `-k` covers the raw malware set. The normalised view and install-script chunks must be
   checked too.

### Calibrate mode

Who chooses k? Not a human looking at test results. A new command chooses it from the references alone:

```
packguard calibrate [-B benign_refs] [--sample n] [--seed s] [--recall-tolerance p]
                    [-o calibration.json] <malware_refs>
```

It works by **leave-one-out on the references**:

1. **Sample** (fixed seed) 2,000 malware packages and as many benign ones by default.
2. **Package held out:** for each sampled malware package, hide every version of that package name from
   the references and scan it with the rest. Record, for every candidate rule, whether it is caught: the
   **package recall** ("a new version of a known family").
3. **Group held out:** also hide the package's whole group and scan again: the **group recall** ("a family
   with no reference"). Reported only, not used to choose.
4. **Benign:** hide each sampled benign package from the benign references and scan it against the
   malware and remaining benign references: the **false-alarm rate**.
5. **Choose:** among the rules whose package recall is at least R1's minus the tolerance (default 1 point,
   fixed before the run), take the one with the fewest false alarms; ties go to the smaller k. R1 always
   qualifies, so "no gain" is a possible answer.
6. **Write `calibration.json`:** the chosen rule and k, the tolerance, seed and sample sizes, a fingerprint
   of the reference folders (so a scan can warn when they changed), every candidate's three rates with 95%
   intervals, and the run time.

One scan per hold-out with `-k 5` evaluates every candidate rule at once, so the cost does not grow with
the number of rules. `packguard scan` would read the file (for example with `-C calibration.json`) and
apply the chosen rule; without it, R1.

**Hardware picture: calibrating an instrument against reference standards.** You calibrate a meter
against known standards in the lab, not against the device you are about to test. Then you measure the
device once and report what the meter says.

**Software reality.** The references are the standards; the six test sets and the 600 benign packages are
the devices under test, scored once with the chosen `calibration.json`. Results are to be reported next to
v11 (97.6%, 5.5%) and next to calibrate's own prediction, in `experiments/v12/`, including "no gain" if that
is what happens. The spec's stated limits: leave-one-out by package is still easier than real new versions
when near-identical packages under other names stay in the references; and the benign sample comes from the
same collection process as the benign test packages.

## 10.3 A layered view pipeline

### Why

The normalised view is **lexical**: it hides names, strings and numbers, but stronger obfuscation changes
**structure**: how a construct is written, the order of statements, which helper calls which. The plan
proposes deeper views, each stripping more of what an attacker can change for free and keeping what the
attack needs to work (improvement plan, section 4):

```
file → normalise → tokens → AST → grammar rules → count models → one score in bits
```

"Every step only transforms; only the last one decides."

**The trade-off.** Deeper layers are harder to fool by rewriting (invariance) but make more programs look
alike, benign ones included (discrimination). The plan's own example: `module .exports ={I :S }` already
matches malware after token normalisation; that was the short-chunk problem of v10. So the raw and token
views stay, and the deeper layers are added next to them, not in their place.

### The AST layer

Parse JavaScript into an **abstract syntax tree** (with tree-sitter or an own parser), serialise the node
types in a fixed order, and compare the serialised trees with xz as the token view does today.

**Hardware picture: decoding instructions into micro-operations.** Two programs written with different
instruction encodings can decode to the same micro-op stream. Comparing micro-ops ignores the encoding.

**Software reality.** `a = b + 1` and `a=(b)+1` give the same tree. Formatting, redundant brackets and many
rewrites disappear; the shape of the computation stays.

### The grammar layer

Run **Re-Pair** or **byte-pair encoding (BPE)** on the serialised AST: repeatedly replace the most frequent
pair of symbols with a new symbol (a "rule"), until no pair repeats. Repeated code becomes named building
blocks.

**Hardware picture: macro-op fusion.** A CPU front end that sees `cmp` followed by `jne` often fuses them into
one operation. Re-Pair does that for whatever pairs are common in the data, recursively, building a
vocabulary of frequent constructs.

**Software reality.** A rule matches wherever the code sits in a file, so moved or split code still matches.
The rules become the vocabulary for the next layer. The plan is explicit about their role: "Rules shared with
a reference explain a hit; they do not vote on it."

### The count-model layer

Build two **context models**, one of malware and one of benign code, using **PPM** (prediction by partial
matching) or **CTW** (context-tree weighting): counts of which symbol followed which context, stored in hashed
tables. Read a file's rule sequence under both models and compute, per token:

```
score = bits under the benign model − bits under the malware model
```

Positive means "this looks more like malware than like benign code".

**Hardware picture: a branch predictor.** A branch predictor keeps saturating counters in a table indexed by a
hash of recent history and predicts the next outcome. When it is right, the cost is small; when it is wrong,
you pay a penalty. A context model does the same for symbols: it predicts the next token from the recent ones,
and the "penalty", the number of bits it costs to code the token, is the model's surprise.

**Software reality.** Two predictors, one trained on malware counts, one on benign counts. A token that the
malware predictor expects and the benign predictor does not costs fewer bits under the malware model, so the
difference is positive. Properties the plan highlights:

- **A surprise map.** The per-position difference shows **where** in a file the code looks malicious. That
  counters dilution (a small payload in a big file) and tells Stage 2 where to look.
- **Cost does not grow with the number of references.** Scoring reads two models, not thousands of reference
  chunks.
- **Adding a sample means adding its counts.** No retraining in the neural-network sense.

The idea is close to v5's "two-model likelihood ratio" sketch, compressed size under a malware dictionary
against a benign dictionary (`experiments/v5/README.md`, "Compression beyond NCD"), and to the use of
compression models for spam filtering that the plan cites (Bratko et al., 2006).

**Is this "learning"?** Honestly: the models are statistics of the references, the same way the reference set
is. There are no learned weights, no gradient descent and no hidden layers; a count table can be inspected and
explained. That keeps it inside the compression-only rule.

### Combining the channels

The grammar feeds the count model instead of judging separately, so the same evidence is not counted twice.
The final rule proposed: flag if NCD gives a known hit **or** the count-model score is above τ, with τ chosen on
the validation split for a target false-alarm rate, and report which channel fired.

## 10.4 Improving the compressor, in stages

Today: raw LZMA2 with a 64 KiB dictionary, 8 KiB chunks with 4 KiB overlap, NCD on top. The plan proposes four
stages, each answering one question, each deciding whether the next is worth doing (improvement plan, section 5,
"Compressor improvement in stages"):

| Stage | Question | Work |
|---|---|---|
| 0 | How do we judge any change? | One fixed time-split validation bench: recall at a fixed false-alarm rate, plus scan time. Test sets only at the end |
| 1 | How good is the compressor as a distance? | Is `NCD(x, x)` close to 0 on 8 KiB chunks? Is `NCD(x, y)` close to `NCD(y, x)`? How does NCD move with chunk length on unrelated code? That curve is the noise floor |
| 2 | Can LZMA be tuned? | `lc`, `lp`, `pb`, `nice_len`, preset, chunk size (4, 8, 16 KB) and overlap, together with the dictionary |
| 3 | Would another compressor be better? | xz against zstd, PPMd and brotli; possibly a fast compressor as a first pass and an accurate one second |

Stages 0–2 come first because they need little code and show how much the later stages could gain.

**Hardware picture: characterising a sensor before tuning the loop.** Before you tune a control loop, you
measure the sensor's offset, symmetry and noise floor. Only then do you know whether the problem is the
controller or the sensor.

**Software reality.** Stage 1 of this list is exactly that characterisation for NCD: zero offset
(`NCD(x, x)`), symmetry, and the length-dependent noise floor that today is handled by the fixed 256-byte
floors. Brotli is interesting for a specific reason the plan names: its built-in dictionary of web text already
covers common JavaScript boilerplate, which might reduce accidental matches on shared or generated code.

## 10.5 Other items in the plan

| Plan section | Idea | Why |
|---|---|---|
| 2 | **One mode** for known and new packages: compute every signal in one pass, decide in tiers (`known`, `new`, `clean`), apply the benign veto to the new channel too, write the tier into the report | The user cannot know in advance which mode a package needs |
| 3 | **Compare with the previous version**: score what changed between a release and the one before | Targets `mal_newver` and compromised libraries, where a small payload is diluted in a big real package; "probably the largest gain" |
| 4 | **De-obfuscation pre-pass** (constant folding, string-array unpacking, dead-code removal) and **slices** around sensitive calls | Extends the base64/hex decoding to structural obfuscation |
| 5 | Successors of LZJD and other compression distances | The prefilter and the distance may both improve |
| 6 | **Reference selection** by medoids per family, instead of static ratios; sampling the npm registry for many more benign references | Accuracy of a large set at the cost of a small one; fewer noisy references |
| 7 | **Robustness against an attacker who knows the design**: abusing the benign veto, padding beyond what repeat collapsing removes | The two open attacks from chapter 9 |
| 1 | Real obfuscators and bundlers (`javascript-obfuscator`, `terser`, webpack, esbuild) | Still open from the "measure first" list |

Cleaning the malware references of copied library code, by diffing each clone against the library it copies,
is the v10 recommendation after the short-chunk fix, and uses the same tooling as version comparison
(`experiments/v10/README.md`).

The plan's suggested order over about twelve weeks: measurement first (done), then version-diff scoring, then the
AST view and de-obfuscation, then distance and k-nearest experiments with reference selection, then robustness
tests, the single combined mode, and final numbers against GuardDog.

## 10.6 How to talk about the future at the fair

- Lead with the **problem each idea solves**, from a measured result: accidental single matches (k-nearest),
  structural obfuscation (AST and grammar), dilution and unseen families (count models and the surprise map),
  compromised libraries (version diff).
- State the **rules**: compression-only, chosen on references or validation, scored once on the test sets.
- Do not promise numbers. "We expect" is fine; a figure that has not been measured is not.
- If asked "why not a neural network in Stage 1?": Stage 2 is the neural part, and it only sees what Stage 1
  flags. Stage 1's value is being light, explainable and data-driven without training. Count models give some of
  the benefits of a learned model (a model of benign code, a per-token score) while staying inspectable.

## 10.7 Questions about the future

**"What is the next thing you will build?"**
The k-nearest decision with its calibrate mode: it targets the accidental single matches among the remaining false
alarms, and its spec is written and confirmed (`specs/stage1-k-nearest.md`). The plan's own guess for the largest
gain is version-diff scoring, which needs `compromised_lib` data first.

**"How will you know a change helped and was not tuned to your test?"**
k is chosen by `packguard calibrate` from the references alone, by a rule and a tolerance fixed before the run; the
six test sets and the 600 benign packages are scored once, and the result is reported even if it is "no gain".

**"Will you add a neural network to Stage 1?"**
No. Stage 1 stays compression-only by design; Stage 2 is the neural part. The planned count models give Stage 1 a
model of benign code and a per-token score using counts, not learned weights.

**"Why would an AST help if you already normalise?"**
The normalised view hides names and values but keeps the written form of each construct. An AST hides formatting
and many rewrites, so structurally equivalent code compares as equal. The risk is that more benign code also looks
alike, so the AST view is added next to the existing views, never instead of them.

**"Could a different compressor beat LZMA?"**
Possibly; that is stage 3 of the compressor plan (zstd, PPMd, brotli), measured on a fixed time-split bench with
recall at a fixed false-alarm rate and scan time, after the cheaper stages 1 and 2.

**"When do you stop?"**
When a new technique moves recall or false alarms by less than the test set's noise on time-split data, and the
learning curve is flat.

## 10.8 Before the fair

The guide's spec says that, when the owner decides, `09-results.md` and this chapter are refreshed with any new
results, for example the k-nearest experiment in `experiments/v12/`.

## Exercises

### 10.1 What would R2 decide?

Ask the scanner for the two closest groups of three lab targets:

```powershell
$lab = "docs\stage1-guide\lab"
foreach ($t in "copy@1.0.0", "calendar-clone@2.0.1", "unrelated@1.0.0") {
  $r = build\packguard.exe -p 0 -k 2 "$lab\refs" "$lab\targets\$t" | Out-String | ConvertFrom-Json
  "{0,-22} {1}" -f $t, (($r.chunks[0].near | ForEach-Object { "$($_.group) $($_.ncd)" }) -join ", ")
}
```

**What you should see:** `copy` with `groupA` about 0.036 and `groupB` about 0.87; `calendar-clone` with `groupB`
about 0.038 and `groupA` about 0.88; `unrelated` with both above 0.86. Now decide by hand with T = 0.70: R1 flags
`copy` and `calendar-clone`, R2 flags none of them. In the lab each "family" has only one member, so R2 cannot fire;
that is why calibrate mode measures the trade-off on real references instead of assuming R2 is better.

### 10.2 Design the calibration check

Calibrate holds out every version of a package name. Write down one way a near-identical package under another name
could still make the package-held-out recall look better than real new versions would. (The spec names this limit.)
Then say which of calibrate's three numbers is the closest to "a family with no reference".

### 10.3 Bits, by hand

A context model gives a token probability 1/8 under the benign model and 1/2 under the malware model. Coding a token
of probability p costs −log₂ p bits. Compute the per-token score `bits_benign − bits_malware`. (Answer: 3 − 1 = 2 bits,
positive, so "looks like malware".) Then explain why summing this over a whole 200 KB file could hide a 2 KB payload,
and how the surprise map avoids that.
