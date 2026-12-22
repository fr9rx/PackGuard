# 9. Results today, and their limits

This chapter is the one to know by heart. It states the current numbers, exactly what they
measure, what they do not, and how to answer the questions they will raise.

## 9.1 The configuration behind the headline

| | |
|---|---|
| Build | v11: known mode with the normalised-chunk floor (`-M 256`) |
| Command | `packguard --mode known -j 3 -B <benign refs> <malware refs> <test package>...` |
| Mode settings | `-c 2 -n 1 -e 2 -x 1 -b 1 -t 0.70 -u 0.65 -s 0.50 -g 0.10 -G 0.07 -q 64 -M 256`, `-p 256` |
| Malware references | the combined v1 + v2 set, "p100": 8,440 package folders |
| Benign references | 1,949 packages from the v7 corpus |
| Test set | 1,846 malware packages in 5 categories, 600 benign packages, seed 20261114 |
| Where | the project's VPS, in a tmux session |

Sources: `experiments/v11/README.md`, `experiments/v10/README.md`,
`experiments/v8/results/results_seed1.md`.

## 9.2 The headline numbers

| Measure | Result | 95% interval |
|---|---|---|
| **Malware recall** | **97.6%** (1,802 of 1,846) | 96.8% to 98.2% |
| **Benign flagged** | **5.5%** (33 of 600) | 3.94% to 7.62% |

Per category (`experiments/v11/README.md`, "Re-scan at p100"):

| Category | Detected | Rate |
|---|---:|---:|
| `known_mal_newname` | 481 / 500 | 96.2% |
| `new_mal_encoded` | 335 / 336 | 99.7% |
| `new_mal_scripts` | 280 / 285 | 98.2% |
| `new_mal_shape` | 214 / 225 | 95.1% |
| `new_mal_stream` | 492 / 500 | 98.4% |

(The rates in the last column are the counts divided out.)

Compared with v6 on the same test and references: recall 98.0% → 97.6% (8 fewer detections), benign
flagged 11.5% → 5.5% (36 fewer false alarms).

## 9.3 What the headline measures, exactly

Say this precisely, because it is the most likely point of challenge.

- **The test malware are real packages** from DataDog's `malicious_intent` collection, not authored or
  transformed ones: the five categories come from the "real" part of the mode test sets
  (`experiments/v8/scripts/build_curve_sets.py`).
- **They are held out by name.** No test package name is in the malware or benign references; the
  build script checks it with assertions.
- **They are not held out by family or by time.** Other packages of the same campaign, under other
  names, can be references. The category names `new_*` mean "from the new-mode test set", not "from a
  family with no reference". The scan used `--mode known` for all of them.
- **The benign packages are real npm packages** from the v7 corpus, at most 128 KiB of JavaScript each,
  never used as references or for tuning.

So the honest one-line reading: **"Given its full reference sets, Stage 1 in known mode flags 97.6% of
malicious packages it has never seen by name, and 5.5% of benign packages it has never seen."**

What it does **not** say: that Stage 1 catches 97.6% of brand-new malware. For a family with no
reference, the evidence is very different (section 9.5).

## 9.4 Other current results

### Disguised known malware (T1–T4)

On the v4 benchmark (480 malware variants, 232 benign controls), v6 known mode:
T1 97.5%, T2 94.2%, T3 94.2%, T4 96.7%, benign 2.2% (`experiments/v6/README.md`).

At scale, on the T1–T4 categories of the mode test sets (530 packages per tier) with the p100 references,
before `-M 256`: T1 99.4%, T2 97.4%, T3 97.4%, T4 98.3%, 98.1% over all tiers (2,080 / 2,120)
(`experiments/v9/results/t1t4_results.md`). The T1–T4 sets were not re-scanned with `-M 256`, so the v11
effect on them is not measured.

### New campaigns

- v5 new mode at 0.50 on the v2 time-split set: 75.0% recall (375/500), 16.6% benign (77/464)
  (`experiments/v5/README.md`).
- v6 known mode on the same set: 50.0% recall (250/500), 2.4% benign (11/464) (`experiments/v6/README.md`).

Both use the v2-era references (malware published before 2026-04-01), not today's p100 set, and new mode
has not been re-measured since v5.

### Unseen families

- v1, family left out: 24% (12/50) at 0.19 (`experiments/v1/README.md`).
- v2 time split: 10–12% at 0.19, where only 9 of 300 test shapes had an older relative
  (`experiments/v2/README.md`).

These were measured at the old 0.19 threshold, without the normalised view or the veto. They are the best
evidence available for the unseen-family case and they say: Stage 1 alone does not find families it has
never seen. That is the job of new mode and of Stage 2, and of the future work in chapter 10.

## 9.5 The three regimes in one table

| Regime | Best current evidence | Recall | Benign flagged |
|---|---|---|---|
| Known family, disguised | v6 benchmark; v9 at scale | about 94–99% | 2.2% (v6, 232 controls) |
| New package name, families mostly covered | v11 p100 | 97.6% | 5.5% |
| New campaign (time split) | v5 new mode / v6 known mode | 75.0% / 50.0% | 16.6% / 2.4% |
| Family with no reference at all | v1 leave-family-out | 24% at 0.19 | 0% at 0.19 (75 benign) |

## 9.6 Speed and memory

| Run | Work | Time | Memory | Machine | Source |
|---|---|---|---|---|---|
| v1 detailed test | 195 small packages, v1 refs, raw view | 68 s total (43 s load, 25 s scan) | 1.74 GB peak | WSL, 4 threads | `README.md` |
| v6 known mode | 712 benchmark targets, 4 reference sets | 469 s (94 s of it loading), about 0.53 s per package | 2.79 GB peak | WSL, 4 cores, 5 GB | `experiments/v6/README.md` |
| v11 re-scan | the six curve sets, 2,446 packages | 2,118 s | not reported | VPS, `-j 3` | `experiments/v11/README.md` |

2,118 s for 2,446 packages works out to about 0.87 s per package on 3 threads, including the one-time
loads. All of it on CPUs, with one statically linked C binary and no GPU.

## 9.7 The remaining false alarms

From the v10 triage, the 33 benign packages still flagged at p100 after `-M 256` have these causes
(`experiments/v11/README.md`, "Conclusion"):

| Cause | Packages | What would fix it |
|---|---:|---|
| Library code copied into a malware reference | 12 | Clean the references: diff each clone against the library it copies |
| Accidental match (unrelated code at NCD 0.40 to 0.64) | 9 | A better score; k-nearest (chapter 10) |
| Shared template or generated boilerplate | 8 | More benign references of the same kind |
| Minified or bundler-generated code | 4 | More benign references; a structural view |

v10 estimated that cleaning copied libraries could remove at most 12 more, leaving at least 21 (3.5%); that
is an upper bound, not a re-scored result.

Why the copied-library case matters in practice: the affected libraries are popular (`express` and `eslint`
each have over 850 million downloads a month, `ajv` over 2 billion, according to the v10 README), so these
false alarms would be frequent in real use.

## 9.8 Limits, stated plainly

1. **Unseen families.** Known mode finds relatives of references; a family with no reference is mostly
   invisible (section 9.4).
2. **The headline test is name-held-out, not time-split.** A time-split re-measurement with today's references
   has not been done.
3. **One seed, 600 benign packages.** The intervals are wide (3.94% to 7.62%). Benign packages are capped at
   128 KiB of JavaScript; larger packages have more chunks and more chances to be flagged.
4. **Synthetic transforms.** T1–T4 come from `mangle.py`. Real obfuscators and bundlers
   (`javascript-obfuscator`, `terser`, webpack, esbuild) have not been tested.
5. **Thresholds partly chosen with test data in view.** v6 changed its selection rule after one look at the
   test; v11's floor was chosen by a fixed rule but on the test reports.
6. **New mode is keyword matching**, with no benign veto, and has not been re-measured since v5.
7. **Compromised libraries** (a small payload inside a large real library) are not in the data and would be
   diluted in the package.
8. **The 8 malware packages lost to `-M 256`** were not read; it is not known whether their short chunks held
   the malicious code.
9. **An attacker who knows the design** could pad with varied dead code (repeat collapsing removes only
   repeats) or hide malicious lines inside a copy of a popular library to win the benign veto. Neither attack
   has been tested.

## 9.9 Questions you will be asked

Short answers you can give, each with where it comes from.

**"Is 97.6% your detection rate for new malware?"**
No. It is the rate on 1,846 real malicious packages whose names were never in the references, with the full
reference sets; their families are largely covered. For a family with no reference, v1 measured 24%. That gap is
why there is a new mode, a Stage 2, and the future work.

**"Why compression and not machine learning?"**
Compression needs no training, no labelled feature set and no GPU. A new sample is added by adding a file. Every
flag points at a reference file and two distances, so it is explainable. The cost is that it recognises
relatives, not concepts.

**"Isn't NCD slow?"**
It was: 33.6 s per package by brute force in v1. The LZJD prefilter picks 256 candidates per chunk and gave the
same score on every malicious package checked, 160 times faster; the inverted index made scanning 2.7 times faster
again; and threads score whole chunks in parallel. A package takes under a second today (about 0.5 s in
v6's benchmark run on 4 threads, about 0.9 s in v11's run on 3 threads, both including loading).

**"What if the attacker renames everything?"**
The normalised view replaces names, strings and numbers with placeholders; in the lab a fully renamed file matches
its original at exactly 0. On the benchmark, renaming (T2) is caught at 94.2%.

**"What if they encode it?"**
Base64 and hex strings are decoded, nested up to two levels, and each payload is scored on its own. T4 (base64) is
caught at 96.7% on the benchmark.

**"What if they pad the file?"**
Repeated filler is removed in the normalised view (T3 94.2%). Varied, unique padding would not be removed: that is
an open robustness test.

**"Why do benign packages get flagged?"**
v10 read all of them. The largest remaining cause is real libraries copied into malicious packages, so the real
library matches its malicious clone. The plan is to clean those references.

**"How did you choose the thresholds?"**
On a separate validation set in v6, with the selection rule changed once after a look at the test (stated in the
v6 README). The planned k-nearest calibrate mode removes the human from that choice.

**"Would more data help?"**
Up to 100% of the references, yes: recall rose from 86.3% at 10% to 98.0%. Beyond, with the additional open
providers, no: recall stayed flat and false alarms rose, so those additions were removed.

**"What happens to a flagged package?"**
Stage 1 writes a JSON report with every chunk, its closest malware and benign references and its verdict. Stage 2
(a quantised ModernBERT model, outside this guide) reviews only flagged packages and clears false alarms.

**"Does it run the code?"**
Never. It reads files as bytes. That is safer and faster, and it means it cannot see run-time behaviour.

**"Why C?"**
Speed and control: one static binary with one dependency (liblzma), a thread pool, no garbage collector, and
reports byte-identical on Windows and Linux. It has been checked with AddressSanitizer, ThreadSanitizer and Valgrind
(`docs/memory-safety.md`).

## 9.10 The results in two minutes

A script to practise aloud. Every number in it is in this chapter.

> Stage 1 compares each piece of a package with known malware by asking how much better they compress
> together than apart. It does that on the raw bytes and on a normalised copy where names, strings and
> numbers are placeholders, and it decodes base64 and hex payloads first.
>
> On its own, nearest-neighbour similarity flags a lot of normal code, because malware copies normal
> code. So every piece is also compared with known benign code, and it only counts when it is clearly
> closer to the malware.
>
> With all our references, on 1,846 real malicious packages it had never seen by name, it flags 97.6%,
> and it flags 5.5% of 600 benign packages it had never seen. On disguised copies of known malware,
> renamed, padded or base64-wrapped, it stays around 94 to 97%.
>
> What it cannot do is recognise a family it has never seen: when we removed whole families from the
> references, only about a quarter were still caught. That is why there is a behavioural new-campaign
> mode, and a second stage that reviews what the first one flags.
>
> It runs on an ordinary CPU, in under a second per package, and every alarm points at the exact
> reference file it matched.

## Exercises

### 9.1 Read a full known-mode report

Run known mode on the renamed target and look at every part of the verdict:

```powershell
$lab = "docs\stage1-guide\lab"
$r = build\packguard.exe --mode known -B "$lab\benign" "$lab\refs" "$lab\targets\renamed@1.0.0" | Out-String | ConvertFrom-Json
$r | Select-Object package, score, score_raw, score_normalized, score_view, threshold, flagged, benign_vetoed | Format-List
"raw chunks:"
$r.chunks | Select-Object file, ncd, threshold, flagged, benign_ncd | Format-Table
"normalised chunks:"
$r.normalized_chunks | Select-Object file, length, ncd, threshold, flagged, benign_ncd | Format-Table
```

**What you should see:** a raw chunk at about 0.77, above the 0.70 raw threshold, so not flagged; a normalised chunk
of about 684 bytes at 0.0000, under 0.65 and far from benign code (about 0.65), so flagged. The package is flagged
through its normalised view, `score_view` is `normalized`, and `threshold` at the top is the raw one (0.70): a reminder
that `flagged` is decided per chunk, each against its own threshold.

### 9.2 Say it in one sentence

Write the one-sentence reading of the headline from section 9.3 from memory, then the one-sentence caveat. Practise
both until they come out the same way every time.
