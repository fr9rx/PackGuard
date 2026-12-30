# 9. Results today, and their limits

This chapter is the one to know by heart. It states the current numbers, exactly what they
measure, what they do not, and how to answer the questions they will raise. State of the
project: v21, 2026-12-30. Known mode is the default and gives the same reports as in v20, so its numbers are those of v20. What is new in v21 is light mode, at the end of section 9.4.

## 9.1 The configuration behind the headline

| | |
|---|---|
| Build | v20, known mode with its defaults |
| Command | `packguard --mode known -j 3 -B <benign refs> <malware refs> <test package>...` |
| Mode settings | `-c 2 -n 1 -e 2 -x 1 -b 1 -t 0.70 -u 0.65 -s 0.50 -g 0.10 -G 0.07 -q 64 -M 256 --script-rule 1 --count-model 1 --trace 1 --script-model 1 --fixed-names 1`, `-p 256` |
| Off by default | AST view (`-a`), de-obfuscation (`--clean`), code shapes (`--grammar`), k-nearest rules (`-C`), points for telling words (`--word-points`) |
| Reported without a vote | the keyword rule, on install commands and on the files they start |
| Malware references | the combined v1 + v2 set, "p100": 8,440 package folders |
| Benign references | 1,949 packages from the v7 corpus |
| Test set | 1,846 malware packages in 5 categories, 600 benign packages |
| Where | the project's server, in a tmux session |

**How the numbers were put together.** v20 scanned all 2,446 packages in full with the scanner that ships, once. The earlier versions in the table below did it in two steps: the distances come from the full scan of v11 (repeated with identical reports by v12 and
v13), and v16, v17 and v19 ran the checks that need no references separately and combined the verdicts. To
check the combination, 79 packages in v16, 41 in v17 and 41 in v19 were scanned in full, and every report had the combined verdict.

Sources: `experiments/v20/README.md`, `experiments/v19/README.md`, `experiments/v17/README.md`, `experiments/v16/README.md`, `experiments/v11/README.md`.

## 9.2 The headline numbers

| Measure | Result | 95% interval |
|---|---|---|
| **Malware caught, all test packages** | **98.7%** (1,822 of 1,846) | 98.1% to 99.1% |
| **… those that share no name and no file with the references** | **97.1%** (643 of 662) | 95.6% to 98.2% |
| **Benign packages flagged** | **7.3%** (44 of 600) | 5.5% to 9.7% |

Learn all three together. The first alone invites the question the second one answers.

**The last row went up with v20, from 34 to 44.** Known mode no longer hides names that nobody can rename (chapter 5, section 5.22). That is the more honest view of the code, and on these sets it costs ten false alarms and catches nothing new. `--fixed-names 0` gives the old numbers. Whether to keep it that way is
your decision; section 9.10 has an answer for the fair.

**And the last row holds for small packages only.** Of 1,000 random npm packages of any size 18.8% are flagged (section 9.4).

Two things the last row does not show. The 600 benign packages hold **no install scripts**, so they cannot catch a false alarm on install commands;
that was measured separately: the model of install commands flags 2 of 333 benign packages that have one and were never counted (0.6%, `experiments/v19/README.md`).
And they are capped at 128 KiB of JavaScript.

Per category (`experiments/v20/results/tests.json`), the same as in v19:

| Category | Detected | Rate |
|---|---:|---:|
| `known_mal_newname` | 499 / 500 | 99.8% |
| `new_mal_encoded` | 335 / 336 | 99.7% |
| `new_mal_scripts` | 280 / 285 | 98.2% |
| `new_mal_shape` | 215 / 225 | 95.6% |
| `new_mal_stream` | 493 / 500 | 98.6% |

**How it got here,** always on the same packages:

| Version | Malware caught | Benign flagged | What changed |
|---|---|---|---|
| v6 (measured in v8) | 1,810 (98.0%) | 69 (11.5%) | benign veto, full references |
| v11 | 1,802 (97.6%) | 33 (5.5%) | tiny normalised chunks left out |
| v16 | 1,821 (98.6%) | 33 (5.5%) | install-script rule |
| v17 | 1,821 (98.6%) | 34 (5.7%) | count model |
| v19 | 1,822 (98.7%) | 34 (5.7%) | install tracing, count model of install commands |
| **v20, today** | **1,822 (98.7%)** | **44 (7.3%)** | names that stay visible |

The step to v19 is a single package. Say "no measurable change on these sets", not "v19 improved recall". The step to v20 is a real rise of the false alarms: 11 packages are newly flagged, 1 no longer is.

## 9.3 What the headline measures, exactly

Say this precisely, because it is the most likely point of challenge.

- **The test malware are real packages** from DataDog's `malicious_intent` collection, not authored or
  transformed ones: the five categories come from the "real" part of the mode test sets
  (`experiments/v8/scripts/build_curve_sets.py`).
- **Many of them are not strangers to the references.** 1,184 of the 1,846 share a package name or a whole file with a reference, 168 of them the
  name. The set was meant to be held out by name; the check missed a second spelling of scoped names, and it never looked at files (chapter 6, section
  6.8). That is why the 662 others are counted separately.
- **They are not held out by family or by time.** Even among the 662, another package of the same campaign can be a reference. The
  category names `new_*` mean "from the new-mode test set", not "from a family with no reference". The scan used `--mode known` for all of them.
- **The benign packages are real npm packages** from the v7 corpus, at most 128 KiB of JavaScript each,
  never used as references. They are not a perfectly fresh sample: v10 read the false alarms among them, and v11 chose `-M 256` by a
  fixed rule on the same reports. The false-alarm rate may therefore be a little optimistic.

So the honest reading in one breath: **"With its full reference sets, Stage 1 flags 98.7% of 1,846 real malicious packages, 97.1% of
the 662 among them that share no name and no file with the references, and 7.3% of 600 ordinary npm packages that are not among its references."**

What it does **not** say: that Stage 1 catches 98.7% of brand-new malware. For a family with no relative among the references, the evidence is
very different (section 9.5).

## 9.4 Other current results

### Disguised known malware (T1–T4)

On the v4 benchmark (480 malware variants, 232 benign controls), v6 known mode:
T1 97.5%, T2 94.2%, T3 94.2%, T4 96.7%, benign 2.2% (`experiments/v6/README.md`).

At scale, on the T1–T4 categories of the mode test sets (530 packages per tier) with the p100 references,
before `-M 256`: T1 99.4%, T2 97.4%, T3 97.4%, T4 98.3%, 98.1% over all tiers (2,080 / 2,120)
(`experiments/v9/results/t1t4_results.md`). These sets were not scanned again with anything newer.

### Code rewritten by real tools

200 known malware packages and 200 benign ones, rewritten and scanned as v20 ships (`experiments/v20/README.md`):

| Rewritten by | Malware caught | Benign flagged |
|---|---|---|
| nothing | 200 | 8 |
| `terser` (minifier) | 198 | 11 |
| `esbuild` (minifier) | 198 | 8 |
| `javascript-obfuscator`, default | 200 | **200** |
| `javascript-obfuscator`, high preset | 200 | **200** |

**Minifying does not hide known malware from Stage 1. Obfuscating makes harmless code look like malware.** (The 200 malware packages are references
themselves, so this measures disguise, not new malware.) Never quote the 200 of 200 malware
packages in the last two rows without the 200 of 200 benign ones next to them.

With `--clean only` the picture changes for the tool's default settings: distances alone flag 10 of 200 benign packages instead of 151 (v14, on other
packages, with the AST view on), and the count model alone 18 instead of 200. The two were measured separately, never together. After the high preset nothing is solved: the count model still flags 200 of 200.
`--clean` is off by default, so the table above is what a user gets.

### The package's own name hidden

Calibrate takes 2,000 malware references and scans each with every version of its own name removed. Known mode catches 75.1% of them by distance
(`experiments/v12/README.md`), 83.8% with the install-script rule (`experiments/v16/README.md`), 85.3% with the count model of JavaScript as well, 85.9% with v19, and
**87.7%** as it ships today (1,753 of 2,000, `experiments/v20/README.md`). This is a harder test than the headline,
because the references keep only a few packages per code shape, so the hidden package was often the only one of its kind.

The same run measures false alarms: **152 of the 1,949 harmless references** are flagged (7.8%), each compared with all the others. With v19 it was 134 (6.9%). So the visible names of v20 catch more and also flag more.

### New campaigns

- v5 new mode at 0.50 on the v2 time-split set: 75.0% recall (375/500), 16.6% benign (77/464)
  (`experiments/v5/README.md`).
- v6 known mode on the same set: 50.0% recall (250/500), 2.4% benign (11/464) (`experiments/v6/README.md`).

Both use the v2-era references (malware published before 2026-04-01), not today's p100 set. Neither has been measured again with
the install-script rule and the count model. And the 75.0% comes with a warning: new mode's rules were selected from this same v2 data, so it may be
optimistic (`experiments/v5/README.md`, "Limitations").

### Unseen families

- v1, family left out: 24% (12/50) at 0.19 (`experiments/v1/README.md`).
- v2 time split: 10–12% at 0.19, where only 9 of 300 test shapes had an older relative
  (`experiments/v2/README.md`).
- v15, count model alone, on malware newer than anything counted: 19.9% (277 of 1,395), with 2 of 364 benign packages flagged
  (`experiments/v15/README.md`).

The first two were measured at the old 0.19 threshold, without the normalised view or the veto. Together they say: Stage 1 finds only a part of the
families it has never seen.

### 87,907 packages from the live registry

The Stage 2 team ran both stages on 87,907 npm packages drawn at random from the list of all names
(`stage 2 LLM Model/STAGE2_V8_TO_V8_2_EVOLUTION.md`, section 5):

| | Flagged |
|---|---|
| Stage 1 alone | 9,401 (10.69%) |
| Stage 1 and then Stage 2 (v8.2) | 450 (0.51%) |

**Read the small print.** Stage 1 was an earlier version ("v6") with cheaper settings (`-p 32 -q 16`), and nobody checked the 9,401 one by one, so some of
them may be real malware.

### 1,000 random packages, today's version

v20 was run on 1,000 names drawn at random from all of npm, of any size (`experiments/v20/README.md`):

| Unpacked size | Flagged |
|---|---|
| up to 128 KiB | 70 of 678 (10.3%; 8.3–12.8%) |
| 128 KiB to 1 MB | 52 of 185 (28.1%; 22.1–35.0%) |
| over 1 MB | 66 of 137 (48.2%; 40.0–56.5%) |
| **all** | **188 of 1,000 (18.8%; 16.5–21.3%)** |

**This is the honest answer to "how many false alarms on real npm?": almost one in five, before Stage 2.** The 7.3% above holds only for small packages like the 600 test packages, which have at most 128 KiB of JavaScript. A large package has many chunks, and one that comes close is enough. On the 960 of up to 10 MB v19 flags just as many (170 instead of 168), so this is not the price of v20. On the 40 largest v19 was not run. Nobody
checked the 188 one by one, and Stage 2 has not seen them.

### Light mode, without references (v21)

Two small files in place of the references (chapter 10, section 10.3), at its usual limit. All packages are of any size, and none was counted (`experiments/v21/README.md`):

| Set | Malware caught | Harmless flagged |
|---|---|---|
| **Locked test**, opened once at the end | **538 of 668 (80.5%; 77.4–83.4%)** | **86 of 3,000 (2.9%; 2.3–3.5%)** |
| Newest malware, reported mid-October to December 2026 | 244 of 338 (72.2%; 67.2–76.7%) | - |
| Check set, on which the limits were chosen | 532 of 596 (89.3%) | 60 of 3,000 (2.0%) |

The goal was 95% at no more than 2%, so **both halves are missed**, and light mode is an option, not the default. The check set looks best because the limits were chosen on it. The locked test and the check set were judged with a malware file that knows none of the packages
that were added late; the newest malware with the file that ships.

**Do not compare this with the 98.7%.** Those test packages were collected together with the references, and many are relatives of them. Light mode was tested on malware that is newer than what it was made from.

These are the numbers of the 175 rules. With the 47 rules of v22 the check set gives 88.3% and the newest malware 70.1%, at the same 2% (chapter 8, section 8.22). There is no locked test for them yet.

### Both stages on every package (v22)

Since 2026-12-30 the app gives every package to both stages. Light mode with the 47 rules and Stage 2 v8.2 (`experiments/v22/README.md`):

| | Both flag it: malicious | One does: flagged | Neither: harmless |
|---|---|---|---|
| Newest malware, 338 packages | 45% | 31% | **24%** |
| Check malware, 596 packages | 81% | 10% | 9% |
| Random npm packages, 1,583 | 0.4% | 2.8% | 96.8% |

**How to say it:** "Malicious" is rare on harmless packages, 4 of 1,000, but real malware is rarer still on npm, so it is a reason to stop and look, not a proof. "Flagged" deserves a look, because a third of the newest malware ends there. "Harmless" means that neither stage found anything, not that there is nothing.

## 9.5 The regimes in one table

| Regime | Best current evidence | Recall | Benign flagged |
|---|---|---|---|
| Known family, disguised | v6 benchmark; v9 at scale | about 94–99% | 2.2% (v6, 232 controls) |
| Today's malware collection, all references | v20, all 1,846 | 98.7% | 7.3% |
| The same, nothing shared with the references | v20, 662 packages | 97.1% | 7.3% |
| Own name hidden from the references | v20, calibrate sample | 87.7% | 7.8% (1,949 references) |
| Random packages from npm, any size | v20, 1,000 packages | – | **18.8%** |
| Light mode, locked test | v21, 668 packages | 80.5% | 2.9% of random npm packages |
| Light mode, malware newer than everything counted | v21, 338 packages | 72.2% | 2.8% of the same random npm packages, with the file that ships |
| New campaign (time split) | v5 new mode (rules selected on this data) / v6 known mode | 75.0% / 50.0% | 16.6% / 2.4% |
| Family with no reference at all | v1 leave-family-out | 24% at 0.19 | 0% at 0.19 (75 benign) |

Read it from top to bottom: the less the references know, the less Stage 1 finds. That is what a nearest-neighbour detector does.

## 9.6 Speed and memory

| Run | Work | Time | Memory | Machine | Source |
|---|---|---|---|---|---|
| v1 detailed test | 195 small packages, v1 refs, raw view | 68 s total (43 s load, 25 s scan) | 1.74 GB peak | WSL, 4 threads | `README.md` |
| v6 known mode | 712 benchmark targets, 4 reference sets | 469 s (94 s of it loading) | 2.79 GB peak | WSL, 4 cores, 5 GB | `experiments/v6/README.md` |
| v12 | the six test sets, 2,446 packages | 1,769 s, about 0.72 s per package | not reported | server, 3 threads | `experiments/v12/README.md` |
| v13, AST view off | loading p100 | 84 s | 1,561 MiB peak | server, 3 threads | `experiments/v13/README.md` |
| App, full references | loading | 71 s | 1,403 MiB | laptop, i3-1315U | `docs/packguard-app.md` |
| App, half references | loading | 28 to 34 s | 556 MiB | laptop, i3-1315U | `docs/packguard-app.md` |
| App, half references | the 144 packages npm itself installs, second run | 272 s, about 1.9 s per package | | laptop, i3-1315U | `docs/packguard-app.md` |
| Light mode | one small package, start to end | about 0.2 s | 162 MiB | laptop, i3-1315U | `experiments/v21/README.md` |
| Count model alone | 600 benign packages | about 2 ms more per package | | server, 1 thread | `experiments/v17/README.md` |

All of it on CPUs, with one statically linked C program and no GPU. `packguard.exe` has 2,335 KB (`experiments/v20/README.md`), and about 1.5 MB of that
are the four built-in count tables. With v19 it was 1,388 KB; the tables for visible names take the most room.

Install tracing and the model of install commands (v19) cost about 2 ms more on packages that start a file, less than two runs of the same scan differ (`experiments/v19/README.md`). The visible names of v20 cost no time that could be measured (143 ms per package against 151 ms for v19, `experiments/v20/README.md`).

**Loading is the slow part.** For a single package a user waits over a minute for the full references and a second or two for the scan. The app loads
them once and keeps the scanner running (`--jobs`). Light mode has no references and removes the wait (chapter 10, section 10.3).

## 9.7 The remaining false alarms

### On ordinary packages

44 of 600. 32 of them are known since v11 and were read one by one in the v10 triage (`experiments/v11/README.md`, "Conclusion"; the 33rd, the accidental match `@hey-api/openapi-ts`, is no longer flagged):

| Cause | Packages | What would fix it |
|---|---:|---|
| Library code copied into a malware reference | 12 | Clean the references: diff each clone against the library it copies |
| Accidental match (unrelated code at NCD 0.40 to 0.64) | 8 | A better score. Asking for several close references was tried in v12 and cost too much recall |
| Shared template or generated boilerplate | 8 | More benign references of the same kind |
| Minified or bundler-generated code | 4 | More benign references |

Another is `rrule@2.8.1`, flagged by the count model for a file of translations, one long table. Stage 2 clears it. The other 11 came with v20 and are flagged by distance, among them `mozjpeg`, `ansi-art` and `prettier-diff`. **Nobody has read those yet**, so do not name a cause for them.

v10 estimated that cleaning copied libraries could remove at most 12, leaving at least 21 (3.5%); that
is an upper bound, not a re-scored result. It matters in practice because the affected libraries are popular (`express` and `eslint`
each have over 850 million downloads a month, `ajv` over 2 billion, according to the v10 README).

**Know this one before a live demo: `debug@4.4.3`.** It is a harmless library that sits in most projects, and **both stages call it malicious**. The malware references
hold `debug-glitz`, a copy of `debug` with a harmful addition, and the real `debug` is not among the benign references. So the untouched files match at a distance
of 0.0, the benign check has nothing to compare with, and Stage 2 gives it 92.5% (`docs/packguard-app.md`). If a visitor asks you to scan their project, this will probably come
up. Adding the originals of copied packages to the benign references would fix it.

### On obfuscated packages

This is the biggest open weakness: **all 200 of 200 harmless packages rewritten by `javascript-obfuscator` are flagged**, and Stage 2 called all 24 of the 24 it
was asked about malicious.

Why: 713 of the 8,440 malware references hold that tool's output, and none of the benign references does. So the distances match the tool's
own code, the benign check has nothing to cancel it with, and the count model has learned that such code occurs only on the malware side. In hardware
terms, the detector has locked on to the test fixture.

How often it hurts is unknown: none of the 600 benign test packages and none of the 1,949 benign references is obfuscated this way. That suggests that it is
rare among ordinary packages, but nobody has counted it on npm.

Three ways out, in the order of what is known: `--clean only` (built and measured, off by default, leaves 18 of 200 flagged by the count model for the tool's default settings), teaching the cleaner the high preset
(not built), and putting obfuscated benign code among the references (not tried).

## 9.8 The 24 packages still missed

Before v19 it was 25, and 24 of those have an install script in which the keyword rule sees none of its combinations (`experiments/v16/README.md`). They hold no JavaScript or at most 702 bytes of
it (`experiments/v13/README.md`), so neither the distances nor the count model of JavaScript have much to work with. v19 was built for exactly this kind, and it caught **one** of them. The others have not
been looked at one by one, on purpose: whoever designs a feature from the misses of a test set no longer has a test set.

## 9.9 Limits, stated plainly

1. **Unseen families.** Most of Stage 1 finds relatives of references. The two checks that need none, the count models of JavaScript and of install commands, cover a part.
2. **The test sets overlap with the references** (section 9.3), and they are not a time split. A time-split measurement of the whole of today's Stage 1
   has not been done.
3. **The test sets are nearly full.** With 24 misses left, they cannot show much improvement any more. v13, v17 and v18 gained nothing there and v19 one package, partly for this reason.
4. **The 600 benign packages are small.** They are capped at 128 KiB of JavaScript, and none has an install script. On 1,000 random npm packages of any size
   18.8% are flagged, and about every second one over 1 MB (section 9.4). The interval of the 600 is wide too (5.5% to 9.7%, one seed).
5. **Obfuscated harmless code is flagged** (section 9.7).
6. **Thresholds partly chosen with test data in view.** v6 changed its selection rule after one look at the
   test; v11's floor was chosen by a fixed rule but on the test reports. Since v12 settings come from the references alone, but what is on by
   default was decided after the test results were known, except in v19 and v20, where that rule was fixed beforehand (chapter 6, section 6.6).
7. **New mode is keyword matching**, with no benign veto, and has not been measured again since v5.
8. **Compromised libraries** (a small payload inside a large real library) are not in the data and would be
   diluted in the package.
9. **Bundles** (many modules in one file, webpack) have not been tested.
10. **An attacker who knows the design** could pad with varied dead code (repeat collapsing removes only
    repeats), hide malicious lines inside a copy of a popular library to win the benign veto, or write code in shapes
    the benign counts like. None of these attacks has been tested.
11. **"Download and run" in an install script.** The model of install commands does not recognise `curl … | sh`; the keyword rule does, but only reports it since v19
    (chapter 5, section 5.21). A known script of that kind is still caught by its distance. This is open and your decision (chapter 10, section 10.6).
12. **JavaScript that an install script starts** is compared and counted, also under another name. But the keyword rule on it failed its test, so new malware that moves its
    command into a `.js` file still has to look like known malware to be found.
13. **No comparison with another tool.** GuardDog on the same packages is planned and not done.
14. **More false alarms since v20.** The views show names that nobody can rename, but the limits for distances still come from v6, when those names were hidden. They were not chosen again. On 960 random npm packages there was no rise (168 against 170), so how large it is depends on the packages.

## 9.10 Questions you will be asked

Short answers you can give, each with where it comes from.

**"Is 98.7% your detection rate for new malware?"**
No. It is the rate on 1,846 real malicious packages, many of which have relatives in our references. For the 662 that share no name and no file with them
it is 97.1%. If I hide a package's own name from the references, it is 87.7%, and for whole families we have never seen it was 24% in our first
experiment. That gap is why there is a second mode and a second stage.

**"So your test data leaked into your references?"**
Partly, and we found it ourselves. The build script compared names, but the same package is spelled in two ways in two sources, and campaigns
reuse whole files under new names. We kept the number and added a second one for the packages that share nothing.

**"Why compression and not machine learning?"**
Compression needs no training and no GPU. A new sample is added by adding a file. A distance points at a reference file, so a person can
check it. The cost is that it recognises relatives, not concepts.

**"Your count model learns from data. Isn't that machine learning?"**
It is statistics, in the way a compressor uses statistics. It counts how often one piece of code follows another and adds up bits. There are no weights,
nothing is adjusted step by step, and I can recompute every number by counting again.

**"Isn't NCD slow?"**
It was: 33.6 s per package by brute force in v1. The LZJD prefilter picks 256 candidates per chunk and gave the
same score on every malicious package checked, 160 times faster; the inverted index made scanning 2.7 times faster
again on v1's test (2.3 times on v2's); and threads score whole chunks in parallel. Today a package takes 0.7 s on average on our server and about 2 s on a laptop. What is slow is
loading the references, over a minute.

**"What if the attacker renames everything?"**
The normalised view replaces the names, strings and numbers an author can choose with placeholders; in the lab a fully renamed file matches
its original at exactly 0. On the benchmark, renaming (T2) is caught at 94.2%, measured with v6. What stays visible since v20 are names such as `execSync`, and whoever renames those has a program that no longer runs.

**"Your last version has more false alarms. Why did you keep it?"**
Because the old view was wrong: it hid `os.hostname()` as if an attacker could rename it. I fixed the rule for keeping the change before I saw a number: at most 19 more false alarms on 1,949 harmless packages. It cost 18, and it caught 36 more of 2,000 malware packages. On my test sets it cost ten and caught none, and I say that too. On 960 random npm packages it cost nothing: 168 flagged instead of 170.
The next step is to choose the distance limits again for the new text, on the references and not on the test sets.

**"What if they encode it?"**
Base64 and hex strings are decoded, nested up to two levels, and each payload is scored on its own. T4 (base64) is
caught at 96.7% on the benchmark.

**"What if they pad the file?"**
Repeated filler is removed in the normalised view (T3 94.2%). Varied, unique padding would not be removed: that is
an open robustness test.

**"What if they use an obfuscator?"**
Then it is flagged, but for the wrong reason: harmless code from the same tool is flagged too. We measured both sides, 200 of 200 each. Our
de-obfuscator takes the work of the tool's default settings off, and then a match names the real malware. It is an option, not the default, and the tool's strongest
preset is not solved.

**"Why do benign packages get flagged?"**
v10 read all of them. The largest remaining cause is real libraries copied into malicious packages, so the real
library matches its malicious clone. The plan is to clean those references.

**"How did you choose the thresholds?"**
On a separate validation set in v6, with the selection rule changed once after a look at the test (stated in the
v6 README). Since v12, settings are chosen from the references alone. Which features are on by default was my decision after seeing the results, except in v19 and v20: there I had written down beforehand which result switches a part on.

**"Which of your ideas did not work?"**
Of the nine versions after v11, only one raised recall on the test sets by more than a single package. The keyword rule on files that an install script starts flagged three times as many
harmless packages as I had allowed, so it has no vote. Asking for several close references lost more than it saved. The syntax-tree view was good on minified code, but the
other views had already caught it. The grammar looked better, 37 against 16, but the interval contained zero, so it is off. The points for telling words caught 13 packages that everything else misses, and I had asked for 20. For those five the
rule that decides was written down before the run, and I can show it to you.

**"What if the attacker renames the script to `build.dat`, or hides the command in a shell file?"**
Since v19 the scanner follows what an install script starts, whatever the file is called, and judges shell files and `npm run` scripts as install commands. It only reads text and runs
nothing. A file that is downloaded during the install is out of reach, and the report says so.

**"Does it catch `curl … | sh`?"**
As a copy of a known script, yes, by distance. As a new one, no: the keyword rule sees it and says so in the report, but its vote went to a count model that catches more malware with
fewer false alarms and has this one gap. I found the gap after the test and wrote it down instead of repairing the model until the test looked good.

**"Would more data help?"**
Up to 100% of the references, yes: recall rose from 86.3% at 10% to 98.0%. Beyond, with the additional open
providers, no: recall stayed flat and false alarms rose, so those additions were removed.

**"What happens to a flagged package?"**
Stage 1 writes a JSON report with every chunk, its closest malware and benign references and its verdict. Stage 2
(small language models, outside this guide) reads every package in the app, flagged or not. When both flag it, it is malicious; when only one does, it is shown as flagged, with which one; when neither does, harmless.
On 87,907 live packages Stage 2 disagreed with 95% of what an earlier Stage 1 had flagged.

**"Does it run the code?"**
Never. It reads files as bytes. Even the de-obfuscator recognises patterns and does their arithmetic itself. That is safer and faster, and it means it cannot see
run-time behaviour.

**"Why C?"**
Speed and control: one static binary with one dependency (liblzma), a thread pool, no garbage collector, and
reports byte-identical on Windows and Linux. It has been checked with AddressSanitizer, ThreadSanitizer and, for the earlier versions, Valgrind
(`docs/memory-safety.md`).

**"How many false alarms on real npm?"**
Almost one package in five before the second stage: 188 of 1,000 drawn at random. For small packages it is one in ten, for those over 1 MB every second one, because a large package has many pieces and one that comes close is enough.
An older version was run on 87,907 packages, and there the second stage cleared 95% of what the first had flagged.

**"What is its weakest point?"**
Pick one and say it calmly: large harmless packages, harmless obfuscated code, or families without a relative. All three are measured, and you know the numbers.

## 9.11 The results in two minutes

A script to practise aloud. Every number in it is in this chapter.

> Stage 1 compares each piece of a package with known malware by asking how much better they compress
> together than apart. It does that on the raw bytes and on a normalised copy where every name, string and
> number that an attacker can change for free is a placeholder, and it decodes base64 and hex payloads first.
>
> On its own, similarity flags a lot of normal code, because malware copies normal
> code. So every piece of JavaScript is also compared with known benign code, and it only counts when it is clearly
> closer to the malware. Two more checks need no similar sample: pairs of count tables that say whether JavaScript, or
> a command that npm runs at install, looks more like malware or like harmless code.
>
> On 1,846 real malicious packages it flags 98.7%. Many of those have relatives in our references, so we also count the 662
> that share no name and no file with them: 97.1%. Of 600 small ordinary packages it flags 7.3%, of 1,000 random ones of any size 18.8%, and a second stage reviews those.
>
> It has three weak points. Large packages are flagged too often. It finds relatives of what it knows, so a completely new family is often missed. And harmless code that
> went through an obfuscator looks like malware to it: we tested 200 such packages, and it flagged all of them. We built a de-obfuscator. With it,
> each of our checks flags fewer than one in ten of them at the tool's default settings, but it is not on by default.
>
> It runs on an ordinary CPU, in a second or two per package once its references are loaded. Of our last nine versions only one
> raised the detection rate on the test sets by more than a single package, and I can show you why the others did not.

## Exercises

### 9.1 Read a full known-mode report

Run known mode on the renamed target and look at every part of the verdict:

```powershell
$lab = "docs\stage1-guide\lab"
$r = build\packguard.exe --mode known -B "$lab\benign" "$lab\refs" "$lab\targets\renamed@1.0.0" 2>$null | Out-String | ConvertFrom-Json
$r | Select-Object package, score, score_raw, score_normalized, score_view, threshold, flagged, benign_vetoed, primitive_flagged, count_score, count_threshold, count_flagged | Format-List
"raw chunks:"
$r.chunks | Select-Object file, ncd, threshold, flagged, benign_ncd | Format-Table
"normalised chunks:"
$r.normalized_chunks | Select-Object file, length, ncd, threshold, flagged, benign_ncd | Format-Table
```

**What you should see:** a raw chunk at about 0.77, above the 0.70 raw threshold, so not flagged; a normalised chunk
of 684 bytes at 0.0000, under 0.65 and far from benign code (about 0.65), so flagged. The package is flagged
through its normalised view, `score_view` is `normalized`, and `threshold` at the top is the raw one (0.70): a reminder
that `flagged` is decided per chunk, each against its own threshold.

The other checks stay quiet: `primitive_flagged` is `False` and `script_model` has no score, because there is no install script, and `count_score` is about −0.11, far below 0.6866.
The invoice code is harmless, and the count model sees that. The distance flags it only because the lab *declares* it to be malware. That is the difference between
the two questions of chapter 2.

### 9.2 Say it in one sentence

Write the one-sentence reading of the headline from section 9.3 from memory, then the one-sentence caveat. Practise
both until they come out the same way every time.

### 9.3 Which check fired?

```powershell
$lab = "docs\stage1-guide\lab"
foreach ($d in Get-ChildItem "$lab\targets" -Directory) {
  $r = build\packguard.exe --mode known -B "$lab\benign" "$lab\refs" $d.FullName 2>$null | Out-String | ConvertFrom-Json
  $by = @()
  if ($r.chunks | Where-Object flagged) { $by += "raw or script distance" }
  if ($r.normalized_chunks | Where-Object flagged) { $by += "normalised distance" }
  if ($r.script_model.flagged) { $by += "model of install commands" }
  if ($r.count_flagged) { $by += "count model" }
  "{0,-22} flagged {1,-6} {2}" -f $d.Name, $r.flagged, ($by -join ", ")
}
```

**What you should see:** `copy` by both distances, `renamed` and `padded` by the normalised one only, `restructured` by its distances, `withscript` by
the distance of its install script (the model gives its harmless `echo` line −0.71), and `obfuscated` by the **count model** alone. The other five are not flagged. Explain each line in one sentence without looking anything up. If you can do that,
you know Stage 1.
