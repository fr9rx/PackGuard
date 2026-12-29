# 10. What comes next

Every feature that was planned for Stage 1 is built and measured (chapter 8). The older version of this chapter described five of them as future
work: k-nearest references, the AST view, de-obfuscation, the count model and the grammar. Where they are explained now:

| Was planned | Is now | Result |
|---|---|---|
| k nearest references with calibrate mode | chapter 5, section 5.18 | no gain, calibrate chose the single nearest |
| AST view | section 5.13 | off by default |
| De-obfuscation | section 5.14 | off by default; undoes the obfuscator's default settings, not its high preset |
| Install-script rule in known mode | section 5.15 | **on, recall 97.6% → 98.6%** |
| Count model | section 5.16 | on by default, no gain on the test sets |
| Grammar | section 5.17 | gain not proven, off by default |
| Install scripts, traced and counted (v19) | sections 5.20 and 5.21 | **both on**; the keyword rule on started files failed and has no vote |
| Names that stay visible (v20) | section 5.22 | **on**; 36 more of 2,000 malware packages caught, 18 more of 1,949 harmless ones flagged |
| Points for telling words (v20) | section 5.23 | failed its limit, off by default |

This chapter covers what is open. Sections 10.2 to 10.4 are **your own next plans** as of 2026-12-25: one mode instead of two, a light mode, and one big
file that makes every scan the best version. **None of the three is built or measured.** At the fair, call them plans.

## 10.1 Ground rules for all future work

Three rules shape every item below. Be ready to state them, because they answer "why don't you
just…?" questions.

1. **Stage 1 stays compression-only.** No neural networks in Stage 1. Every signal is a
   compressed size, a distance, a count or a fixed rule. The neural part of PackGuard is Stage 2.
2. **No tuning on the test sets.** Settings are chosen on references or on a validation split by a
   rule fixed in advance; the test sets are scored once, at the end, and the result is reported
   whatever it is. Write down the rule for "on by default" beforehand too: v19 and v20 did, v16 and v17 did not (chapter 6,
   section 6.6).
3. **Measure first, and stop when it stops paying.** "Stage 1 has reached its practical ceiling when
   a new technique moves recall or false alarms by less than the noise of the test set on the
   time-split data, and the learning curve is flat" (improvement plan, "When to stop"). v12 to v19 suggest that this point is close on the
   current test sets. That is one more reason to work on use and speed now, not on more detectors.

## 10.2 One mode for known and new packages

### The problem

A user must choose `--mode known` or `--mode new`, and cannot know which one a package needs. Nobody knows in advance whether malware is a
relative of something old.

### The idea

Compute every signal in one pass and let the report say what kind of evidence it has (improvement plan, section 2):

| Verdict | When |
|---|---|
| `known` | a chunk is close to known malware and passes the benign check: 0.70 raw, 0.65 normalised, 0.50 install scripts |
| `new` | not a known hit, but raw NCD at or below 0.50, or the behaviour rule fires |
| `clean` | neither |

The plan is older than v16, v17 and v19. The two count models are part of known mode today, but they need no relative among the
references, so by their nature they belong under `new`. Where they go is one of the things to decide.

**Hardware picture: auto-ranging.** An old multimeter has a dial for the range, and with the wrong range you read nonsense. A modern one tries
the ranges itself and shows the reading together with the range it used.

**Software reality.** Known mode has grown towards this already. Compare what each mode has today:

| Signal | `known` | `new` |
|---|---|---|
| Raw distance | 0.70, with benign veto | 0.50, no veto |
| Normalised distance, payload files | yes | no |
| Install-script distance | 0.50 | 0.50 |
| Behaviour rule in install scripts | reported; its vote went to a count model in v19 | yes |
| **Behaviour rule in JavaScript** | **no** (reported for started files) | **yes** |
| Count models of JavaScript and of install commands | yes, since v17 and v19 | no |
| Install tracing | yes, since v19 | no |

So the merge comes down to two questions:

1. **What to do with the behaviour rule in JavaScript?** It is what lets new mode catch code that nothing resembles. It is also keyword matching. v19 measured it on files that an
   install script starts, and it flagged 99 of 591 harmless packages. In v5 new mode
   flagged 10.8% of the benign packages at a distance threshold of 0.19 and 16.6% at 0.50, and at 0.19 this rule alone accounted for 49 of the 50.
2. **What to do with new mode's raw distance?** It has no benign check, so it flags copied libraries, such as the lab's `calendar-clone`. The step from 0.19 to 0.50 brought
   27 more false alarms. The plan's answer is to apply the benign check to this distance too.

### What has to be measured

- New mode as it is, on today's test sets. Its last measurement is v5.
- The union of both modes. Recall can only go up and so can the false alarms. Exercise 10.1 shows it on the lab.
- Ways to hold the false alarms down: a benign check for the behaviour rule too, or a `new` verdict that never blocks by itself and only sends the package to Stage 2.
- A pass rule written down first, for example how many more of the packages missed in calibrate's sample must be caught (498 before v16, 325 with the
  install-script rule), at how many more flagged benign packages.

## 10.3 Light mode

### The problem

Full references cost 71 s of loading and 1.4 GB of memory on a laptop (chapter 9, section 9.6), and they put live malware on the user's disk, even if encrypted. That is a lot to
ask from somebody who wants to check one package.

### The idea

Ship the **statistics** of the malware, not the malware:

| Mode | Needs | Gives |
|---|---|---|
| **Light** (default, if it proves good enough) | one model file | the count model's score, and the rules that need no references |
| **Full** | the model file and the references | also the distances, which name the known malware a chunk copies |

**Hardware picture: a codebook instead of a recording library.** A speech codec does not carry recordings of every voice. It carries a small table that
describes what speech looks like. It can no longer say *whose* voice it is.

**Software reality.** The parts exist. The count models, the grammar, install tracing, the install-script rule and the points for telling words are inside `packguard` and never look at a reference. Their tables take
about 1.5 MB, more than half of it the ones of v20 with visible names.

### What is known about it, honestly

Up to v19 the parts were far from good enough alone. With visible names (v20) that has changed (`experiments/v20/README.md`):

| Caught | All 1,846 malware test packages | The 662 that share nothing with the references | Harmless flagged, of 600 |
|---|---|---|---|
| Everything together (today's full mode, v20) | 1,822 (98.7%) | 643 (97.1%) | 44 (7.3%) |
| Count model alone, single tokens (v17) | 160 (8.7%) | 14 (2.1%) | 2 |
| Count model alone, code shapes (v18) | 295 (16.0%) | 56 (8.5%) | 4 |
| **Count model alone, visible names (v20)** | **708 (38.4%)** | **335 (50.6%)** | 3 |
| … and the model of install commands | 836 (45.3%) | 443 (66.9%) | 3 |
| … and the points for telling words | 1,128 (61.1%) | 496 (**74.9%**) | **4 (0.7%)** |

Three quarters of the 662, without a single sample on the user's computer and with a tenth of the false alarms. That is the best argument for this plan so far. **It is a side result, though:** nobody set a limit for it beforehand, and it was read off the test sets. Before you promise anything, it needs a test with malware that is newer than
everything counted, and a rule written down first.

**The 4 of 600 look better than they are.** Those packages hold no install scripts, so the model of install commands cannot raise a false alarm there, and at most 128 KiB of JavaScript. On harmless packages that start a file at install, the points alone flag 26 of 591 (4.4%).

**For malware, quote the column of the 662.** The built-in counts were made from all references, so for the other 1,184 packages the model may have counted the very same files. In v18's
time check, which used newer malware that shares nothing with what was counted, code shapes caught 698 of 1,395 (50.0%) and flagged 7 of 364 benign packages, and single tokens 277
(19.9%) and 2. So the answer depends strongly on which malware you ask about.

With visible names that time check has not been repeated yet. It is the obvious next step. After that the hope rests on
**better data**. That data set has a confirmed spec (`specs/light-mode-data.md`, not started): about 10,000 different real malware packages, the same amount of real benign
code, labels checked by reading 2,000 packages, and a test part that shares no name and no file with the rest. Whether more and cleaner data lifts these numbers to something
useful is an open question. The learning curve of v8 and v9 is a warning: more data helped the distances only up to a point.

**There is already a middle way.** The app offers half of the references: 28 to 34 s of loading and 556 MiB. In v8, half of the references gave 94.7% recall where all gave 98.0%.

Three design points from the improvement plan ("Light and full mode"):

- **Updates.** New samples only add to the counts. The grammar stays frozen between releases, because new rules would give every block a new meaning and make the old counts useless.
- **Size** is a choice. The tables do not have to grow with the amount of code that was read.
- **Test.** Build the file without any test package, by publish date, and compare references only, model only, and both on the same packages.

## 10.4 One big file, so that every scan is the best version

This is your third plan: one file to hand to the scanner, and nothing to set up or choose. What exactly goes into it is still to be decided. What the project
already knows about it:

- **Reading many files from one is solved.** Since the app was built, the scanner reads references straight from encrypted zips in memory (`--ref-zip`, `--benign-zip`), with the
  same reports as from folders (chapter 4).
- **Loading time is mostly repeated work.** At every start the scanner reads the references, splits and normalises them, compresses every chunk alone for C(x), and builds the
  digests and the index (chapter 3, section 3.3). The result is the same every time. A file that stores these results would let the scanner load them instead of computing them. How much
  time that saves is not measured. v14 names the same idea for cleaned references.
- **One file must say what it is.** Version, date, which references, which settings, and a checksum. `calibration.json` already carries a fingerprint of the references, so that a
  mismatch gives a warning.
- **It is large.** GitHub refuses files over 100 MB, so it belongs in a release, as the Stage 2 model does.
- **It still holds malware.** Encrypted at rest, never unpacked to disk, as today.

**Hardware picture: a precomputed boot image.** A system that builds its tables at every power-up boots slowly. One that maps a prepared image starts at once, and a checksum protects it from
loading a wrong one.

The three plans fit together in this order: **one mode** first, because it decides which signals exist. Then the **light mode**, because it decides what works without
references. Then **the file**, which packs the result.

## 10.5 Improving the compressor, in stages

Today: raw LZMA2 with a 64 KiB dictionary, 8 KiB chunks with 4 KiB overlap, NCD on top. The plan proposes four
stages, each answering one question, each deciding whether the next is worth doing (improvement plan, section 5,
"Compressor improvement in stages"). None has been started:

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

## 10.6 Other open items

| Idea | Why |
|---|---|
| **Close the "download and run" gap of v19** (your decision) | The model of install commands misses `curl … \| sh`, which the keyword rule catches. Letting **either** of the two flag catches 190 instead of 185 of 207 missed malware packages, but flags 22 instead of 7 of 1,302 harmless ones. Counting malware scripts **whole** gave 193 of 207 and 8 of 1,302 in v15, as a side result. That is the more promising way, and it needs a new version with its own limits |
| **Measure tracing on real malware that starts a `.js` file** | 87 such packages could not be measured, because the stored copies lack the command. Fetching their archives needs your yes |
| **The false alarms of visible names** (your decision) | v20 flags 18 more of 1,949 harmless references than v19 and 10 more of the 600 test packages. The limits for distances were chosen in v6 for hidden names. Choosing them again **on the references** is the first thing to try; the two known gaps of the normalised view (chapter 5, section 5.22) are the second. Both need a new version with its own limits |
| **Grammar rules for visible names** | The rules of v18 were found in text with hidden names, so `--grammar 1` still uses the old tables. Rules found in the new text could name real calls such as `.exec ("CMD"` |
| **False alarms from shell files** | 12 of 49 harmless packages whose install script starts a shell file are flagged (v19) |
| **Teach the cleaner the obfuscator's high preset** (code against debuggers and console output, fake branches) | After it, the distances still flag 41 of 100 harmless packages (v14) and the count model 200 of 200 (v17), even with `--clean only` |
| **Obfuscated benign code among the references and the counts** | The other way to stop "obfuscated" from meaning "malware". Suggested by v13, never tried |
| **Read the 25 missed packages**, then look at their install scripts | Nearly all remaining misses on the test sets are there (chapter 9, section 9.8) |
| **Compare with the previous version**: score what changed between a release and the one before | Targets new versions and compromised libraries, where a small payload is diluted in a big real package; the plan calls it "probably the largest gain". Needs `compromised_lib` data |
| **Clean the malware references of copied library code**, or add the originals to the benign references | 12 of the 44 remaining false alarms, and `debug@4.4.3`, which both stages call malicious (chapter 9, section 9.7) |
| **Slices** around sensitive calls | Compare only the code that flows into the network, files or child processes |
| **Reference selection** by medoids per family, instead of static ratios | Accuracy of a large set at the cost of a small one; would also help the big file |
| **Robustness against an attacker who knows the design** | The attacks in chapter 9, section 9.9 are untested |
| **Bundled code** (webpack, `esbuild --bundle`) | Never tested |
| **GuardDog on the same packages** | Judges will ask how PackGuard compares. There is no answer yet |
| **The false alarms of large packages** | v20 flags 188 of 1,000 random npm packages, and 66 of the 137 over 1 MB (chapter 9, section 9.4). One close chunk is enough to flag a package, however many it has. A limit that grows with the number of chunks is the obvious thing to try |
| **Stage 2 on those 188** | Nobody knows yet how many of them it clears; the 95% of chapter 9 belong to an older Stage 1 |

Two small items would help most **for the fair**, and neither needs new detection code: the GuardDog comparison, because the question is likely to come up, and the original of `debug` (and other
copied libraries) among the benign references, because a live scan of a visitor's project is likely to hit it.

## 10.7 How to talk about the future at the fair

- Lead with the **problem each idea solves**, from a measured result: 71 s of loading (light mode, one file), a choice the user cannot make (one mode), 200 of 200 obfuscated harmless
  packages (cleaner), diluted payloads (version diff).
- State the **rules**: compression-only, chosen on references or validation, scored once on the test sets.
- Do not promise numbers. "We expect" is fine; a figure that has not been measured is not.
- If asked "why not a neural network in Stage 1?": Stage 2 is the neural part, and it only sees what Stage 1
  flags. Stage 1's value is being light, explainable and data-driven without training.

## 10.8 Questions about the future

**"What is the next thing you will build?"**
One mode instead of two, because a user cannot know in advance whether a package is related to old malware. Then a light mode that needs no malware samples on the user's computer.

**"Is a light mode without malware samples good enough?"**
We don't know yet, but it looks better than it did. With hidden names the count model alone found 2% of the test packages that share nothing with our references. With visible names it finds 51%, and 75% together with the two other checks that need no samples, at 4 false alarms in 600 small packages without install scripts. That was a side result, and packages with install scripts will cost more. We will
write down beforehand what it must reach on newer malware to become the default. If it does not reach that, it stays an option.

**"Won't merging the modes add both modes' false alarms?"**
Yes, unless something holds them down. Known mode flags 7.3% of our benign packages, and new mode flagged 16.6% of another benign set in v5. That is why the plan is a graded verdict and a benign check for
the new channel, not a simple "or".

**"How will you know a change helped and was not tuned to your test?"**
The pass rule is written down before the run, settings come from the references alone, and the test sets are scored once. The result is reported even if it is "no gain": for the k-nearest
rules and the grammar, that is exactly what happened.

**"Will you add a neural network to Stage 1?"**
No. Stage 1 stays compression-only by design; Stage 2 is the neural part. The count model already gives Stage 1 a model of benign code, using counts, not learned weights.

**"Could a different compressor beat LZMA?"**
Possibly; that is stage 3 of the compressor plan (zstd, PPMd, brotli), measured on a fixed time-split bench with
recall at a fixed false-alarm rate and scan time, after the cheaper stages 1 and 2.

**"When do you stop?"**
When a new technique moves recall or false alarms by less than the test set's noise on time-split data, and the
learning curve is flat. For detection features on today's test sets we are close to that.

## Exercises

### 10.1 What merging the modes would do

Run both modes on every lab target and form the union:

```powershell
$lab = "docs\stage1-guide\lab"
foreach ($d in Get-ChildItem "$lab\targets" -Directory) {
  $k = build\packguard.exe --mode known -B "$lab\benign" "$lab\refs" $d.FullName 2>$null | Out-String | ConvertFrom-Json
  $n = build\packguard.exe --mode new "$lab\refs" $d.FullName 2>$null | Out-String | ConvertFrom-Json
  "{0,-22} known {1,-6} new {2,-6} either {3,-6} {4}" -f $d.Name, $k.flagged, $n.flagged, ($k.flagged -or $n.flagged), $n.primitive_hits
}
```

**What you should see:** the union flags two packages that known mode clears. `calendar-clone` is a copied library: known mode's benign check cancels it, and new mode has no such check. `pinger` is the status
checker of exercise 1.2, flagged for "net host". Both are harmless. On the other side, `renamed`, `padded`, `restructured` and `obfuscated` are flagged by known mode only.

Now decide: which of the two false alarms would a benign check for all signals remove, and which one would it not? What would you do with the other?

### 10.2 Write a pass rule

Pick one plan of this chapter. Write three lines **before** any code exists: the packages it is measured on, the number it must reach, and the number of extra false alarms it may cost. Then ask of each line: could I
change this later without anyone noticing? If yes, make it more precise.

### 10.3 The price of a reference

Loading p100 takes 84 s on the server for 91,639 distinct raw malware chunks and the other three sets (`experiments/v13/README.md`, chapter 7). List the steps of loading from chapter 3, section 3.3, and mark
each one: does it depend on the scanned package? Everything you marked "no" could be stored in the big file of section 10.4.
