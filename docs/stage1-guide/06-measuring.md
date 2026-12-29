# 6. Measuring: how we know how well it works

A detector is only as believable as its measurement. At the fair, the hardest questions will
not be "how does it work?" but "how do you know?". This chapter covers the measures PackGuard
reports, how uncertain they are, and the traps it tries to avoid: tuning on the test set, testing
on the past, and leakage.

## 6.1 The four outcomes

Every scanned package is either malicious or benign, and either flagged or not:

| | Flagged | Not flagged |
|---|---|---|
| **Malicious** | true positive (TP) | false negative (FN), a miss |
| **Benign** | false positive (FP), a false alarm | true negative (TN) |

From these:

- **Recall** (also detection rate or true-positive rate) = TP / (TP + FN): the share of malware
  that is flagged.
- **False-alarm rate** (false-positive rate) = FP / (FP + TN): the share of benign packages
  that are flagged. PackGuard's results call it "benign flagged".
- **Precision** = TP / (TP + FP): of the flagged packages, the share that are really malicious.
- **F1** = the harmonic mean of precision and recall.
- **Accuracy** = (TP + TN) / everything.

PackGuard leads with **recall and false-alarm rate**, each measured on its own set (malware
packages for recall, benign packages for false alarms). The reason is the next section.

## 6.2 Why precision and accuracy depend on the mix

Precision and accuracy depend on how many malicious packages are in the test, and a test mix is
chosen by the experimenter, not by the world. The registry is overwhelmingly benign.

A worked example with made-up numbers, only to show the arithmetic: suppose a detector has 98%
recall and a 5% false-alarm rate.

- Test with 1,000 malicious and 1,000 benign: 980 TP, 50 FP, precision = 980 / 1,030 ≈ 95%.
- Scan 100 malicious among 100,000 packages: 98 TP, about 5,000 FP, precision ≈ 2%.

Same detector, same recall, same false-alarm rate, wildly different precision. That is the
**base-rate effect**, and it is why Stage 2 exists: Stage 1 hands over a manageable number of
candidates, and Stage 2 must clear most false alarms. It is also why v1 noted that its F1
"assumes this test's mix of malicious and benign packages" (`experiments/v1/README.md`).

**Hardware picture: a sensor on a rare event.** A smoke detector with a 1% false trigger rate
is good on paper. In a building where real fires happen once in ten years, almost every alarm
is false. The sensor did not get worse; the event is rare.

**Software reality.** The fair answer to "how many false alarms would you get on npm?" is: the
false-alarm rate times the number of benign packages scanned, which is large, so Stage 2 and
further reductions matter. Stage 1's measured 7.3% on 600 benign packages
(44 of 600, `experiments/v20/README.md`) is the starting point of that estimate, not a final answer: those packages are small, and on 1,000 random ones of any size it is 18.8% (chapter 9, section 9.4). On 87,907 packages drawn from the live
registry an older Stage 1 flagged 10.69%, and 0.51% were left after Stage 2 (chapter 9, section 9.4).

## 6.3 Package-level verdicts

PackGuard counts **packages**, not chunks. A package counts as flagged when its report says
`"flagged": true`, which is true when any counted chunk is flagged, or the install-script rule or the
count model fires (chapter 3, section 3.5).
The experiment scripts count exactly that field. For example, v10's triage script "exits with an
error unless it finds 69/600 and 92/600" before doing anything else (`experiments/v10/README.md`),
and v3 checked that the scanner's flag matched an independent Python recomputation in 964 of 964
reports (`experiments/v3/README.md`).

Counting packages is the right unit for the user (a developer installs packages), but it has a
consequence: **more chunks mean more chances to be flagged**. A large benign package has many
chunks and each is a lottery ticket. v1 noted this as a limit of a size-capped test
(`experiments/v1/README.md`, "Limitations"), and the current benign test set is capped at 128 KiB
of JavaScript per package (`experiments/v10/README.md`, "Limits").

## 6.4 Thresholds, ROC and AUC

Each package gets a score, and the threshold turns the score into a verdict. Moving the threshold
trades recall against false alarms: lower thresholds flag less of everything.

The **ROC curve** plots recall against the false-alarm rate for every possible threshold. The
**AUC** (area under that curve) is the probability that a random malicious package scores as more
suspicious than a random benign one: 1.0 is perfect, 0.5 is chance.

Numbers from the experiments:

- v1: AUC 0.976 for all malware as scanned against 75 benign packages, both with and without the
  prefilter (`experiments/v1/README.md`).
- v5 known mode on the v4 benchmark: AUC 0.9176, and at a 5% false-alarm rate only 82.7% recall.
  v5 concluded that "95% recall at 5% false alarms is not reachable by moving the NCD cutoff. It
  needs a better score and the benign veto" (`experiments/v5/README.md`). v6 then did exactly that.

That conclusion is a key idea for the fair: **when the classes overlap on one number, no
threshold fixes it; you need a better number.** The benign veto, the normalised view and repeat
collapsing changed the score itself, which is why v6 could reach about 95% recall at about 2%
false alarms on the same benchmark.

v5 also used a simple efficiency measure, recall divided by false-alarm rate, and its "marginal"
version (extra recall points per extra false-alarm point) to show where raising the threshold
stops paying: from 0.62 to 0.70, `mal_known` recall gained nothing while benign flags rose by
20.3 points (`experiments/v5/README.md`, "Threshold efficiency").

## 6.5 How sure are we? 95% intervals

A measured rate on a finite sample is uncertain. 33 false alarms out of 600 does not mean the
true rate is exactly 5.50%; another 600 benign packages would give a somewhat different count.

The **95% confidence interval** gives a range that, by construction, contains the true rate in 95%
of repeated experiments. For a proportion, PackGuard's results use the **Wilson score interval**
(named in v1's tables). With `k` successes out of `n`, `p = k/n` and `z = 1.96`:

```
centre    = (p + z²/(2n)) / (1 + z²/n)
halfwidth = z · sqrt( p(1−p)/n + z²/(4n²) ) / (1 + z²/n)
interval  = centre ± halfwidth
```

Wilson is used instead of the simple `p ± z·sqrt(p(1−p)/n)` because the simple form misbehaves
near 0% and 100%: for 0 false alarms out of 75 it would give a zero-width interval, which is
plainly overconfident. Wilson gives 0% to 4.87% (computed with the formula above, exercise 6.1).

**Hardware picture: error bars on a measurement.** A multimeter reading of 5.50 V with a ±1 V
uncertainty and one with ±0.01 V are different statements. The interval is the error bar of a
rate.

**Software reality.** The published intervals match the Wilson formula exactly. For the headline
numbers (`experiments/v20/results/tests.json`, `experiments/v19/README.md`, `experiments/v11/README.md`):

| Measure | Count | Rate | 95% interval |
|---|---|---|---|
| Recall today (v20) and in v19 | 1,822 / 1,846 | 98.7% | 98.1% to 99.1% |
| … of the packages that share nothing with the references | 643 / 662 | 97.1% | 95.6% to 98.2% |
| Recall, v11 | 1,802 / 1,846 | 97.6% | 96.8% to 98.2% |
| Benign flagged today (v20) | 44 / 600 | 7.3% | 5.5% to 9.7% |
| Benign flagged, v19 | 34 / 600 | 5.7% | 4.1% to 7.8% |
| Benign flagged, v11 | 33 / 600 | 5.5% | 3.94% to 7.62% |
| Benign flagged, v6 (before `-M 256`) | 69 / 600 | 11.5% | 9.19% to 14.30% |

Three lessons:

- **Small sets have wide intervals.** v4 and v6 measured false alarms on 58 benign packages per
  tier. One package is 1.7 points. v4 itself warns that its 5.2% false-alarm rate "is 3 packages,
  so the confidence interval is wide" (`experiments/v4/README.md`); by the formula, 3 of 58 has an
  interval of about 1.8% to 14.1%.
- **Compare intervals, not points.** v6's 11.50% and v11's 5.50% have intervals that do not
  overlap (9.19–14.30 against 3.94–7.62), so the improvement is not noise. The v11 recall drop
  from 98.0% to 97.6% sits inside overlapping intervals (97.31–98.59 against 96.82–98.22); the
  precise statement is "8 fewer detections out of 1,846", which v11 reports.
- **Overlap does not prove "no difference".** Intervals of single rates are a rough test. When both versions scanned the
  same packages, the right question is about the difference on those packages, which the next section shows.

### Is a difference real? The interval of a difference

When two variants are measured on the same packages, look only at the packages where they disagree. If one catches 28 that the other
misses and the other catches 7 that the first misses, the 9 that both catch say nothing about which is better.

v18 asked this about the grammar (`experiments/v18/README.md`), and it is the best example in the project of a careful "no":

- The test asked for **equal false alarms**: each variant's limit was set so that 2 benign packages per part were flagged. Without that, any
  detector wins by simply flagging more.
- Rules caught 37 of 278 missed malware packages, tokens 16. The difference is +21.
- The interval came from the **bootstrap**: draw the packages again with replacement, set the limits again, count again, 10,000 times.
  Related packages were drawn together as a group, because ten copies of one campaign are not ten independent proofs.
- The 95% interval of the difference is **−8 to +39**. It contains 0, so the gain is **not proven**.

Why so wide? With 2 false alarms allowed, the limit sits at the third-highest benign score. Draw the packages again, and
a few of them move the limit and with it many catches.

**"Not proven" is not "no gain".** The test could not tell. The honest sentence is: "it looks better, but our sample is too small to rule out
chance, so we left it off". The rule was written down before the first run, and that is what makes the sentence believable.

v1 also used **bootstrap** intervals for AUC: resample the test set with replacement many times,
recompute AUC each time, and take the middle 95% of the values (`experiments/v1/README.md`,
"AUC (95% bootstrap CI)").

## 6.6 Validation and test: never tune on the test set

Choosing settings by looking at the test results and then reporting those test results
overstates performance: the settings were fitted to the test set's quirks. The fix is to keep
two sets:

- a **validation set**, used to choose thresholds and margins;
- a **test set**, scored once at the end with the chosen settings.

This is a firm rule of the project: Stage 1 is not tuned on the test sets.

How the experiments kept to it, and where they did not quite:

- **v3**: the install-script threshold 0.45 came from an earlier v2 measurement (the lowest benign
  script scored 0.462), "not tuned on the test split" (`experiments/v3/README.md`).
- **v6**: a separate validation set was built with the same design but different packages: 50
  `mal_known`, 35 `mal_newver`, 35 `mal_newname` and 120 benign, transformed with another seed,
  960 targets. The first operating point was frozen from a validation grid before the test scan.
  Then, after one look at its test result, the **selection rule** was changed ("most recall with
  validation false-alarm rate at most 3.5%") and the new parameters again came from the validation
  grid only. v6 states openly that "the test result of the final point is not fully blind", and
  reports both points (`experiments/v6/README.md`, "Method").
- **v5**: the behaviour rules of new mode "were selected from the v2 data", the same set its 75.0% was measured on
  (`experiments/v5/README.md`, "Limitations"). So that figure may be optimistic.
- **v11**: the rule for choosing the minimum length (256 bytes if it costs at most 18 malware
  packages, one recall point) was written in the spec before the sweep was run
  (`experiments/v11/README.md`, "Method"). The sweep, however, ran on the same p100 test reports,
  so 256 was chosen with the test packages in view, under a fixed rule. The false alarms it was made for had been
  found by reading the same 600 benign packages (v10). So the 5.7% of v11 to v19 may be optimistic too.
- **v12 to v15 and v18** go further. Settings are chosen from the references alone, or a trial is passed or failed, by a rule fixed
  before the run. Calibrate mode does this for the k-nearest
  rule and the AST threshold (chapter 5, section 5.18). For the count models the packages were divided into five parts: count on four,
  set the limit there, score the fifth, and rotate, so that no package is judged by a table that contains it.
- **v16 and v17 had no pass rule**, and both are switched on. Nothing was tuned on the test sets: v16's rule is the one of v5,
  unchanged, and v17's settings come from v15's rule. But **you decided to switch them on after seeing all the results**, the test sets
  included. The same goes for switching the AST view off in v13.
- **v19 fixed the consequence too.** Its spec says beforehand not only what each part must reach, but also that a part that passes is switched on and one that
  fails is not. So for the first time since v11 the defaults follow from a rule and not from a look at the results.
- **v20 closed the last loophole: when the rules were written.** Its list of visible names, the places where they count, all settings to be tried and both limits were pushed to GitHub before the
  first score was opened, so anybody can check the order in the history (`experiments/v20/README.md`, "Settled before the first score"). The names come from Node and the browser and were picked in whole groups, by what
  they do. Picking them one by one, with the malware in view, would have been tuning too.
- **When a weakness showed up in a final run, nothing was changed.** v14's cleaner lost three malware packages for a reason that was
  easy to see. It was written down as a limit, not fixed, because fixing it would have meant tuning on the test sets. v19 is the second case: its model of
  install commands passed, and only then did a look at made-up commands show that it does not recognise "download and run" (chapter 5, section 5.21).

Be ready to say this plainly at the fair. "We tuned on a separate validation set; in v6 we changed
the selection rule after one look at the test set and say so. Since v12, settings are chosen from the references alone. What is on or off
by default was my decision after I had seen the results, except in v19 and v20, where the rule for that was fixed beforehand too."

**What a fixed limit does when it gets close.** v20's first part may flag 153 of 1,949 harmless packages and flags 152. Two temptations come with such a number. One is to call it a clear success; it is not, because on another sample of the same
size it could easily be 160. The other is to doubt the limit now; that would be the same mistake as moving it after a failure. The honest sentence is: "It passed the rule we had written down, narrowly, and the false alarms really did go up."

It also shows how to compare two versions on the same packages. The intervals of 134 and 152 overlap widely, so the two rates alone prove nothing. But only the packages that *changed* matter: 33 are newly flagged and 15 no longer. If the change were pure chance, each
of these 48 would be a coin toss, and a split of 33 to 15 or worse comes up in about 1 of 75 tries (this is **McNemar's test**, p = 0.013). On the malware side it is 47 to 11, about 1 in 500,000. Packages of one campaign move together, so read both as rough.

The six test sets, looked at afterwards, agree about the price and not about the gain: 11 harmless packages newly flagged and 1 no longer (p = 0.006), malware unchanged. By the rule they decide nothing, and that is the point of a rule. But they are reported in the same breath.

### Could this test have shown a gain?

A question worth asking before every run. In v13 the AST view caught nothing new on the six test sets. That was no surprise
afterwards: of the 44 malware packages still missed, 30 had only an install script and the other 14 at most 702 bytes of JavaScript, too
little for the view to judge. **A test can only show an improvement where something is left to improve.** That is why v13 added
real tools (minifiers and an obfuscator), and why v15 built its test from the 498 packages that Stage 1 misses when their own name is
hidden.

## 6.7 Testing on the past: the time split

Malware changes. A detector evaluated on samples from the same period as its references looks
better than it will be next month. Pendlebury et al. (TESSERACT, USENIX Security 2019) describe
this bias; the improvement plan cites them (`docs/stage1-improvement-plan.md`, section 1).

A **time split** fixes it: references come from before a date, test packages from after it.

PackGuard has run one, in v2: references from malware published before 2026-04-01 (19,872
packages), tests from on or after it (3,035 packages). Only 9 of the 300 `mal_shape` test packages
shared a code shape with older malware. Recall at 0.19 was 10–12%: "This is the unseen-family gap
that v1 measured as 24%, now measured on time" (`experiments/v2/README.md`). The same split later
measured v5's new mode at 75.0% recall with 16.6% benign flagged at 0.50 (its rules were selected on this data, section 6.6), and v6's known mode at
50.0% recall (250/500) with 2.4% benign (`experiments/v5/README.md`, `experiments/v6/README.md`).

v15 and v18 used a time split for the count model alone: counted from malware published before 2026-03-18, with limits set on the slice
from 2025-12-09 to that date, then scored on newer malware that shares no name or file with anything counted. The model of single tokens
caught 277 of 1,395 (19.9%) of the newest malware, by itself and at 2 of 364 benign packages flagged
(`experiments/v15/README.md`).

**Important for chapter 9:** the headline test (1,846 malware, 600 benign) is
**not** a time split. It was built to hold test packages out **by package name**, and even that did not fully work. That is a
leakage question, the next section.

## 6.8 Leakage

**Leakage** means information about the test set reached the detector before the test. For a
nearest-neighbour detector the obvious form is the test package itself (or a near-copy) sitting in
the references, which makes detection trivial.

**Hardware picture: a test vector in the training ROM.** If the self-test patterns are also stored
in the chip's lookup table, the self-test passes by lookup, not by logic. It tells you nothing about
untested inputs.

**Software reality.** PackGuard controls leakage at three levels:

1. **Same package.** The learning-curve build drops test packages whose name is in
   the references, and asserts no overlap between test names and malware or benign reference
   names (`experiments/v8/scripts/build_curve_sets.py`). This check had a hole, see below. v9 applied the same filter when adding
   references from other providers, and removed three references named `camo` after the fact,
   because a benign test package is called `camo@0.12.5` (`dataset_index.md`, "v9 malware
   reference additions").
2. **Same family.** Name hold-out is not family hold-out. v1 measured family hold-out explicitly:
   with the package's own code-shape group and every group holding its name removed, recall fell
   to 24% (12/50); v1 still calls this "an optimistic estimate for truly new malware", since other
   groups of the same campaign can remain (`experiments/v1/README.md`, "Limitations").
3. **Same benchmark.** The v4 benchmark transforms samples whose originals stay in the references.
   That is intended: it measures robustness to disguise of **known** families, and every v4 and v6
   result says so (`experiments/v4/README.md`, "Limitations").

### The leak that was found

On 2026-12-23 a closer check showed that the headline test sets overlap with the references more than the build script claimed: **1,184 of
the 1,846 malware test packages share a package name or a whole file (64 bytes or more) with them**, 168 of them the name
(`docs/stage1-improvement-plan.md`, "Where Stage 1 stands"). Two reasons:

- **A spelling.** The same scoped package is written `@scope__name` in one source and `@scope_name` in another. The script compared
  the spellings, not the names.
- **Shared files.** Malware campaigns publish the same file under many names. A new name with an old file passes a check by name. In
  `known_mal_newname` that is even intended: it holds republished copies on purpose.

The repair was not to hide it but to **report a second number**: recall on the 662 packages that share neither a name nor a file with the
references. It was 94.1% (623) when it was first computed and is **97.1% (643; 95.6–98.2%)** today. Every result since v14 states both. The benign side
is not affected: the 600 benign test packages are not among the references.

This is a good story for the fair, because it shows what checking looks like. In hardware terms: the self-test passed, somebody asked
whether its patterns were in the ROM, and some of them were.

So each test answers a different question:

| Test | Question it answers | Recall seen |
|---|---|---|
| v4/v6 T1–T4 benchmark | Does disguise defeat detection of a known family? | about 94–98% (v6) |
| v1 family left out | Can it find a family with no reference? | 24% (v1, 0.19) |
| v2 time split | Can it find malware published after the references? | 10–12% (v2, 0.19); 50% (v6 known); 75% (v5 new) |
| Calibrate sample | Can it find a package when its own name is hidden from the references? | 75.1% (v12), 83.8% (v16), 85.9% (v19), 87.7% (v20) |
| Six test sets, all 1,846 | Can it find today's malware collection, given all references? | 98.7% (v19 and v20) |
| … the 662 that share nothing | The same without shared names and files | 97.1% (v19 and v20) |

Quote the right row for the right question.

## 6.9 Learning curves and ablations

Two more tools appear throughout the experiments.

- **Learning curve**: the same test, scored with growing fractions of the references (10%, 25%,
  50%, 75%, 100%, then 110%, 120%, 125%). It answers "would more data help?". If recall still rises
  at 100%, collecting data is the cheapest improvement; if it is flat, the method is the limit
  (`docs/stage1-improvement-plan.md`, section 6). Chapter 8 shows PackGuard's: rising to 100%, flat
  after.
- **Ablation**: switch one component off and measure the difference. v6's benign-veto ablation
  (chapter 5, section 5.8) and v4's CDC ablation (section 5.2) are examples. An ablation is how you
  know which part of a change did the work.

## 6.10 Reading a result honestly: a checklist

When you quote a number, be able to say:

1. **Which test set?** Its name, size and how it was built.
2. **Which settings?** Mode, thresholds, references (v1, v2, combined p100, …).
3. **Counted how?** Package `flagged` field, at which threshold.
4. **How uncertain?** The 95% interval, or at least the counts.
5. **Tuned where?** Validation set, fixed rule, or (if so) say it.
6. **What question does it answer?** Known-family robustness, name hold-out, family hold-out or
   time split.
7. **What are the false alarms under the same conditions?** "200 of 200 obfuscated malware packages caught" means nothing until you
   add that 200 of 200 obfuscated harmless ones are flagged too.

## Exercises

### 6.1 Wilson intervals in PowerShell

```powershell
function Get-Wilson([int]$k, [int]$n, [double]$z = 1.96) {
  $p = $k / $n; $z2 = $z * $z
  $centre = ($p + $z2 / (2 * $n)) / (1 + $z2 / $n)
  $half = $z * [math]::Sqrt($p * (1 - $p) / $n + $z2 / (4 * $n * $n)) / (1 + $z2 / $n)
  "{0}/{1} = {2:P2}  95% interval {3:P2} to {4:P2}" -f $k, $n, $p, ($centre - $half), ($centre + $half)
}
Get-Wilson 44 600
Get-Wilson 1822 1846
Get-Wilson 643 662
Get-Wilson 12 50
Get-Wilson 0 75
Get-Wilson 3 58
```

**What you should see:** today's three headline intervals, 5.51% to 9.70%, 98.07% to 99.12% and 95.56% to 98.16%; 14.30% to 37.41%
for v1's 12 of 50 (v1 rounds it to 14–37%); 0.00% to 4.87% for v1's 0 false alarms out of 75; and
about 1.8% to 14.1% for v4's 3 of 58. Notice how much the last two say about small samples.

### 6.2 A threshold sweep on the lab

Score every lab target once, then count how many would be flagged at several thresholds:

```powershell
$lab = "docs\stage1-guide\lab"
$scores = foreach ($d in Get-ChildItem "$lab\targets" -Directory) {
  $r = build\packguard.exe -p 0 -n 1 -x 1 -e 2 "$lab\refs" $d.FullName 2>$null | Out-String | ConvertFrom-Json
  [pscustomobject]@{ package = $d.Name; score = [double]$r.score }
}
$scores | Sort-Object score | Format-Table -AutoSize
foreach ($t in 0.05, 0.30, 0.70, 0.90) {
  "threshold {0}: {1} of {2} flagged" -f $t, @($scores | Where-Object { $_.score -le $t }).Count, $scores.Count
}
```

**What you should see:** the five targets built from a reference (`copy`, `renamed`, `padded`,
`encoded`, `calendar-clone`) score 0 with these known-mode-style views; `withscript` scores about
0.25 through its install script, a near-copy of the calendar reference's script. `restructured`, the invoice code
rewritten as a minifier does it, scores about 0.63. The rest (`pinger`, `unrelated`, `obfuscated`,
`tiny`) score between about 0.74 and 0.86. So 0.05 flags 5 of 11, 0.30 flags 6, 0.70 flags 7, and 0.90 flags all 11.

Now look at `obfuscated` (0.77) and `unrelated` (0.76). One is a copy of a reference, the other has nothing to do with any, and the
unrelated one is *closer*. No threshold can separate these two. That is section 6.4 in two rows, and it is why
de-obfuscation and the count model exist.

### 6.3 Which row?

For each claim, name the row of the table in section 6.8 it belongs to: (a) "PackGuard catches
renamed copies of known malware"; (b) "PackGuard detects new malware"; (c) "PackGuard catches 98.7% of our malware".
Then write the one-sentence caveat you would add to (b) and to (c).
