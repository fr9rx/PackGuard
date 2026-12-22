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
further reductions matter. Stage 1's measured 5.5% on 600 held-out benign packages
(`experiments/v11/README.md`) is the starting point of that estimate, not a final answer.

## 6.3 Package-level verdicts

PackGuard counts **packages**, not chunks. A package counts as flagged when its report says
`"flagged": true`, which is true when any counted chunk is flagged (chapter 3, section 3.5).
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
numbers (`experiments/v11/README.md`):

| Measure | Count | Rate | 95% interval |
|---|---|---|---|
| Recall, p100, v11 | 1,802 / 1,846 | 97.6% | 96.8% to 98.2% |
| Benign flagged, p100, v11 | 33 / 600 | 5.5% | 3.94% to 7.62% |
| Benign flagged, p100, v6 (before `-M 256`) | 69 / 600 | 11.5% | 9.19% to 14.30% |

Two lessons:

- **Small sets have wide intervals.** v4 and v6 measured false alarms on 58 benign packages per
  tier. One package is 1.7 points. v4 itself warns that its 5.2% false-alarm rate "is 3 packages,
  so the confidence interval is wide" (`experiments/v4/README.md`); by the formula, 3 of 58 has an
  interval of about 1.8% to 14.1%.
- **Compare intervals, not points.** v6's 11.50% and v11's 5.50% have intervals that do not
  overlap (9.19–14.30 against 3.94–7.62), so the improvement is not noise. The v11 recall drop
  from 98.0% to 97.6% sits inside overlapping intervals (97.31–98.59 against 96.82–98.22); the
  precise statement is "8 fewer detections out of 1,846", which v11 reports.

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
- **v11**: the rule for choosing the minimum length (256 bytes if it costs at most 18 malware
  packages, one recall point) was written in the spec before the sweep was run
  (`experiments/v11/README.md`, "Method"). The sweep, however, ran on the same p100 test reports,
  so 256 was chosen with the test packages in view, under a fixed rule.
- **The k-nearest plan** (chapter 10) goes further: a calibrate mode chooses k from the references
  alone, and the test sets are scored once at the end, whatever the result
  (`specs/stage1-k-nearest.md`).

Be ready to say this plainly at the fair. "We tuned on a separate validation set; in v6 we changed
the selection rule after one look at the test set and say so; the k-nearest work removes the human
from the choice."

## 6.7 Testing on the past: the time split

Malware changes. A detector evaluated on samples from the same period as its references looks
better than it will be next month. Pendlebury et al. (TESSERACT, USENIX Security 2019) describe
this bias; the improvement plan cites them (`docs/stage1-improvement-plan.md`, section 1).

A **time split** fixes it: references come from before a date, test packages from after it.

PackGuard has run one, in v2: references from malware published before 2026-04-01 (19,872
packages), tests from on or after it (3,035 packages). Only 9 of the 300 `mal_shape` test packages
shared a code shape with older malware. Recall at 0.19 was 10–12%: "This is the unseen-family gap
that v1 measured as 24%, now measured on time" (`experiments/v2/README.md`). The same split later
measured v5's new mode at 75.0% recall with 16.6% benign flagged at 0.50, and v6's known mode at
50.0% recall (250/500) with 2.4% benign (`experiments/v5/README.md`, `experiments/v6/README.md`).

**Important for chapter 9:** the headline learning-curve test (1,846 malware, 600 benign) is
**not** a time split. Its test packages are held out **by package name**: the build script drops
every test package whose name is in the malware references and asserts that no test name, malware
or benign, appears in any reference set (`build_curve_sets.py` in `experiments/v8/scripts/`). Other
packages of the same campaign under other names can still be references. That is a leakage
question, the next section.

## 6.8 Leakage

**Leakage** means information about the test set reached the detector before the test. For a
nearest-neighbour detector the obvious form is the test package itself (or a near-copy) sitting in
the references, which makes detection trivial.

**Hardware picture: a test vector in the training ROM.** If the self-test patterns are also stored
in the chip's lookup table, the self-test passes by lookup, not by logic. It tells you nothing about
untested inputs.

**Software reality.** PackGuard controls leakage at three levels:

1. **Same package.** The learning-curve build drops test packages whose (normalised) name is in
   the references, and asserts no overlap between test names and malware or benign reference
   names (`experiments/v8/scripts/build_curve_sets.py`). v9 applied the same filter when adding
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

So each test answers a different question:

| Test | Question it answers | Recall seen |
|---|---|---|
| v4/v6 T1–T4 benchmark | Does disguise defeat detection of a known family? | about 94–98% (v6) |
| v1 family left out | Can it find a family with no reference? | 24% (v1, 0.19) |
| v2 time split | Can it find malware published after the references? | 10–12% (v2, 0.19); 50% (v6 known); 75% (v5 new) |
| Learning curve (p100) | Can it find new package names, given all references? | 97.6% (v11) |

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

## Exercises

### 6.1 Wilson intervals in PowerShell

```powershell
function Get-Wilson([int]$k, [int]$n, [double]$z = 1.96) {
  $p = $k / $n; $z2 = $z * $z
  $centre = ($p + $z2 / (2 * $n)) / (1 + $z2 / $n)
  $half = $z * [math]::Sqrt($p * (1 - $p) / $n + $z2 / (4 * $n * $n)) / (1 + $z2 / $n)
  "{0}/{1} = {2:P2}  95% interval {3:P2} to {4:P2}" -f $k, $n, $p, ($centre - $half), ($centre + $half)
}
Get-Wilson 33 600
Get-Wilson 1802 1846
Get-Wilson 12 50
Get-Wilson 0 75
Get-Wilson 3 58
```

**What you should see:** 3.94% to 7.62% and 96.82% to 98.22%, as in v11's README; 14.30% to 37.41%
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
0.24 through its install script, a near-copy of the calendar reference's script; the rest (`pinger`,
`unrelated`, `tiny`) score between about 0.74 and 0.86. So 0.05 flags 5 of 9, every threshold from
0.30 to 0.70 flags the same 6, and 0.90 flags all 9. The lab has a wide gap between relatives and
strangers. Real data has no such gap, which is what the ROC curve shows.

### 6.3 Which row?

For each claim, name the row of the table in section 6.8 it belongs to: (a) "PackGuard catches
renamed copies of known malware"; (b) "PackGuard detects new malware"; (c) "more references would
help". Then write the one-sentence caveat you would add to (b).
