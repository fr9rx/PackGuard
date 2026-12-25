# Spec: judge install scripts in known mode

Status: **step 1 chosen by the owner and done on 2026-12-24** ([`experiments/v16/`](../experiments/v16/README.md)):
`--script-rule`, on by default in known mode by the owner's decision of the same day. **Step 2 is dropped by the
owner on 2026-12-25:** no count model of install scripts. The JavaScript one, left out below, was built instead:
[`stage1-js-count-model.md`](stage1-js-count-model.md). The rest of this page is kept as it was proposed after
[`experiments/v15/`](../experiments/v15/README.md).

## Purpose

Known mode compares install scripts with malware references only. 175 of the 498 malware packages
it missed in v13's calibrate run have nothing but an install script. Two ways to catch them were
measured in v15, on the 207 missed packages that have one:

| | Missed malware caught | Benign scripts flagged | Work |
|---|---|---|---|
| The rule that `--mode new` already uses | 173 of 207 | 18 of 1,302 (1.4%) | small: switch it on for scripts |
| Count model of install scripts | 189 of 207 | 8 of 1,302 (0.6%) | a model file, a command to build it, tests |

## Proposal: two steps

**Step 1: use the existing rule in known mode, for install scripts only.** JavaScript keeps today's
rules. The report says which rule flagged the package. Off by default until the owner decides.

**Step 2: add the count model of install scripts,** built from both sides whole, without balancing.
`packguard` gets a command that builds a model file from a malware and a benign folder, and an
option that loads it. No reference folders are needed for this check, so it is also the first piece
of light mode.

**Left out:** the JavaScript count model. Most of its catches are `javascript-obfuscator` output, and
its false alarms on obfuscated benign code are not measured. The de-obfuscator of v14 should run
first, and that is a trial of its own.

## Decisions for the owner

1. ~~Step 1 alone, both steps, or step 2 in place of step 1?~~ Step 1 first, the count model later
   (2026-12-24).
2. In step 2, does a package count as flagged when either the rule or the model fires, or only the
   model? Together they catch 191 of 207 and flag 22 of 1,302 benign scripts (1.7%).
3. How many benign scripts may be flagged at most: 1%, as in v15, or another limit?

## How it would be measured

- Thresholds from the references only. The six test sets are scored once, at the end.
- The 44 malware packages missed on the test sets, 30 of them with only an install script, show
  whether the gain is real. The benign test packages hold no install scripts, so false alarms need
  a new set of benign scripts that v15 did not use, drawn from npm as a whole and not by keyword.
- With the options off, every report stays byte for byte as it is, apart from `seconds`.
