# v16: the install-script rule in known mode

[v15](../v15/README.md) found that install scripts are Stage 1's blind spot, and that the scanner
already has a rule for them that only `--mode new` uses. This experiment lets known mode use it for
install scripts, with the new option `--script-rule 1`, and measures the difference. It is step 1
of [`specs/stage1-install-scripts.md`](../../specs/stage1-install-scripts.md).

**Result: 19 more of the 1,846 malware packages in the test sets are caught, 1,821 instead of
1,802, and no benign verdict changes. In the calibrate sample recall rises from 75.1% to 83.8%.
Of 1,922 benign packages with an install script the rule flags 18 (0.9%).**

| | Known mode (v13) | With `--script-rule 1` |
|---|---|---|
| Six test sets, malware caught | 97.6% (1,802 of 1,846; 96.8–98.2%) | **98.6%** (1,821 of 1,846; 98.0–99.1%) |
| … the 662 that share nothing with the references | 94.1% (623 of 662; 92.0–95.7%) | **97.0%** (642 of 662; 95.4–98.0%) |
| Calibrate sample, package name held out | 75.1% (1,502 of 2,000; 73.2–76.9%) | **83.8%** (1,675 of 2,000; 82.1–85.3%) |
| Benign packages **with** an install script, flagged by the rule | – | 0.9% (18 of 1,922; 0.6–1.5%) |
| Benign test packages flagged (none has an install script) | 33 of 600 | 33 of 600 |

**On by default in known mode**, decided by the owner on 2026-12-24 from these results.
`--script-rule 0` after `--mode known` turns it off. Without a mode the default stays 0.

## Change

- `--script-rule 0|1` for `packguard scan` (`src/main.c`). With 1, `primitives_flagged()` also
  judges the package's install scripts: network use together with reading the host or environment,
  running a command, encoding or a sensitive path. JavaScript is not read by the rule.
- The rule is the one of v5, unchanged. Nothing was tuned.
- The report gains `primitive_score`, `primitive_flagged` and `primitive_hits`, as in `--mode new`,
  but for install scripts only. The score and the matches stay as they were.
- With the option off nothing changes, and `--mode new` is not affected.

## Test sets

| Test set | Before | After |
|---|---|---|
| `known_mal_newname` | 481/500 | 498/500 |
| `new_mal_encoded` | 335/336 | 335/336 |
| `new_mal_scripts` | 280/285 | 280/285 |
| `new_mal_shape` | 214/225 | 215/225 |
| `new_mal_stream` | 492/500 | 493/500 |
| `benign` | 33/600 | 33/600 |

17 of the 19 are in one set, and all 19 are among the 662 packages that share nothing with the
references. 25 malware packages are still missed; 24 of them do have an install script, but it shows
no combination the rule looks for. Their names are in [`measure.json`](results/measure.json).

## False alarms

The benign test packages and benign references hold no install scripts, so their unchanged numbers say
nothing about this rule. The 1,922 benign packages of v15 do: all have an install script, and the rule
is older than that collection. 18 are flagged. Of the 1,302 whose script does more than start a local
file it is 1.4%.

Few packages have an install script at all: 2.8% of the 90,371 npm packages found by search in v15. So
in a scan of ordinary npm packages the rule should add roughly 3 false alarms in 10,000 packages. That
is an estimate from two samples, not a measurement.

## How it was measured

A full scan takes 38 minutes, nearly all of it for distances to references, which the rule never
looks at. So:

1. The new scanner ran over every package with `--script-rule 1` and one tiny harmless reference. That
   gives the rule's verdict through the real loading code.
2. It was combined with v13's saved verdicts: flagged before, or flagged by the rule.
3. All 19 packages whose verdict changes and 60 others drawn at random were scanned against the full
   references with the option on. **All 79 reports have the combined verdict**, and apart from the
   rule's own fields and the time they are the same as v13's.

The option's tests pass. A build with AddressSanitizer and UndefinedBehaviorSanitizer scans the test
packages without a finding, with the option on, off and in `--mode new`.

## Limits

- The gain on the test sets comes mostly from one kind of package: dependency-confusion packages
  whose install script sends host data away.
- The rule is a list of words. Moving the command into a `.js` file, or writing it in another way,
  avoids it.
- The benign scripts were found partly with install-related search words, so they are not an average
  of npm. At least two of the 18 flagged ones look like tests by name.
- The 25 missed packages were not looked at one by one.
- The Rust command line uses the new default but cannot turn the rule off yet.

## Reproduce

On the server, with the folders of v13 to v15 in place:

```bash
python3 -I experiments/v16/scripts/measure.py --full --bin <packguard> --sets ~/pg-curve/test \
    --old ~/pg-ast/off --references ~/pg-curve/seed20261114/p100 \
    --calibration ~/pg-k-nearest/calibrate/calibration.json \
    --calibrated experiments/v13/results/calibrate/packages.csv \
    --disjoint experiments/v14/results/final/disjoint.json \
    --benign-scripts ~/pg-count/data/benign_scripts --work work --out results/measure.json
```

It takes about five minutes. The option's tests are in `tests/parse_args_test/` and
`tests/write_package_test/`.
