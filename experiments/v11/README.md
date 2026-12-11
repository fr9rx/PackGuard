# v11: minimum length for normalised chunks

Stage 1 known mode flagged 69 of 600 held-out benign packages at 100% of the
references (11.5%). The [false-alarm triage](../v10/README.md) found that 36 of them
are flagged **only** by normalised-view chunks under 256 bytes: raw JavaScript chunks
under 256 bytes were already left out of the verdict (`-m 256`), but normalised chunks,
including normalised decoded payloads, had no minimum. This experiment adds that
minimum (plan section 5), measures what it costs in recall and makes it the known-mode
default. The spec is [`specs/stage1-norm-chunk-floor.md`](../../specs/stage1-norm-chunk-floor.md).

## Change

`packguard -M <bytes>` leaves normalised-view chunks shorter than this out of the
verdict, the normalised score (`score_normalized`, `normalized_match`) and the
`benign_vetoed` count. Default 0 (every chunk); `--mode known` sets 256, and options
after `--mode` override it, so `--mode known -M 0` reproduces v6. In the report, such a
chunk keeps its own `ncd` and `flagged` and gets `"ignored": true`; the package gets
`ignored_small_norm_chunks`. There is no fallback for the normalised view: when every
normalised chunk is short, the raw view alone decides (with its own fallback for packages
that have only short raw chunks).

## Method

1. **Sweep from the existing reports** (`scripts/sweep_floor.py`, no new scan). A chunk's
   flagged state does not depend on the other chunks, so a package's verdict under a
   minimum M is: a non-ignored raw chunk is flagged, a normalised chunk of at least M
   bytes is flagged, or the primitive rule fires. The script recomputes this from the
   step 6 reports (seed 20261114, p100 and p125, all six test sets) for M = 0, 32, 64,
   128 and 256, and exits with an error unless M = 0 reproduces every package's stored
   verdict. It does.
2. **Choose M.** 256 bytes if it loses at most 18 malware packages at p100 (1 point of
   recall), otherwise the largest swept value within that budget.
3. **Re-scan** (`scripts/run_rescan.sh`): the new binary, built by the release workflow
   from this branch (the same xz 5.8.3 and toolchain as the installed v6.0.2, whose
   `src/` differs from it only by a comment), with the p100 references and the same
   command as the curve (`--mode known -j 3 -B`), so `-M 256` comes from the known-mode
   default. `scripts/compare_rescan.py` checks every package's verdict against the
   sweep, and every chunk's scores against the original report.

## Results

### Sweep

Computed from the step 6 reports; M = 0 is the v6 result. Full tables per category:
[`results/sweep.md`](results/sweep.md).

| Minimum | p100 recall | p100 benign flagged | p125 recall | p125 benign flagged |
|---:|---|---|---|---|
| 0 | 98.0% (1,810/1,846) | 11.50% (69/600) | 98.0% (1,810/1,846) | 15.33% (92/600) |
| 32 | 98.0% (1,809) | 10.33% (62) | 98.0% (1,809) | 14.33% (86) |
| 64 | 97.9% (1,807) | 9.00% (54) | 97.9% (1,807) | 12.83% (77) |
| 128 | 97.6% (1,802) | 7.17% (43) | 97.7% (1,804) | 10.50% (63) |
| **256** | **97.6% (1,802)** | **5.50% (33)** | **97.7% (1,804)** | **7.83% (47)** |

95% intervals at 256 bytes, p100: recall 96.8–98.2%, false alarms 3.94–7.62% (v6: 9.19–14.30%).

256 bytes loses 8 malware packages at p100, within the budget of 18, so it is the
chosen value. Going from 128 to 256 bytes costs no recall at p100 and removes 10 more
false alarms.

**Benign packages removed.** At p100 the 36 packages that are no longer flagged are
exactly the 36 the triage gave the cause "short chunk" (`experiments/v10/`), so the
triage's upper bound is reached in full. At p125, the 45 removed are the 45 packages
the triage marked as flagged only by short normalised chunks (33 of cause "short chunk",
11 "new reference added at 125%", 1 "shared template").

**Malware packages lost at p100** (flagged only by normalised chunks under 256 bytes):

| Test set | Packages |
|---|---|
| `new_mal_shape` | `@shadowmonarchx__eslint_plugin_react@7.29.5`, `node-calculator-68f8@2.2.5`, `node-calculator-8ddb@1.0.11`, `pizza-delivery@0.0.1` |
| `new_mal_stream` | `focal-examples@9.9.14`, `ua.unitedforbusiness.frontend@9.9.12` |
| `new_mal_encoded` | `@linx-ui__admin@1.0.0` |
| `new_mal_scripts` | `ua.unitedforbusiness.frontend@9.9.9` |

At p125 the same packages are lost except the two `ua.unitedforbusiness.frontend`
versions (6 in total). `known_mal_newname` loses none.

### Re-scan at p100

The new binary with `--mode known` (so `-M 256`), on the p100 references, all six test
sets ([`results/rescan_compare.json`](results/rescan_compare.json)):

| Test set | v6 (curve) | v11 re-scan |
|---|---|---|
| `known_mal_newname` | 481/500 | 481/500 |
| `new_mal_encoded` | 336/336 | 335/336 |
| `new_mal_scripts` | 281/285 | 280/285 |
| `new_mal_shape` | 218/225 | 214/225 |
| `new_mal_stream` | 494/500 | 492/500 |
| **Malware recall** | **98.0%** (1,810/1,846) | **97.6%** (1,802/1,846; 96.8–98.2%) |
| **Benign flagged** | **11.50%** (69/600) | **5.50%** (33/600; 3.94–7.62%) |

`compare_rescan.py` found **0 verdict mismatches** against the sweep in 2,446 packages,
and **0 report problems**: every raw and normalised chunk has the same length, NCD and
flagged state as in the original report, `score_raw` is unchanged, every normalised chunk
under 256 bytes and no other is marked ignored, and `ignored_small_norm_chunks` matches.

Scan time was 2,118 s for the six sets, against 1,701 s in the curve run
([`results/rescan_seconds.txt`](results/rescan_seconds.txt)). The change adds no scoring
work (short chunks are still scored, only left out afterwards), so the difference is not
explained by it; it was not investigated.

## Conclusion

`-M 256` is now the known-mode default. At p100 it halves the benign false alarms
(69 → 33 of 600) for 8 lost malware detections (0.4 points of recall; the budget was
1 point). All 33 remaining false alarms have other causes: library code copied into
malware references (12), accidental matches (9), shared templates (8) and minified or
bundled code (4), from the v10 triage. The next plan step is cleaning copied library
code out of the malware references.

## Limits

- One seed (20261114) and 600 benign packages; the intervals above are wide.
- p125 rests on the sweep only: its reference folders were deleted, so it cannot be
  re-scanned. The sweep is exact for verdicts (confirmed at p100), so this matters only
  for the scores, which the sweep does not recompute.
- The 8 lost malware packages were not read: whether their short normalised chunks hold
  the malicious code or matched by chance is not known.
- 256 bytes was taken from the raw view and checked against four smaller values; larger
  values and a length-dependent threshold were not tried.
- The benign test set is the v7 corpus (at most 128 KiB of JavaScript per package).

## Reproduce

On the VPS, with the step 6 reports in `~/pg-curve/` and the release-workflow build of
this branch in `~/pg-norm-floor/bin/packguard`:

```bash
mkdir -p ~/pg-norm-floor/scripts
cp experiments/v11/scripts/* ~/pg-norm-floor/scripts/
cd ~/pg-norm-floor
python3 -I scripts/sweep_floor.py --out sweep
tmux new-session -d -s pg-norm-floor "bash scripts/run_rescan.sh 2>&1 | tee rescan.log"
python3 -I scripts/compare_rescan.py --expected sweep/expected_p100_m256.json \
    --old ~/pg-curve/seed20261114/p100/reports --new rescan/p100 --minimum 256 --out compare
```
