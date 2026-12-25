# Spec: the JavaScript count model in the scanner and the app (v17)

Status: **built 2026-12-25** on the owner's request of the same day. Branch: `stage1/js-count-model`. Results:
[`experiments/v17/`](../experiments/v17/README.md).

## Goal

The count model of [v15](../experiments/v15/README.md) was a trial and ran only as a separate program. The
owner wants its JavaScript half as a real part of PackGuard, in the C scanner and in the Windows app, before the
grammar layer starts.

## Done when

- `packguard scan --count-model 0|1` exists, is on by default in `--mode known`, and needs no file or folder next
  to the program.
- Its scores equal those of v15's code on the same packages.
- The report says whether the model flagged the package, with its score, its limit and the file.
- The app has a switch for it in the scan panel and on the Advanced page, and shows its answer in the box of a package.
- Its effect on the six test sets, on real minifiers and obfuscators and on Stage 2's answers is measured and stated.

## Limits

- **No model of install scripts.** The owner does not want it. `--script-rule` covers them.
- No neural network and no learned weights in Stage 1, and nothing is tuned on the test sets.
- No file of `stage 2 LLM Model/` changes.
- With `--count-model 0` every report stays as it was.

## Decisions

| Decision | Reason |
|---|---|
| Order 3, windows of 1,024 tokens, limit 0.1852 | v15's own rule, applied to the scores each reference got while it was not counted |
| Counted from all p100 references | The more code is counted, the better; the setting was fixed before |
| Built into the program as C source | One file to ship, and no second file that can be missing or changed |
| Benign references have no veto | The harmless code is already counted in the model |
| Not in `calibrate` | `calibrate` chooses a rule for distances; the model has its own limit |
| It follows `--clean` | With `only` the cleaned code is judged, with `both` either can flag, as in every other view |

## Next

The grammar layer (section 4 of [the plan](../docs/stage1-improvement-plan.md)), kept only if it beats this
model alone. Its baseline is in the results.
