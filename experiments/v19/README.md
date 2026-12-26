# v19: install scripts, traced and counted

Spec: `specs/stage1-install-tracing.md`, pushed before the first score (commit `c654211c`).

## Settled before the first score

This section was committed and pushed before any part was measured. The limits themselves are in the spec.

### Count model of install scripts

- **What it reads:** the commands that the scanner judges, not the whole script. Commands that only start a JavaScript file, a shell file or a
  script of the `package.json` are left out, because their content is judged instead. Every ASCII character is a symbol, all other bytes share one: 129 symbols.
- **How it counts:** as v15 did. PPM with escape method C, blended; orders 3, 4 and 6; windows of 16, 64 and 256 characters; the larger side cut to
  the size of the smaller one, package by package; texts that both sides hold are not counted.
- **How the setting is chosen:** by v15's rule and code, from the counted parts only: the order and window that catch the most missed malware while
  at most 0.6% of the benign scripts score above the threshold.
- **Benign side:** v15's 1,302 scripts and a random half (seed 19) of the usable scripts among 100,000 npm names drawn at random (seed 20261226). Usable
  means that something is left after the line that npm adds itself, that it does more than start a `.js` file, and that v15 does not hold the package already. The other half
  is only scored, by the model as it ships.
- **Five parts:** v15's, unchanged. A new package goes to the part that holds its name or text, otherwise to a random one.
- **Judged:** malware caught of the 207 and benign flagged of the 1,302 in the five parts; false alarms on the half that was never counted, with the shipped model.

### Keyword rule on started files

- **What it reads:** the whole file that a command starts, the payloads decoded from it and every local file it loads, at most three steps from the
  install script, as one set of keywords, judged by the JavaScript setting of the rule as it is in v5.
- **Benign side:** the 591 of the 620 packages that are at most 20 MB. The other 29 cannot be measured, so the limit is held to the same share: at most 33 of 591.
- **Malware side:** the calibrate packages that distance (own name hidden), the keyword rule on commands and the JavaScript count model all miss: 295. A package counts
  as caught when the rule on started files flags it.
- **What cannot be measured:** 87 of the 295 only start a `.js` file, and the stored copies lack that command. Their original archives are all in the
  DataDog dataset. The spec allows downloads from the three sources in `experiments/v9/providers.md`, and DataDog is not one of them, so they were not
  fetched. The others are measured on their stored copies, which can only lose catches, never add any.

### Files under any name

`tests/trace_install_test/` holds a copy of a reference as `build.js` and as `build.dat`. Both must get the same verdict, scores and matches.
