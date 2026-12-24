# v15: count-model trial

Stage 1 flags code that is close to known malware, so it misses malware with no close copy in the
references. A count model works differently: it counts which symbol usually follows which, once in
malware and once in benign code, and scores how much better the malware counts predict a package.
This trial asks whether that is good enough to build into the scanner. The spec, with the pass
rule and settings fixed in advance, is
[`specs/stage1-count-models.md`](../../specs/stage1-count-models.md).

**Result: pass. The models catch 219 of the 498 malware packages that Stage 1 missed and flag 13
more of 1,949 benign ones. But 189 of the 219 come from install scripts, and the scanner already
has a rule for those that known mode does not use: it catches 173 of the same packages. The
JavaScript model catches 31 and would not have passed alone.**

So the trial supports a count model of install scripts, as an improvement on that rule. It does
not show that count models find unseen JavaScript malware.

| | Limit | Result |
|---|---|---|
| Missed malware caught, both models | at least 50 of 498 | **219** (44.0%; 39.7–48.4%) |
| Benign packages flagged in addition | at most 19 of 1,949 | **13** (0.7%; 0.4–1.1%) |
| Benign install scripts flagged | at most 1% | **0.6%** (8 of 1,302; 0.3–1.2%) |

The pass is on these rates themselves. Both upper bounds are slightly above 1%, so a true rate just
over the limit is not ruled out.

Added to Stage 1's own verdicts on the same sample:

| | Malware caught | Benign flagged, JavaScript alarms only |
|---|---|---|
| Stage 1 alone (v13) | 75.1% (1,502 of 2,000; 73.2–76.9%) | 6.2% (121 of 1,949; 5.2–7.4%) |
| Stage 1 or a count model | **86.1%** (1,721 of 2,000; 84.5–87.5%) | 6.9% (134 of 1,949; 5.8–8.1%) |

The two columns do not describe the same thing: the 1,949 benign packages hold no install scripts,
so the script model could not flag any of them. A benign package that has a script faces the script
model's false alarms on top.

## What each model does

| | Install scripts | JavaScript |
|---|---|---|
| Missed malware that has any | 207 of 498 | 323 of 498 |
| Caught | **189** | 31 |
| Benign flagged | 8 of 1,302 | 13 of 1,949 |

One package is caught by both.

**Install scripts are Stage 1's blind spot.** 175 of the 498 missed packages have nothing else, and
the model catches 162 of them. Most send data to a web address with `curl` or `wget`; benign ones
mostly start `node`, `npm` or a build tool.

**But the scanner's own rule gets most of it.** `primitives_flagged()` flags an install script that
combines network use with reading the host, running a command or similar. It dates from v5 and runs
only in `--mode new`; the 498 were missed in known mode, where it is off. On the same scripts
([`explain.log`](results/explain.log)):

| Rule | Missed malware caught | Benign scripts flagged |
|---|---|---|
| Count model | **189 of 207** (91.3%) | **8 of 1,302** (0.6%) |
| The scanner's rule, as it is today | 173 of 207 (83.6%) | 18 of 1,302 (1.4%) |
| Holds a network word (`http`, `curl`, `wget`, `nslookup` and similar) | 183 of 207 (88.4%) | 31 of 1,302 (2.4%) |
| Longer than a threshold | 36 of 207 (17.4%) | 8 of 1,302 (0.6%) |

171 are caught by both the model and the scanner's rule, 18 only by the model and 2 only by the
rule. The model's gain over existing code is therefore 16 packages and fewer than half the false
alarms. These comparisons were made after the result was known; the scanner's rule itself is older
and was not changed.

**The JavaScript model mostly recognises obfuscation.** In 18 of its 31 catches the best window
lies in `javascript-obfuscator` output (names such as `_0x1a2b` 20 times or more). No benign
reference holds any, so its false alarms on such code are not measured; in v13 Stage 1 flagged 162
of 200 benign packages after the same tool. The model may be recognising the tool, not malware. The
other 13 catches stand against 13 false alarms, and without the 18 the trial would still have
passed. Those are mostly code full of numbers or strings, such as
`js-md5`, `js-sha256` and long tables. 22 of the 31 catches are in files and packages as small as the benign
references (at most 64 KiB and 128 KiB); for larger ones no benign code was there to compare.

## Is the script result real?

| Possible mistake | Check | Finding |
|---|---|---|
| The files differ because they were collected differently | Line ends, encoding and trailing newline on both sides | Same on both sides |
| The caught scripts were already counted | Nearest counted malware script, by shared 4-byte pieces | None is 0.8 or more alike; of the 116 below 0.3 the model catches 100 |
| A package sits on both sides of the split | Names and files compared by a second script that shares no code with the first | 0 names and 0 files in two parts |
| npm changed the benign scripts | npm adds `node-gyp rebuild` to the registry's copy of a package with a `.gyp` file | Removed from 683 packages; 670 had no other script and were left out |

## The balancing problem

Both sides are counted from the same number of symbols. The benign scripts hold so little text
(28 to 31 KB in four parts) that this cut every malware script to its first 19 to 21 bytes. The
counting log showed it before any score was opened. The setting stayed as agreed and decides the
result; a second version that counts all scripts whole was added at that point as secondary:

| Script model | Missed malware caught, both models | Script model alone | Benign scripts flagged |
|---|---|---|---|
| Balanced (decides) | 219 of 498 | 189 of 207 | 8 of 1,302 |
| Whole (secondary) | 223 of 498 | 193 of 207 | 8 of 1,302 |

They hardly differ: how a script begins is already enough. That also limits what can be claimed: the
deciding model learned how malicious scripts start, not what they do. Two of its five thresholds
are close to 0 (0.002 and 0.03), so they may shift with other data. JavaScript is not affected; there a
package is only cut above roughly 7,000 tokens.

## Check by time

Models counted from malware published before 2026-03-18, thresholds set on the slice from
2025-12-09 to that date, then scored on newer malware that shares no name or file with anything
counted:

| | Malware caught | Benign flagged |
|---|---|---|
| **Newest malware that Stage 1 is known to miss, both models** | **35 of 111** (31.5%; 23.6–40.7%) | |
| All newest malware, both models | 477 of 1,578 (30.2%; 28.0–32.5%) | |
| … install scripts | 200 of 235 (85.1%) | 1 of 249 |
| … JavaScript | 277 of 1,395 (19.9%) | 2 of 364 |

On the packages that matter, the models catch less than in the five-part test (31.5% against
44.0%). The script model holds on newer malware. Apart from the first line, the figures include
malware that Stage 1 may already catch. The benign packages have no publish dates in the references, so they are one of
the five parts instead.

## How it works

- **Symbols.** JavaScript is read as the AST token stream of v13 (141 different tokens), install
  scripts byte by byte.
- **Prediction.** PPM with escape method C, blended: the probability after the longest context seen
  is mixed with that of shorter ones. The probabilities of all symbols add up to 1 in every context
  ([test](../../tests/symbol_probability_test/symbol_probability_check.c)), so the scores are bits.
  There are no learned weights.
- **Score.** Bits under the benign model minus bits under the malware model, summed over the best
  window of the package and divided by the window length.
- **Five parts.** Count on four, score the fifth. Packages that share a name or a file stay
  together. The threshold, longest context and window come from the four counted parts only, at 0.6%
  benign flagged there.

## Cost

| | JavaScript | Install scripts |
|---|---|---|
| Counted per side, four parts | 6.1 to 6.6 million tokens | 28 to 31 KB |
| Counting and scoring one part | 5 to 6 s | under 1 s |
| Both tables in memory | 96 MiB | 4 MiB |

All five-part runs together take one minute on the server's three cores. For comparison, loading
the Stage 1 references takes 88 s and 1.5 GiB (v14). The scan time inside the scanner is not
measured.

## Limits

- **"Missed" means missed in v13's calibrate run**, where a package's own name was left out of the
  references. Other members of its family may have been counted under other names.
- **One sample.** The 498 come from the same collection as the counted malware.
- **The benign scripts are not an average of npm.** Nearly all were found by keyword search, partly with words such as `postinstall`, `native`
  and `prebuild`. Names on OpenSSF's malware list were not excluded, because fetching that list was
  not approved. At least 3 of the 8 flagged ones look like someone's test or demo by name; one of
  them, `test-preinstall-echo`, sends a request and writes the user's id to a file.
- **On benign scripts that are new to the model, the 1% limit is not shown.** Only 640 of the 1,302
  have a text that no other part holds. All 8 flagged ones are among them: 1.3% (0.6–2.4%).
- **Packages are not independent.** The 219 have 200 different names, so the intervals are somewhat
  too narrow.
- **The order of events cannot be proven from outside.** The spec, the settings and the secondary
  model were committed before the scores were opened, but only pushed afterwards. The log of the very
  first run was overwritten by the second, which gave the same 30 score files byte for byte.
- **Install commands that only start a local file** (`node install.js`) are not judged.
- **Obfuscated and large benign JavaScript is missing**, see above.
- **An attacker who knows the tables** can write a script that looks benign, for example by moving
  the command into a `.js` file.
- The six test sets and the 600 held-out benign packages were not used.

## What went wrong on the way

- An independent review of the code before the first run found that balancing dropped every script
  between the cap and 512 bytes, that npm's own `node-gyp` line was counted as the author's, and
  that the check by time let related packages through. All were fixed before any score existed.
- The first exclusion list for the benign download held no name from the malware index. It was
  corrected before any benign package was fetched.

- An independent review of the result recomputed the counts and intervals from
  [`details.json`](results/primary/details.json), confirmed the pass and asked for most of the limits
  above. Its question about simpler rules led to the comparison with the scanner's own rule.

The build, the tests and the sanitizer run are in [`checks.log`](results/checks.log).

## Reproduce

On the server, with the p100 references in `~/pg-curve/` and v9's index in `~/packguard-data/v9/`:

```bash
bash experiments/v15/scripts/build.sh ~/pg-count/bin
python3 experiments/v15/scripts/fetch_benign_scripts.py --source search --jobs 20 --out ~/pg-count/scripts-data ...
for step in prepare folds time judge; do bash experiments/v15/scripts/run_all.sh $step; done
```

`fetch_benign_scripts.py` runs once with `--source popular` and once with `--source search`. The
seed of the parts is 1. A second run gave the same scores byte for byte. npm's answers change over
time, so [`benign_scripts.csv`](results/primary/benign_scripts.csv) lists the packages and versions
used.
