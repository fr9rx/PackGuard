# v20: names that stay visible, and points for telling words

The spec is [`specs/stage1-fixed-names.md`](../../specs/stage1-fixed-names.md). This file was written and pushed before the first score was opened; results are added below the
line "Results" and change nothing above it.

## Settled before the first score

### Which names stay visible

`scripts/list_names.js` asks Node and a browser for the names they define, `scripts/list_programs.ps1` and Debian's package lists give the programs, and
`scripts/choose_names.js` turns both into `src/platform_names_data.c`. No malware is involved.

- Read from Node 26.13.0 on Windows, Node 20.19.2 on Linux and Chrome 159.
- Chosen by hand are whole modules, interfaces and globals per kind of the spec (network, files, processes and commands, the computer, running code, encoding), never
  single names of them. That gives 929 names, 66 of them real global variables, and 59 module names.
- A name that the language or a module for general use (events, stream, util, path, assert, console, timers, url) defines too stays hidden, for example `on`, `write`,
  `resolve` and `toString`. The exceptions are `exec` and `hostname`, which the spec names itself, and the language's own names for encoding, such as `fromCharCode`.

**A name counts by where it stands**, because an author can call a variable `exec` but cannot rename a property of `os`:

| Place | Visible |
|---|---|
| after a dot, as a key of an object or pattern, as an imported name, in `a['name']` | all 929 names |
| alone | only the 66 globals, such as `fetch` and `eval`; everything else there is a variable |

The 54 words that were always kept stay as they were. A variable that shares its name with a global (`const crypto = require('crypto')`) stays visible although it could be
renamed. That is a known gap.

### Strings

`string_token()` in `src/platform_names.c` decides in this order; everything else stays `S`:

1. `"child_process"`: the exact name of a built-in module, without `node:`.
2. `"WEB"`: starts with http, https, ws, wss or ftp, or is a host name under com, net, org, edu, gov or mil.
3. `"SECRET"`: holds the path of a file or folder in which a known tool keeps keys or passwords (npm, Yarn, PyPI, netrc, git, OpenSSH, AWS, Azure, kubectl, Docker, GnuPG,
   PostgreSQL, MySQL, Vault, Terraform, shell histories, `.env`, `/etc/passwd`, `/etc/shadow`).
4. `"IP"`: an IPv4 or IPv6 address.
5. `"CMD"`: starts with one of 1,634 programs that Debian, Windows or Node bring and has an option, path, variable, shell operator or address after it.

### Length

Visible names make the text longer. The minimum of 256 bytes (`-M`) and the 16 bytes of a repeated block are therefore compared with `plain_length()`, the length the same
text has with all names hidden. For every file, hiding the names again gives exactly the old text of the syntax tree; `tests/plain_length_test` checks that.

### Part 1

- Old and new view are measured in one run on the packages of v13's calibrate sample (`src/measure_views.c`): 2,000 malware and 1,949 harmless ones, each without its own
  name in the references, rule R1, the limits of `--mode known`. The raw view does not change. It is measured again only where the old view flags a package and the new one
  does not, and for about 1 package in 32 as a check of v13's numbers.
- The count model is counted again on the new text in v15's five parts with the same rule for its setting (at most 0.6% of the harmless packages inside the counted parts).
  With more than 253 words a word needs 16 bits, so only order 3 is tried, with windows of 64, 256 and 1,024 tokens.
- The model of install scripts is v19's and reads no JavaScript. The grammar model stays on the old text and is not counted again.
- Pass: at least 20 below the old view's malware and at most 19 above its harmless packages, all three checks together. With v19's numbers that is 1,697 and 153.

### Part 2

- **Words:** the visible names, the module names, the four kinds of strings, and `require`, `module`, `exports`, `process`, `console`, `Buffer`, `global`, `window`, `document`.
  Words of the language never count. They are read from the syntax tree before repeated blocks are dropped, once per package.
- **Shares** are taken over unrelated groups (v15's groups of packages that share a name or a file) of packages with JavaScript, each as (n + 0.5) / (groups + 1), so a share of 0
  gives no endless points. A word needs at least 5 groups, both sides together. Words with 0 points or fewer are dropped.
- **Tried:** leaving out words with fewer than 0, 2 or 4 points, and budgets of 0.1%, 0.2%, 0.3% and 0.6% of the harmless packages. The strictest budget at which a setting
  still catches 24 missed packages inside the four counted parts wins, and there the setting that catches the most; if none does, 0.6%.
- For every part, words, points, setting and threshold come from the other four, and the threshold from scores that leave out a second part.
- Pass: at least 20 packages that everything else misses, at most 19 harmless ones more, and at most 33 of the 591 packages that start a file at install. Those 591 are scored
  with the points that would ship, counted over all five parts.

### Measured as well, decides nothing

- **New harmless packages:** up to 1,000 names drawn at random from all 4,777,506 npm names (seed 20), with false alarms by package size.
- **New malware: there is none.** DataDog lists 25,267 packages in `malicious_intent`. 24,855 are in the index of November, the other 412 are over 20 MB and were left out then
  too, and no package is dated after 2026-10-12. No other source was approved.
- **Renamed malware:** 300 malware packages of the calibrate sample (seed 20) with 512 to 65,536 bytes of JavaScript, as in v13's test with real tools, whose files terser
  renames without any other change (`compress: false`, `mangle: {toplevel: true}`). Properties, modules and strings stay, as in code that still has to run. Counted is how many
  are still found when the original is a reference.
- **Rewritten by real tools:** v13's targets, with both views.
- **The six test sets**, once, at the end.
- **Cost:** time and memory of the same scan before and after.

## Results

Each part was judged once, against the limits of the spec. The old view measured exactly as v19 did (1,717 and 134), so the limits did not move.

| Part | Must catch | Result | May flag | Result | |
|---|---|---|---|---|---|
| 1. Names that stay visible | 1,697 of 2,000 | **1,753** (87.7%; 86.1–89.0%) | 153 of 1,949 harmless | **152** (7.8%; 6.7–9.1%) | **passed** |
| 2. Points for telling words | 20 packages that everything else misses | **13 of 247** (5.3%; 3.1–8.8%) | 19 more of 1,949 harmless | **9** (0.5%; 0.2–0.9%) | **failed** |
| | | | 33 of 591 that start a file at install | **26** (4.4%; 3.0–6.4%) | |

So by the spec, in known mode:

- **`--fixed-names` is on**, in a scan and in `calibrate`;
- **`--word-points` is off** and stays behind its switch in the scanner and in the app.

**The most important limit: part 1 passed by one harmless package, and it really does flag more of them.** On the six test sets, which decide nothing, it is 44 instead of 34 of 600 harmless packages, with no malware gained
([below](#the-six-test-sets)).

## Part 1: names that stay visible

| | Names hidden (v19) | Names visible (v20) |
|---|---|---|
| Malware caught by distance | 1,502 | 1,531 |
| … and by the count model only | 31 | 37 |
| … and by the model of install commands only | 184 | 185 |
| **Malware caught** | **1,717 of 2,000** (85.9%; 84.3–87.3%) | **1,753 of 2,000** (87.7%; 86.1–89.0%) |
| Harmless flagged by distance | 121 | 141 |
| … and by the count model only | 13 | 11 |
| **Harmless flagged** | **134 of 1,949** (6.9%; 5.8–8.1%) | **152 of 1,949** (7.8%; 6.7–9.1%) |

Both views judged the same packages, so what counts is which verdicts changed:

| | Only with visible names | Only with hidden names | Difference | Chance alone (McNemar) |
|---|---|---|---|---|
| Malware caught | 47 | 11 | +1.8 points (1.1–2.5) | p = 0.000002 |
| Harmless flagged | 33 | 15 | +0.9 points (0.2–1.6) | p = 0.013 |

- **The gain is real, and so, probably, is its price**: about 1 more false alarm in 100 harmless packages. The rise comes from the distances, not from the count model. Packages of one campaign are not independent, so both p-values are too
  small. This paired test was worked out afterwards and decides nothing.
- **The limit was 153.** Another sample of the same size could have failed.
- What the 33 newly flagged packages have in common was not looked at. Changing something because of them would have been a change after the result.
- The setting of the count model was chosen inside every part. Four of the five chose windows of 1,024 tokens, one chose 256. Counted over all five parts for shipping, the same rule chose **order 3, window 256, limit 0.6866** ([`setting.json`](results/setting.json)). The numbers
  above therefore judge the method; the shipped setting itself is judged only by the sets further down.
- Shipped: 873 different tokens, 211,681 different runs, 854,579 bytes packed in `src/fixed_model_data.c`.

Files: [`part1.json`](results/part1.json), per package [`views.csv`](results/views.csv).

## Part 2: points for telling words

| | |
|---|---|
| Missed by everything else next to the visible names | 247 of 2,000, of which 230 hold JavaScript |
| Caught by the points | **13**, from 10 unrelated groups |
| More harmless packages flagged | 9 of 1,949 |
| With the points it would have been | 1,766 of 2,000 malware, 161 of 1,949 harmless |

- **No setting reached the aim inside the counted parts.** The rule asked for 24 missed packages caught there. The best had 10 to 12, so in every part the loosest budget (0.6%) was taken.
- **The settings are not stable**: four parts chose words with at least 4 points and limits between 5.1 and 5.9, the fifth chose words with at least 2 points and a limit of 24.4.
- **On the 591 packages that start a file at install, large ones are flagged more often**: 2 of 138 up to 10 KB, 4 of 235 up to 128 KiB, 7 of 105 up to 1 MB, 13 of 113 above ([`starters.json`](results/starters.json)). A large program holds more different words and gathers more points.

Eleven words are left, counted over all five parts ([`points.csv`](results/points.csv)). Above 5.3963 points together a package is flagged, so the first five are enough alone:

| Word | Points | Word | Points | Word | Points |
|---|---|---|---|---|---|
| `getServers` | 8.21 | `"dns"` | 5.49 | `setAutoPadding` | 4.17 |
| `userInfo` | 7.88 | `loadavg` | 4.79 | `scryptSync` | 4.09 |
| `freemem` | 7.55 | `uptime` | 4.46 | `networkInterfaces` | 4.06 |
| `totalmem` | 5.59 | `execSync` | 4.45 | | |

**The examples of the spec are not among them.** In all, 247 words have points, but only those with at least 4 were kept, which malware uses 16 times as often as harmless code. Harmless code uses the famous ones too much for that (4,018 malware and 1,949 harmless groups with JavaScript):

| Word | Malware groups | Harmless groups | Points |
|---|---|---|---|
| `hostname` | 49.9% | 4.2% | 3.58 |
| `homedir` | 20.8% | 1.8% | 3.47 |
| `"SECRET"` | 14.3% | 1.5% | 3.24 |
| `"CMD"` | 27.1% | 3.2% | 3.06 |
| `"child_process"` | 43.2% | 6.0% | 2.84 |
| `exec` | 20.6% | 11.8% | 0.80 |

And some of the eleven stand on little: `getServers`, `freemem`, `setAutoPadding` and `scryptSync` occur in no harmless reference at all, the last two in only 18 and 17 malware groups. How rare they are in large harmless programs, these references cannot say.

## The six test sets

Scored once, at the end, with the scanner that ships, in full scans of all 2,446 packages ([`tests.json`](results/tests.json)):

| | v19 | As shipped (v20) | With the points as well |
|---|---|---|---|
| Malware caught | 1,822 of 1,846 (98.7%) | **1,822 of 1,846** (98.7%; 98.1–99.1%) | 1,822 |
| … that shares nothing with the references | 643 of 662 (97.1%) | **643 of 662** (97.1%; 95.6–98.2%) | 643 |
| Harmless flagged | 34 of 600 (5.7%; 4.1–7.8%) | **44 of 600** (7.3%; 5.5–9.7%) | 44 |

**On these sets the visible names bring nothing and cost ten false alarms.** The distances find exactly the same 1,802 malware packages as before. Of the harmless ones 11 are newly flagged and 1 no longer is (p = 0.006), all by distance:
`ansi-art`, `breaklimit`, `byu-jwt`, `chion`, `color-spinner`, `jwt-forge-mcp`, `mozjpeg`, `panta82-emoji-mart`, `pick-random-cli`, `prettier-diff` and `trace-log-mcp`; the one that is clean now is `@hey-api/openapi-ts`.

That no malware is gained was to be expected: 24 of the 25 packages missed before v19 have an install script, which this version does not touch. The false alarms confirm what part 1 showed on its 1,949. By the spec these sets decide nothing, so the default stays as part 1 left it.
What to do about the false alarms is open. One thing to look at first: the limits of the normalised view (0.65, margin 0.07) were chosen in v6 for text with hidden names and were not chosen again.

### What the checks without references find by themselves

The two count models and the points never look at a reference. This was not planned, decides nothing, and was summed up from the same scan ([`tests_alone.json`](results/tests_alone.json)):

| | All malware (1,846) | Sharing nothing with the references (662) | Harmless (600) |
|---|---|---|---|
| Count model of JavaScript, hidden names (v17) | 160 (8.7%) | 14 (2.1%) | 2 |
| … with code shapes (v18) | 295 (16.0%) | 56 (8.5%) | 4 |
| **… visible names (v20)** | **708 (38.4%)** | **335 (50.6%; 46.8–54.4%)** | 3 (0.5%) |
| Points for telling words, off by default | 856 (46.4%) | 383 (57.9%; 54.1–61.6%) | 2 (0.3%) |
| Both count models | 836 (45.3%) | 443 (66.9%; 63.2–70.4%) | 3 (0.5%) |
| Both count models and the points | 1,128 (61.1%) | 496 (74.9%; 71.5–78.1%) | 4 (0.7%; 0.3–1.7%) |

**This is the largest effect of this version, and today's scanner does not profit from it**, because the distances find these packages too. It matters for a mode without references. Three warnings: the counts come from all references, so quote only the column of the 662; these sets are no time split, and how much of it holds for
malware that is newer than everything counted has not been measured; and the 600 harmless packages are kind to these checks, because they hold no install scripts and at most 128 KiB of JavaScript. Of the 591 packages that start a file at install the points alone flag 26. It also explains why the points fail as an addition: of the 856 packages they flag, other checks flag every single one.

## New harmless packages from npm

1,000 names drawn at random from all of npm, of any size. The new scanner read all of them ([`new_all.json`](results/new_all.json)), the old one the 960 of up to 10 MB ([`new.json`](results/new.json)). The size is that of all files unpacked:

| Unpacked | Packages | Flagged, v19 | Flagged, v20 as shipped | Points alone (off) |
|---|---|---|---|---|
| up to 10 KB | 285 | 22 (7.7%) | 22 (7.7%; 5.2–11.4%) | 1 |
| up to 128 KiB | 393 | 46 (11.7%) | 48 (12.2%; 9.3–15.8%) | 4 |
| up to 1 MB | 185 | 57 (30.8%) | 52 (28.1%; 22.1–35.0%) | 1 |
| up to 10 MB | 97 | 45 (46.4%) | 46 (47.4%; 37.8–57.3%) | 5 |
| **together** | **960** | **170 (17.7%)** | **168 (17.5%; 15.2–20.0%)** | 11 |
| over 10 MB | 40 | not measured | 20 (50.0%; 35.2–64.8%) | 6 |

- **The comparison leaves out the 40 largest packages.** The old scanner's run on them was stopped on the server after more than four hours, when another job used up the memory, and nothing of it was saved. It was not repeated, because it decides nothing. No result of it was seen.
- **Here the visible names do not raise the false alarms:** 15 packages are newly flagged and 17 no longer are (p = 0.86). On the calibrate sample and on the 600 there was a rise, so the three sets do not agree. All 1,000 have any size, and most of what changed for the better is above 128 KiB. A small rise for small packages is still likely.
- **The false-alarm rate on npm is far higher than on the 600 test packages.** Of all 1,000 the new scanner flags 188 (18.8%; 16.5–21.3%), and of the 137 over 1 MB nearly every second one (66). On the 960 that both read, v19 flags as many, so it is no matter of v20. The 600 hold at most 128 KiB of JavaScript, and up to 128 KiB unpacked it is 70 of 678 (10.3%; 8.3–12.8%).
  A large package has more chunks, and a single close one is enough.
- Nobody looked at the flagged packages one by one, so "harmless" is what npm's names promise, not something that was checked.
- The points alone would add 4 packages to the 188.

## Renamed malware

300 malware packages whose own variables `terser` renamed, with the originals among the references ([`new.json`](results/new.json)): **292 of 300 before and after** (97.3%; 94.8–98.6%), the same packages, all by distance. The count model alone recognises 138 of them instead of 68, because the names that matter cannot be renamed. The points would add 2.

## Rewritten by real tools

v13's 200 malware and 200 harmless packages, as shipped ([`tools.json`](results/tools.json)). v19 was not run on them, so the comparison is with v17, and what v19 added counts in:

| Rewritten by | Malware caught, v17 | v20 | Harmless flagged, v17 | v20 |
|---|---|---|---|---|
| nothing | 200 | 200 | 6 | 8 |
| `terser` | 199 | 198 | 12 | 11 |
| `esbuild` | 199 | 198 | 10 | 8 |
| `javascript-obfuscator`, default | 200 | 200 | **200** | **200** |
| `javascript-obfuscator`, high preset | 200 | 200 | **200** | **200** |

Nothing here moves by more than chance. **Harmless code from the obfuscator is still flagged every time**, and the count model does it alone: 200 of 200 in both presets.

## Cost

On the server ([`cost.json`](results/cost.json)). With one tiny reference and one thread, only reading and judging a package counts; with all references and three threads, comparing it counts too:

| | 200 packages, one tiny reference | Peak memory | 40 packages, all references | Peak memory |
|---|---|---|---|---|
| v19 | 151 ms each | 98 MiB | 7.9 s each | 1,580 MiB |
| Both off | 145 ms | 98 MiB | 7.3 s | 1,576 MiB |
| **Visible names (as shipped)** | **143 ms** | 98 MiB | **7.3 s** | 1,636 MiB |
| Points | 149 ms | 99 MiB | | |
| Both on | 144 ms | 99 MiB | 7.7 s | 1,589 MiB |

Two rounds of the same setting differ by up to 26%, more than the settings differ from each other. So neither part has a cost that this could measure. **The program grows a lot**: from 1,218 KB to 2,240 KB on Linux and from 1,388 KB to 2,335 KB on Windows, nearly all of it the second count table.

## How it was checked

On the scanner that ships ([`checks.sh`](scripts/checks.sh)):

| | |
|---|---|
| New tests | kept names, kinds of strings, points, the count model against a calculation of its own, calibrations of the other view: all pass on Linux under AddressSanitizer and UBSan, and on Windows with traps, except `count_model_score_check`, which needs a function that only Linux has |
| Old text from the new | 1,206 texts, whole and damaged, three times: hiding the names again gives exactly the old text |
| Older tests | all pass on both systems. In an earlier round, next to other work, four time limits were exceeded under the sanitizers, and in the last round none |
| Hostile packages | 22 packages made to keep the new parts busy: at most 2.0 s and 45 MiB each |
| Real packages | 143 reports each under ASan with UBSan, the same with `--clean both`, and under ThreadSanitizer: nothing found |
| Both switches off | 60 of 60 reports identical to v19's against all references, apart from `seconds` ([`same_both_off.json`](results/same_both_off.json)) |
| Scanner against the counting tools | 247 packages, the same score of the count model and the same points for each |
| Windows app | builds and is installed; its tests pass, among them eleven that compare pictures of the window |
| Review | one independent review against the spec, three rounds. Its last findings are fixed; the two known gaps above stay |

## Found by the review

An independent review read the code against the spec before any result was known, and once more afterwards. Six findings came first:

| Finding | |
|---|---|
| A stopped measurement could go on with the results of another scanner | fixed: `score_sets.py` notes program, options and references and refuses to mix |
| The report said `names: fixed` when nothing read fixed names (`--mode new`, or `--grammar 1` without a view) | fixed |
| The test of the new count model checked too little | rewritten: it compares every score with one worked out from the probabilities |
| A comment of two lines where the project allows one | fixed |
| **In the normalised view a variable in a list inside a block stays visible** (`function f() { var a, exec, b; }`), against the table above | **left as it is** |
| **In the normalised view `${` in a template string counts as a shell variable**, so `` `Date must be ${x}` `` becomes `"CMD"` | **left as it is** |

The last two were left before a single score was known, because the settings were already public and the spec forbids changes after that. The syntax tree, and with it the count model and the points, has neither error. But it gives a template string with `${` no kind at all, so it also misses the command in `` `curl ${x}` ``. The first finding touches 4 of 2,111 real files that were checked.
The second look found two gaps in the measuring scripts (the shipped setting was missing from one cost table, and a failed comparison did not stop the run). Both are fixed; no result had come from them. The third compared the texts with the result files and found eleven wrong or
incomplete statements, among them that the 4 of 600 above needed their warning.

## Limits

- **More false alarms** with visible names: 152 instead of 134 of 1,949, one below the limit, and 44 instead of 34 of the 600 harmless test packages. On 960 random packages from npm there was no rise. The limits for distances were not chosen again for the new text.
- **Large packages are flagged far too often**: about every second one over 1 MB. Between 1 and 10 MB v19 does the same; above 10 MB it was not measured.
- Both gaps of the normalised view above.
- A variable that shares its name with a global (`const crypto = require('crypto')`) stays visible although it can be renamed, and so does a method that an author calls `exec` or `connect` in a class of their own.
- **Hidden names show up only after `--clean`**: `os['host' + 'name']` and names from an obfuscator's table. `--clean` is off by default.
- The points were counted on harmless packages of at most 128 KiB, and they flag large harmless programs more often. That is one more reason to leave them off.
- `--grammar 1` still reads the text with hidden names, because its rules were found there.
- A `calibration.json` from before v20 was measured with hidden names. A scan that uses it warns and goes on, as it does for `--clean`. Calibrating again fixes it. The k-nearest rules and the threshold of the AST view were not measured again with visible names.
- No new malware could be tested, because there is none in the source that was approved.
- Already there before v20: an unfinished regular expression repeated many times (`=/[`) takes quadratic time, about 21 s for 400 KB, and a file of some 30 almost identical functions gets no count score, because all its blocks are dropped as repeats.

## Reproduce

On the server, with the folders of v13 to v19 in place. Each long step runs in its own tmux session with a memory limit:

```bash
node experiments/v20/scripts/list_names.js <out.json> [node]   # on Windows with Chrome, on Linux with "node"; list_programs.ps1 for Windows' programs
node experiments/v20/scripts/choose_names.js experiments/v20/results src/platform_names_data.c experiments/v20/results/names.csv
bash experiments/v20/scripts/build.sh measuring <bin> <folder liblzma is installed in>
node experiments/v20/scripts/rename_malware.js <v13's tools> <v13's packages.csv> <malware references> <out>
for step in fetch_malware fetch_benign corpus folds views; do bash experiments/v20/scripts/run.sh start $step; done
bash experiments/v20/scripts/run.sh run part1
VIEW=fixed bash experiments/v20/scripts/run.sh run part2
bash experiments/v20/scripts/run.sh run ship          # writes both tables that the scanner is built with
bash experiments/v20/scripts/run.sh start all         # everything that decides nothing, and the 591 packages
bash experiments/v20/scripts/checks.sh all            # tests, sanitizers and hostile input
```
