# v21: light mode

A third mode next to Known and New. It scans with two model files and no reference packages. The specs are [`specs/light-mode.md`](../../specs/light-mode.md), with the measurements of the counts, the ratio and the veto, and
[`specs/light-rules.md`](../../specs/light-rules.md), with behaviour maps, written rules and the editor.

All data stays on the server. Malware is read as text there, never installed, imported, run or unpacked to disk. What the scripts print are names, single words and counts, never code. Every job runs through `scripts/capped.sh`,
which gives it a fixed limit on its memory.

## The data

| Part | Malware | Harmless | Used for |
|---|---|---|---|
| Counted | 5,096 packages, and 577 more from a registry mirror | 13,649 packages for the counts of code, 50,831 for the behaviour maps, 41,884 for the weights of the rules | The model files, and every rule |
| Check set | 596, published 2026-03-14 to 05-19 | 3,000 random npm packages | Limits and every choice |
| Newest malware | 338, reported 2026-10-13 to December | - | Shows whether it holds on newer attacks. No limit and no setting is chosen on it, but what it missed was read once, on 2026-12-29, to find signs to look for |
| Locked test | 668, published 2026-05-20 to 10-12 | 3,000 random npm packages | Opened once, on 2026-12-30, when everything else was final |

The parts share no package name and no file.

**The strict file.** 408 of the 577 packages from the mirror were reported after the check set begins, so sisters of the attacks in the check set and the locked test may be among them. Every number for those two sets therefore comes from a second
malware file without the 577: its counts, its maps and the weights of its rules know only the 5,096 older packages (`strict.sh`). The file that ships has them all. The newest malware was reported after everything counted, so there both files
are judged fairly.

**What stays unsure.** 445 of the 5,096 packages have no date and may be newer than the start of the locked test. And public reports were read for the rules, some of them about attacks of the time of the check set and the locked test. So neither
number is what a stranger would measure on the malware of next month. For that, only malware will do that is reported after the rules were finished.

**A small mismatch.** The maps in the files and the weights of the rules were made while data was followed through 5 looks at the code, and before code in constructors and methods could count as running at load. The review then found that both can be
used to hide, so the finished scanner follows data through up to 32 looks and knows constructors, methods and `f.call()`. With the last of these changes 25 of the 3,000 harmless packages of the check set match a rule more, and none matches one less. The limits were measured with the finished scanner.

## Results

**Neither goal is reached.** The spec asked for at least 95% of the locked test's malware at no more than 2% false alarms. The locked test gives **80.5% at 2.9%**. As the spec says for this case, light mode ships as an option, is not the default,
and these are the real numbers.

At the usual limits, which were set on the check set so that 2% of its harmless packages are flagged. In brackets the range that chance allows (Wilson, 95%):

| Set | Packages | Strict file, 170 rules | File that ships, 175 rules |
|---|---|---|---|
| **Locked test, malware** | 668 | **538 = 80.5%** (77.4–83.4%) | 542 = 81.1%, not a fair number |
| **Locked test, harmless** | 3,000 | **86 = 2.9%** (2.3–3.5%) | 83 = 2.8% (2.2–3.4%) |
| Newest malware | 338 | 241 = 71.3% (66.3–75.9%) | **244 = 72.2%** (67.2–76.7%) |
| Check set, malware | 596 | 532 = 89.3% (86.5–91.5%) | 535 = 89.8%, not a fair number |
| Check set, harmless | 3,000 | 60 = 2.0% | 60 = 2.0% |

"Not a fair number" means that the 577 late packages may include relatives of that malware (see "The strict file").

The locked test was opened once, on 2026-12-30, with the finished program, rules and files. Nothing was changed because of it. Counted by package name and not by version, 354 of its 436 names have a version that is caught (81.2%), so names with several versions do not
distort the number.

**Why the false alarms are higher than 2%.** The limits were chosen on the check set, to fit its 60 allowed false alarms exactly while catching the most malware. Choosing like that always flatters the set it is done on. Six checks and 175 rules add up, and on
packages that nothing was chosen on, 86 are flagged. Rules flag 54 of them, 49 without any other check. For 9 of the 86 a limit ended the search early, and 6 of these match no rule. **On packages from npm, expect about 3%.** Known mode v20 flagged 18.8% of 1,000 random packages.

By group of attack, with the strict file. The number of packages stands before the share that is caught:

| Group, packages without an install command | Locked test | Check set | Newest malware |
|---|---|---|---|
| Wallets | 52: 100% | 21: 90% | 39: 90% |
| Cloud keys | 23: 100% | 32: 100% | 9: 33% |
| Address swapping | 9: 100% | - | - |
| Staying on the machine | 8: 100% | 17: 88% | 6: 50% |
| Starts a program | 87: 95% | 24: 83% | 12: 58% |
| Download and run | 63: 94% | 48: 96% | 24: 92% |
| Exfiltration | 96: 92% | 129: 98% | 35: 91% |
| Tokens and files | 37: 78% | 62: 97% | 19: 89% |
| Phishing | 21: 71% | 5: 20% | 20: 80% |
| Remote control | 27: 70% | 18: 56% | 28: 75% |
| Hidden code | 37: 59% | 24: 71% | 50: 58% |
| Nothing telling | 45: 51% | 24: 29% | 37: 27% |
| Other use of the web | 21: 38% | 13: 69% | 37: 84% |
| No action at all | 50: 20% | 17: 41% | 7: 0% |
| **All without an install command** | **576: 78%** | 434: 85% | 323: 70% |
| **All with an install command** | **92: 98%** | 162: 100% | 15: 100% |

"Every group about 95%" is not reached either. On the check set, on which that goal is judged, 4 of the 8 groups with at least 20 packages are there: exfiltration, tokens and files, download and run, cloud keys. The groups are small, and a share of 20 packages can be off by 20 points.

**What is missed.** About half of the 130 missed packages of the locked test (63) do nothing at all or nothing telling: an almost empty file, a placeholder, a file that only loads something else. The next largest part hides its code.

**What each check adds.** On the locked test, with the strict file: rules flag 483 malware packages (57 that nothing else flags), behaviour maps 338 (20), started code 265 (3), code 168 (10), telling words 135 (1), install commands 79 (4).

**The last round of rules gained nothing.** With 67 more rules, the rules alone caught 495 instead of 453 of the check malware, but flagged 51 instead of 34 harmless packages. All checks share 60 allowed false alarms, so the limit for code had to rise from 0.14 to 0.47, and what the
rules won the counts lost: 535 instead of 538 of 596 on the check set, 244 instead of 254 of 338 on the newest malware. The spec stops work on rules at that point. The next step is fewer and sharper rules.

At other shares of false alarms, on the check set with the strict file:

| Asked for | Malware caught, of 596 | Harmless flagged, of 3,000 |
|---|---|---|
| 0.1 to 1% | 517 (86.7%) | 46 (1.5%) |
| **2% (usual)** | 532 (89.3%) | 60 (2.0%) |
| 3% | 535 (89.8%) | 86 (2.9%) |
| 5% | 540 (90.6%) | 144 (4.8%) |
| 10% | 553 (92.8%) | 285 (9.5%) |

0.1, 0.5 and 1 give the same limits, because the rules alone flag 46 harmless packages, whatever is asked for. With the file that ships it is 51, and 520 of 596 are caught.

**Speed.** A scan of one small package takes about 0.2 s from start to end and 162 MiB of memory on the laptop (i3-1315U). Known mode loads its references for 71 s and takes 1,403 MiB.

**Known and New** give the reports of v20 (`same_modes.py`): 180 of 180 packages each, 83 flagged in known mode and 68 in new mode.

## The scripts

**Collecting:** `run.sh` starts and watches the jobs on the server, `build_parts.py` makes the parts, `collect.py` gets harmless packages from npm, `more_malware.py` and `add_malware.py` get deleted malware from registry mirrors
(`mirrors_trial.py` asked first which of them still have it), `verify_light.py` checks that no part shares anything with another.

**Counting and measuring:** `grow.sh`, `more.sh`, `half_size.sh` and `both.sh` count files of several sizes. `src/veto_trial.c` writes the scores of all checks into a table, and `ratio.py`, `curves.py`, `halves.py`, `veto.py`, `classes.py`,
`checks.py`, `combine.py`, `manifests.py` and `strings_trial.py` try ways of deciding on that table. `late.py` makes the set of the newest malware. `tricks.py` counts tricks that public reports describe.

**Behaviour maps:** `src/behaviour_trial.c` and `dots.py` were the first trial, `together.py` compares limits for each check with one limit for the sum. `src/add_maps.c` with `add_maps.sh` adds maps to files that were counted without them.

**Rules**, in the order they are used:

| Script | What it does |
|---|---|
| `hard.py` | Lists the counted malware that its maps would miss if no package of its own name had been counted |
| `mine_words.py` | Finds words that many names of that malware use and hardly any harmless package |
| `digest.py`, `left_by_group.py` | Describe packages in words: what they call, short texts, what they do |
| `packguard rules --check <rules> -` | Tries rules on a list of packages, one line for each |
| `rule_table.py`, `rule_hits.py` | How many malware names and harmless packages each rule matches, and which ones |
| `still_missed.py` | Lists the counted malware that neither its map finds, when nothing of its own name is counted, nor a rule, by group of attack. `hard.py` did this before maps held facts |
| `hidden_signs.py`, `identity.py` | How often code is hidden in a certain way, and how often a package pretends to be another one, on both sides |
| `set_points.py` | Gives every rule the weight that the counts say. With `--alarms` rules may be strong that are wrong more often than once in 5,000, those first that catch the most malware for each harmless package |
| `with_rules.sh` | Puts rules into the malware file, measures the limits again and scans whole sets |
| `next_rules.sh`, `retry.py` | One round of rules from start to end: try them on every counted package, weigh them, make the maps again, measure. `retry.py` tries only the rules that changed |
| `all_maps.sh`, `weigh_all.sh` | The same in two halves: the first makes the maps of every finished batch, the second tries all rules on every counted package, weighs them and measures. `weigh_again.sh` tries them only on packages that are new |
| `try_changed.py`, `changed_round.sh` | Brings the answers for all counted packages up to date after rules were added or changed, by trying only those, and tries all rules on harmless packages collected since |
| `last_round.sh` | Weighs the rules with the answers of `changed_round.sh`, makes the maps of every finished batch and measures |
| `strict.sh` | Measures with a malware file that knows none of the 577 packages from the mirror, see "The data" |
| `locked_test.sh` | Opens the locked test once, with the finished files. It refuses to run a second time into the same folder and records what it was run with |
| `weigh_trial.py` | Compares ways of weighing the rules, with the scores of the other checks, without a new scan |
| `scan_table.py`, `groups.py` | What was flagged, by which check, and by group of attack |
| `scores.py`, `evidence.py` | Whether the checks do better with a limit each or with one limit on their evidence together |
| `package_facts.py` | Facts about a package that need no look at its code, such as "no readme", to try as part of its map |
| `hostile.py`, `build_tests.sh` | 130 packages made to keep the scanner busy or to hide something behind filler, and all tests under the sanitizers |
| `same_modes.py`, `same_light.py` | Check that Known and New still give the results of v20, and that light mode gives those of an earlier build |
| `company.py`, `company_gain.py` | Tried and left out: does a package share its author, repository, files or dependencies with known malware? |

`rules/first.txt` holds the first 35 rules that were tried, `rules/facts.txt` single facts to look at. The 136 rules of v21, before they were weighed, are in [`../v22/rules/tried.txt`](../v22/rules/tried.txt). Since v22 a choice of 47 of them ships, in [`rules/light.txt`](../../rules/light.txt).
