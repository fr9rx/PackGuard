# v21: light mode

A third mode next to Known and New. It scans with two model files and no reference packages. The specs are [`specs/light-mode.md`](../../specs/light-mode.md), with the measurements of the counts, the ratio and the veto, and
[`specs/light-rules.md`](../../specs/light-rules.md), with behaviour maps, written rules and the editor.

All data stays on the server. Malware is read as text there, never installed, imported, run or unpacked to disk. What the scripts print are names, single words and counts, never code. Every job runs through `scripts/capped.sh`,
which gives it a fixed limit on its memory.

## The data

| Part | Malware | Harmless | Used for |
|---|---|---|---|
| Counted | 5,096 packages, and 577 more from a registry mirror | 13,649 packages | The model files, and every rule |
| Check set | 596, published 2026-03-14 to 05-19 | 3,000 random npm packages | Limits and every choice |
| Newest malware | 338, reported 2026-10-13 to December | - | Shows whether it holds on newer attacks. Nothing is chosen on it |
| Locked test | 2026-05-20 to 10-12 | 3,000 random npm packages | Opened once, at the end |

The parts share no package name and no file.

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
| `weigh_trial.py` | Compares ways of weighing the rules, with the scores of the other checks, without a new scan |
| `scan_table.py`, `groups.py` | What was flagged, by which check, and by group of attack |
| `scores.py`, `evidence.py` | Whether the checks do better with a limit each or with one limit on their evidence together |
| `package_facts.py` | Facts about a package that need no look at its code, such as "no readme", to try as part of its map |
| `hostile.py`, `build_tests.sh` | 62 packages made to keep the scanner busy, and all tests under the sanitizers |
| `same_modes.py` | Checks that Known and New still give the results of v20 |
| `company.py`, `company_gain.py` | Tried and left out: does a package share its author, repository, files or dependencies with known malware? |

`rules/first.txt` holds the first 35 rules that were tried, `rules/facts.txt` single facts to look at. The rules that ship are in [`rules/light.txt`](../../rules/light.txt).
