# v22: fewer rules for light mode, and Stage 2 on every package

Two questions after v21 ([`experiments/v21`](../v21/README.md)). Its last 67 rules had gained nothing, because all checks share one budget of false alarms. So: do fewer and sharper rules do as well? And light mode missed about 30% of the
newest malware for good, because Stage 2 only read what Stage 1 had flagged. So: what does Stage 2 find when it reads everything?

All data stays on the server, as in v21: malware is read as text, never installed, imported, run or unpacked to disk.

## What ships

- **47 strong rules** in place of 89 strong and 86 weak ones: [`rules/light.txt`](../../rules/light.txt). The counts and the behaviour maps are those of v21; the limits were measured again.
- **The app puts every package to Stage 2** and says Malicious when both stages flag it, Flagged when one does, Harmless when neither does ([`specs/app-stage2-every-package.md`](../../specs/app-stage2-every-package.md)).

Both are the owner's decisions. The 47 rules catch a little less than the 175 of v21 did, and the owner chose them knowing that.

## The 47 rules

**How they were chosen.** All 136 rules of v21, before they were weighed, were tried on 5,096 malware packages and on 107,877 harmless ones, more than twice as many as in v21 (`try_all.sh`). Then rules were added one by one, always the one that finds
the most new malware names for each harmless package it flags, as long as it finds at least 3 names and at least one per harmless package (`sharper.py --worth 1 --budget 0.5`). Each rule may be tied to packages that do little else; 34 of the 47 are.

Together they match 81.5% of the malware they were chosen on and 389 harmless packages (0.36%). To see whether that holds for other packages, sets were first chosen on one half of the harmless packages and judged on the other half:

| Set | Harmless flagged, half they were not chosen on | Check set, malware at 2% | Newest malware at 2% |
|---|---|---|---|
| Rules of v21 (85 strong, 85 weak) | 1.06% | 88.4% | 71.3% |
| The same, strong ones only | 0.86% | 88.2% | 70.8% |
| 65 strong | 0.64% | 87.7% | 71.8% |
| 55 strong | 0.50% | 87.4% | 71.7% |
| 45 strong | 0.35% | 87.5% | 69.9% |
| 35 strong | 0.20% | 87.3% | 69.4% |

The last two columns are light mode as a whole, with limits from one half of the check set and judged on the other half. So they are not the numbers of a scan. The differences are small: one point of the newest malware is 3 packages. Weak rules
gained nothing in any row, so none ships.

**A real scan with them**, limits measured on the check set:

| | Check malware, 596 | Harmless, 3,000 | Newest malware, 338 |
|---|---|---|---|
| Strict file, 2% (usual) | 526 (88.3%) | 59 (2.0%) | 237 (70.1%) |
| Strict file, 1% | 522 (87.6%) | 29 (1.0%) | 229 (67.8%) |
| File that ships, 2% (usual) | 528 (88.6%, not fair) | 60 (2.0%) | 249 (73.7%) |
| v21 for comparison: strict file, 2% | 532 (89.3%) | 60 (2.0%) | 241 (71.3%) |
| v21 for comparison: file that shipped, 2% | 535 (89.8%, not fair) | 60 (2.0%) | 244 (72.2%) |

The strict file knows none of the 577 packages that were added late, which is why only its numbers for the check set are fair (v21, "The strict file").

**Flagged by the rules although no rule matched.** In the check set the rules flag 13 harmless packages, not the 7 that the trial showed. The other 6 match no rule: a limit ended the search in them early, and the scanner then flags the package on
purpose, because something may have been hidden behind filler.

**What the numbers can't say.** The newest malware is no longer an untouched test: its numbers were on the table when the 47 rules were chosen. And there is no new locked test. That one was used up by v21, and a new one needs malware reported after
2026-12-30. So 80.5% at 2.9%, the locked test of v21, stays the last number that nothing was chosen on, and it belongs to the 175 rules.

## Stage 2 on every package

Stage 2 v8.2 read the check malware, the newest malware and 1,583 of the 3,000 harmless packages of the check set, whether Stage 1 had flagged them or not (`stage2_all.py`, `stage2_table.py`). Stage 1 is light mode with the 47 rules at 2%, with the strict file:

| | Packages | Stage 1 alone | Stage 2 alone | Both flag it | At least one flags it |
|---|---|---|---|---|---|
| Harmless | 1,583 | 2.0% | 1.6% | 0.4% | 3.2% |
| Check malware | 596 | 88.3% | 83.6% | 80.9% | 90.9% |
| Newest malware | 338 | 70.1% | 51.2% | 45.3% | 76.0% |
| - reported before Stage 2 came out | 318 | 69.8% | 50.0% | 44.0% | 75.8% |
| - reported after it | 20 | 75.0% | 70.0% | 65.0% | 80.0% |

With the file that ships it is 73.7% for Stage 1 alone on the newest malware, 46.7% for both and 78.1% for at least one.

- **Reading everything finds more.** On the newest malware both stages together go from 70% to 76%. Before, with Stage 2 only as a filter, 45% were left as malicious.
- **"Malicious" is a strong word now.** Only 0.4% of the harmless packages get it. But only 45 of 100 of the newest malware packages get it too. 31 more show as "Flagged", so **"Flagged" is not a polite word for a false alarm.**
- **"Harmless" is no proof.** 24 of 100 of the newest malware packages pass both stages and show as harmless. The app says so in the box of the package.
- **Stage 2 alone is weaker than light mode alone** on malware that is new: 51% against 70%.

**What the numbers can't say.** The check malware is from March to May 2026 and Stage 2 came out on 2026-12-16, so it may have learned from relatives of it. Only 20 of the newest packages were reported after that day, too few to say anything.

**The app reads nearly the same.** The numbers above come from the files of a package. The app hands Stage 2 the code in Stage 1's report instead, puts the overlapping pieces of each file together again, and passes on at most 1 MiB of a file and 4 MiB of a
package, what runs first at the front. Random packages out of the table, judged both ways (`stage2_same.py`):

| | Packages | Flagged from the files | Flagged as the app reads it | Different verdict | Read only in part |
|---|---|---|---|---|---|
| Check and newest malware | 150 | 104 | 106 | 6 | 3 |
| Harmless | 210 | 2 | 2 | 0 | 9 |

20 of the harmless packages have no code that Stage 1 reads; the app shows them as "Not flagged", never as "Harmless".

**Why there is a limit.** Without one, packages with 40 MB of code and more filled the memory of the server: three parts of an earlier run of this comparison died of it, one at 6.6 GB. With it the five packages tried again, three of them the ones where a part had
died, take at most 1.8 GB and keep their verdicts (`stage2_memory.py`). The price: what lies behind the limit only Stage 1 has read. The app says so in the box of the package.

**Time.** Stage 2 took 5.6 s per package on the server (median 2.6 s, up to three at a time), about 3 s on the owner's PC. Light mode takes 0.2 s.

## The scripts

| Script | What it does |
|---|---|
| `try_all.sh` | Tries every rule on every counted package, in parts that can go on after a stop |
| `sharpness.py` | How many malware names each rule matches, how many only it matches, and how many harmless packages |
| `sharper.py` | Looks for fewer and sharper rules, compares whole sets, and writes one with `--write` |
| `real_scan.sh` | Puts rules into a malware file, measures the limits and scans the check set and the newest malware |
| `stage2_all.py`, `stage2_table.py` | Stage 2 on every package of a list, and the comparison with Stage 1 |
| `stage2_same.py` | Checks that Stage 2 says the same about the code in a report, as the app reads it, as about the files themselves |
| `stage2_memory.py` | Puts packages to Stage 2 as the app does and prints the most memory it has used |

`rules/tried.txt` holds the 136 rules that were tried, `rules/light.txt` of v21 as it was.
