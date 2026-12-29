# Spec: behaviour maps, rules and the rule editor

Status: **rules and editor confirmed by the owner on 2026-12-29; behaviour maps added by the owner the same evening. In progress.** Branch: `stage1/light-mode`.

This belongs to [`light-mode.md`](light-mode.md). Its limits, its data parts and its list of when to stop and ask hold here too.

## Goal and why

Light mode catches 98% of malware with an install script, but only about half of the malware that acts when it is loaded or called. More packages of the same kind do not change that. The count model has three
blind spots there:

- it judges windows of 128 tokens, so it never sees that what is read in one place is sent away in another;
- each piece alone (read a file, send a request) is in thousands of harmless packages too, so the harmless file cancels it out;
- it only sees that there is a string, not that it says `discord.com/api/webhooks`.

The owner compares it to a judge who looks at one scene of a case, forgets it, looks at the next, and finds every scene harmless. Connected, they show the crime.

## Behaviour maps

A map says what the code of a package does and how that hangs together. It is made from the syntax tree, without running anything:

- **actions:** what is read, sent, run, written, decoded, and so on, and which run as soon as the file is loaded;
- **kinds of text:** what a string is, such as the path of a wallet, a chat webhook, a paste site or a hidden address. The text keeps its place, so it is known what it is used for;
- **flows:** whose result goes into what, through variables, functions, callbacks and object fields.

`packguard light` makes the map of every package it counts and stores the maps in the file. A scan makes the map of the package and looks for the most similar ones in both files: how much more it is like the nearest malware
maps than like the nearest harmless ones. Likeness is the number of actions and flows that two maps share, divided by how many they have together. So the two sides stay apart, the harmless file stays the veto, and nothing
is learned beyond counting.

First measurement, 2026-12-29 (`experiments/v21/src/behaviour_trial.c`, `scripts/dots.py`): 60 actions and kinds of text, 5,096 malware and 13,649 harmless maps, 577 more malware maps for the newest malware. Malware caught where
2% of harmless packages are really flagged, as the mean of 6 random halves:

| | Check set, 596 | Without an install script | Newest malware, 338 | Without an install script |
|---|---|---|---|---|
| Light mode without maps | 83.0% | 48.3% | 55.9% | 42.3% |
| **With the likeness of the maps** | **86.6%** | **60.4%** | **66.9%** | **57.0%** |

Comparing whole maps is what works. Adding up points for single actions and flows gained nothing (82 to 83% and 54 to 55%). Single actions without flows gained about half as much as with them. How many near maps are used (1 to 10), and
whether rare actions weigh more, moves the result by about 1 point on the check set and up to 3 on the newest malware, so the plain form with 5 is used.

## Rules

- **Written rules** in the style of YARA: name, group, a description, what to look for, and a condition. A rule can ask for texts, for patterns, for actions of the map and for flows between them.
- They are stored **inside the malware file**, can be written to and read from a plain text file, and anybody can add their own.
- **A strong rule flags a package alone, a weak one adds points.** A shipped rule is strong when at most 1 in 5,000 counted harmless packages has it. For a rule of their own, users decide.
- A report names every rule that matched, its group and the file.
- **Where the shipped rules come from** (changed by the owner on 2026-12-29): what the model that builds this knows about attacks on npm, public reports from the web, and the malware that is counted. Every rule stays only
  if it holds on counted malware and counted harmless packages.
- **Never from the check set or the locked test.** Rules describe behaviour, not the address or name of one attack.

## The editor

A new page in the PackGuard app, next to Calibrate: open a malware file, see its rules by group, add, change, delete and switch off rules, test them on a package or a folder, save. Mistakes in a rule are shown with
their line. The command line can do the same.

## Groups of runtime attacks

Tokens and files; cloud keys; wallets and keys given to an API; address swapping in the browser; download and run; remote control and key logging; staying on the machine; hidden code; phishing and redirects; bad
dependencies; native programs; plain exfiltration; sabotage. Every counted malware package without an install script gets its group. Where a group has too few samples, more real malware is looked for.

## Done when

| Check | Pass |
|---|---|
| Every group | About 95% of its check malware is caught. Groups with fewer than 20 check packages are judged together |
| False alarms | At most 2% on the harmless check packages, all checks together |
| The editor | Opens, changes, tests and saves a real malware file, in the app on Windows |
| Hostile input | A damaged file, a broken rule or a slow pattern gives a message and never a crash or a hang, also under AddressSanitizer and UBSan |
| Known and New mode | Give the same reports as before |

When a group gains less than 1 point in two rounds in a row, work on it stops and its real number is reported.

**How far the numbers can be trusted.** The model that builds this knows public reports up to October 2026, and newer ones were read for the rules, so it may know attacks that are in the check set and the locked
test. Two judges are left that nobody here has seen: malware that is reported after the rules are finished, and the malware that the owner writes.

## Free to decide

The exact syntax of rules, the list of actions, how maps are scored, the layout of the page within the look of the app, and the version of the file format. No new outside library.
