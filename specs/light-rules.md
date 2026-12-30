# Spec: behaviour maps, rules and the rule editor

Status: **rules and editor confirmed by the owner on 2026-12-29; behaviour maps added by the owner the same evening. Built on 2026-12-30.** 4 of the 8 groups with at least 20 check packages reach about 95%, the others do not, and the last round of rules gained nothing, so work on rules stopped as "Done when" says. The numbers
are in [`experiments/v21/README.md`](../experiments/v21/README.md). Branch: `stage1/light-mode`.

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

In the scanner itself (`src/behaviour.c`, in the model files since format 5), 2026-12-29: 530 of 596 check packages (88.9%) at 60 of 3,000 false alarms, where the limits were chosen, and **226 of 338 of the newest malware (66.9%)** with
the same limits. 50 of those are caught by the maps alone. What else was learned:

- a quarter of the malware maps gives the same result as all of them, so more maps of the same kind are not the way;
- **more harmless maps are**: with 12, 25, 50 and 100% of the 13,649 harmless packages, 56.1, 58.4, 63.0 and 67.4% of the newest malware is caught at 2% false alarms, and 84.0, 84.9, 86.9 and 87.6% of the check set. That is 4 to 5 points
  for every doubling, and it does not level off yet. A map takes little room, so the maps of all harmless packages that are collected go into the file, also of those whose code is not counted;
- the map of the whole package beats looking at each file for itself;
- a limit that rises with the size of a package makes no difference for maps;
- the first trial let arguments beyond the parameters of a function flow into its whole body. The scanner does not, and is as good.

### Facts about the whole package

A map also holds 29 facts that need no look at the code (`src/facts.h`): that a package is tiny, has no readme, names no repository, starts JavaScript at install, has tests, brings a compiled program, and so on. No fact alone means
harm. Together with what the code does they tell a package that somebody made for others from one that only has to be installed once. They count like actions when two maps are compared. Without a valid `package.json` there are none.

How they were chosen, so that the check set did not choose them: the counted malware was split by date, and maps of what was published before a day were tried on names that first appeared in the months after it, three times. Malware
caught by the maps alone where 1 to 2% of harmless packages are flagged, as a mean:

| | Jul to Sep 2025 | Oct to mid-Dec 2025 | Mid-Dec 2025 to mid-Mar 2026 |
|---|---|---|---|
| Actions and flows | 72.5% | 65.8% | 64.5% |
| **With the facts** | **86.8%** | **86.5%** | **82.8%** |

All checks of light mode together, trial with 13,649 harmless packages, at 2% false alarms: the check set goes from 88.8 to 90.3%, the newest malware from 68.0 to 74.3%, and at 1% false alarms from 59.4 to 68.8%. What else was tried on
the same scores (`experiments/v21/scripts/evidence.py`) and left out:

- **marks of scrambled code as further facts** help the maps alone, by 3 to 5 points for malware without an install script, but nothing next to the rules that look for the same marks;
- **weighing rare actions more, and 10, 20 or 40 near maps instead of 5:** better on the split by date, no better or worse with all checks together;
- **adding up the evidence of all checks** instead of a limit for each: 82.7 to 88.5% on the check set against 89.4%, and no more than 1 point better on the newest malware.

## Rules

- **Written rules** in the style of YARA: name, group, a description, what to look for, and a condition. A rule can ask for texts, for patterns, for actions of the map and for flows between them.
- They are stored **inside the malware file**, can be written to and read from a plain text file, and anybody can add their own.
- **A strong rule flags a package alone, a weak one adds points.** A shipped rule is strong when at most 1 in 5,000 counted harmless packages has it. For a rule of their own, users decide.
- A report names every rule that matched, its group and the file.
- **Where the shipped rules come from** (changed by the owner on 2026-12-29): what the model that builds this knows about attacks on npm, public reports from the web, and the malware that is counted. Every rule stays only
  if it holds on counted malware and counted harmless packages.
- **Never from the check set or the locked test.** Rules describe behaviour, not the address or name of one attack.

How they work now (`src/rules.h`, `src/pattern.h`, guide in [`docs/writing-rules.md`](../docs/writing-rules.md)): texts and patterns in the cleaned code, the code as written, install commands, file names and `package.json`;
actions, actions at load, and flows; and **a text that goes into an action**, so an address that something is sent to is told apart from the same address in a message. Weak rules add up and flag from 10 points on. Patterns are searched
in linear time by a small engine of our own, checked against Python's on 40,000 random cases. The limits are measured with the rules in place, so that all checks together stay within the false alarms that are allowed.

**What the first 91 rules taught**, tried on 5,673 malware and 13,649 harmless packages (`experiments/v21/scripts/set_points.py`):

- **Doing little else is the best sign of all.** False hits are nearly always large programs, which do 25 to 48 of the 64 kinds of things. So a condition can ask for it: `actions < 15`. "Sends the name of the machine away when loaded" fits
  1,102 malware names and 2 harmless packages below 30 actions, but is no strong rule without that. Rules that are precise only for such packages are shipped twice: strong for those, weak for all.
- **Weak rules must not be added up at full weight.** Signs of one package come together, so they are not independent. At full weight weak rules would flag 77 more harmless packages for 42 more hard malware ones, at half weight 23 for 15.
- Rules alone flag 66% of the counted malware, 25% of the hard ones and 0.6% of the harmless packages.
- **2 of the 13,649 harmless packages were malware that nobody had reported**: they send data about the machine away. 2 more were tests or placeholders of security researchers, and 1 stayed unclear. Rules matched them, then each was
  read. All 5 are left out of the maps and of the counting of rules, and their names stay on the server.
- **The rules hold on packages they were not weighed on:** they flag 75 of 9,397 harmless packages that were collected later (0.80%), against 0.62% of those they were weighed on.

Where rules can add something: rules on the same signs that the maps know gain almost nothing on top of them. 1,277 of the 5,673 counted malware packages would be missed by the maps if no package of their own name had been counted.
454 of them have an install command, which other checks see. Of the other 823, a good part shows nothing in its code at all: the package is a plain copy, a placeholder, or its harm sits in a dependency. No rule on code can catch
those without flagging good packages too.

**What 136 rules taught** (2026-12-30), on 5,673 malware and 26,100 harmless packages:

- **An install command that only starts a file of the package** is not among the install commands a rule searches, because install tracing follows it. Rules about such commands look into `package.json` instead.
- **Rules that ask for facts such as "no readme" do not hold.** Written on one half of the malware the maps miss, they found 16 of 207 there and 4 of 242 in the other half. The language has no word for facts, and needs none.
- **Letting rules spend a fixed share of the false alarms** (`set_points.py --alarms`) is no better on the check set than one in 5,000 for each rule. The simpler way stays.
- **80 packages were read without knowing what light mode had said about them:** 59 harmless check packages that it flags and 21 that it does not. 79 are harmless and 1 stayed unclear. So the false alarms are real ones, and no label was changed.

**The company a package keeps** was tried and left out (`experiments/v21/scripts/company.py`): a dependency on a package that is known malware, or the author, repository or a file shared with one. It reaches 8 of the 112 newest malware
packages that are missed, and flags 19 of 3,000 harmless ones, a third of all false alarms that are allowed. Only the dependency is free of false alarms, and it reaches 5 packages of both sets together.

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

**Limits that are accepted.** Whatever a limit leaves unread flags the package, with these exceptions, because ordinary packages reach them or nothing can be read there:

- a file of more than 8 MiB is followed in parts of that size, so data that goes from one part to another is not seen. 11 of the 3,000 harmless check packages have such a file. The report, the app and the line on the screen say it;
- code that is no JavaScript the parser knows is searched as it is written;
- a file whose name only running the code would show is not followed. A JavaScript file is followed when its whole name stands in one string, or in strings that `+`, a template or `path.join()` puts together in one place, whatever the code
  does with that name. Not followed are a piece of the name that comes from a variable, as in `"./f" + e`, other ways to join pieces (`concat()`, `[…].join("")`), a shell file whose command stands in a variable, a command that runs in
  another folder through `cwd`, and names with `*` in `"imports"` or `"exports"` or in the `package.json` of a folder inside the package;
- code under a name that does not say that it is code is read only when an install script starts the chain to it;
- which object a method belongs to is not worked out, so a method counts as running at load when one of that name does;
- a function that runs at load in a rare way does not count as running at load: through a getter, a tagged template, a `toString()` that JavaScript calls by itself, a method with a computed name, `[f][0]()`, `(f || g)()`, `f()()`, or a class
  that extends an unnamed one. Its actions are still seen;
- a program or its arguments that are not written out in the call are not followed, as in `spawn(npm, ["run", "x"])` or `spawn("npm" + ext, …)`;
- packages that are bundled in `node_modules` are not searched, and code there is not followed when it is loaded by its package name. Files that only a name ending in `.json` or `.node` stands for are not read as code;
- a harmless package is flagged as not completely searched when its install scripts load more than about 2,000 files of its own or more than 32 MiB of code, or when it has more than 64 MiB of JavaScript. The largest of the 3,000 harmless
  check packages has 56 MB, so there is little room: a harmless package that ships several full builds of itself can go over it;
- a package that is made to be slow takes up to about a minute on a laptop, and a single file of 7.5 MB up to 18 s. An ordinary small package takes about 0.2 s.

**How far the numbers can be trusted.** The model that builds this knows public reports up to October 2026, and newer ones were read for the rules, so it may know attacks that are in the check set and the locked
test. Two judges are left that nobody here has seen: malware that is reported after the rules are finished, and the malware that the owner writes.

## Free to decide

The exact syntax of rules, the list of actions, how maps are scored, the layout of the page within the look of the app, and the version of the file format. No new outside library.
