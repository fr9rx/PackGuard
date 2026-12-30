# Spec: light mode

Status: **confirmed by the owner on 2026-12-29, built on 2026-12-30, both number goals missed.** The locked test gave 80.5% of the malware at 2.9% false alarms, so light mode ships as an option and is not the default. Still to do: the owner's own malware. Everything measured is in
[`experiments/v21/README.md`](../experiments/v21/README.md). Branch: `stage1/light-mode`.

This spec replaces parts of [`light-mode-data.md`](light-mode-data.md); see "What changes in the older spec".

## Goal and why

Scan a package without any malware samples on the computer. Full references cost 71 s of loading and 1.4 GB of memory on a laptop, and they put live malware on the user's disk. Light mode
needs one model file instead: counts of what malware and harmless code look like.

The owner wants this flexible. The model is **two files that PackGuard writes and reads**, not something built into the scanner, so anybody can make them from their own reference sets.

## How it works

Changed by the owner on 2026-12-29, after the first version with one file worked: **one file for malware and one for harmless code, each trained without touching the other.** Known and New stay as they are, and
Light is the third mode.

| | |
|---|---|
| `packguard light --side malware <malware> -o malware.model` | Counts one side alone. The same with `--side harmless`. References are named as for `packguard calibrate`, also `--ref-zip` and `--benign-zip` |
| `packguard light --limits --model malware.model --model harmless.model -B <harmless> <malware>` | Measures from which score on a package is flagged, on packages that neither file counted. The limits depend on both files, so this is run again after either was trained. It counts nothing anew |
| `packguard light <malware> -B <harmless> -o my.model` | Makes both files in one go, with limits from packages it holds back |
| `packguard light --merge -o all.model <part>...` | Adds up files of one side that were counted in parts, on several cores or machines |
| `packguard scan --mode light --model malware.model --model harmless.model <package>` | Scans with the two files alone. No reference folder |
| `--false-alarms <percent>` with a scan | The adjustable threshold: 0.1, 0.5, 1, 2, 3, 5 or 10. Lower is stricter. 2 is the usual one |
| The app | Offers all of this, next to Calibrate |
| The model that ships | Is not compiled into the scanner. Known mode reads its tables from `packguard.model`, a file with both sides in it |

**The harmless file is the veto.** Every piece of code is scored by how much better the malware file predicts it than the harmless file does, so code that harmless packages hold too speaks for a package. The
veto works on pieces, never on a whole package: a hijacked package is almost all harmless code. It is the main way to fewer false alarms, and is judged on two numbers together: false alarms and malware caught.

Harder vetoes were measured on the check set on 2026-12-29 and none is built in: leaving out windows that the harmless file predicts well, leaving out windows whose runs it mostly holds, letting a run it holds
speak only against malware, cutting the weight of single tokens, and counting telling words only in files whose code looks bad. At 2% false alarms every one of them caught as much as the plain score or less
(`experiments/v21/scripts/veto.py`, `classes.py`). What helped was more harmless code: from 8 to 53 million pieces, the same checks went from 41% to 66%.

**Code that install scripts start is judged once more, by a limit of its own.** 70% of the malware in the check set starts something at install, but only 1.9% of random npm packages do, so there little evidence
is enough. The check looks at the files that install tracing says are started, and divides by the tokens a short file has. The other limits hold for every package, so adding a harmless install script hides
nothing.

**The text inside strings has no check of its own.** The code check only sees that there is a string. A check of the texts was built into the scanner on 2026-12-29, counting runs of four characters, and caught
495 instead of 494 of 596 malware packages at 2% while flagging 80 instead of 68 of 3,000 harmless ones, so it was taken out again. In a trial that counts whole words and pairs of them, once per package name,
strings gain about 1 point at the same real false alarms (`experiments/v21/scripts/strings_trial.py`, `checks.py`). That is within what chance can do with 596 packages, and is worth another look with more data.

**The limits share the allowed false alarms.** They begin with the same number of harmless packages for every check and move numbers from one check to another as long as more malware is caught.

**All techniques of Known and New are tried in light mode** as well (the behaviour rule, install tracing, fingerprints of known files, the calibrated limits), each kept only if it catches more at the same
false alarms.

**The two sides grow at a fixed ratio.** More malware catches more and raises more false alarms; more harmless code does the opposite. The ratio of harmless to malware code that catches the most at 2% false
alarms is measured on the check set (`experiments/v21/scripts/ratio.py`), and again at each step of growth, because it may move. When one side grows, the other grows with it at that ratio.

**The ratio is 4 pieces of harmless code per piece of malware code** (locked by the owner on 2026-12-29), measured on 596 malware and 3,000 harmless packages that no file counted. Harmless code is easy to
find, so malware sets the pace: for every new piece of malware, 4 new harmless pieces are counted. The owner had started at 2 to 1, the best one on the small old data (`experiments/v21/results/ratio_first.json`, `ratio_high.json`), and waited for the test at 4 to 1. Malware caught where the given share of harmless packages is really flagged,
as the mean of 20 random splits into a half that chooses the limits and a half that is judged (`experiments/v21/scripts/curves.py`):

| Malware pieces | Harmless pieces | Ratio | At 1% | At 1.5% | At 2% |
|---|---|---|---|---|---|
| 51 million | 53 million | 1.0 | 72.1% | 76.7% | 79.1% |
| 51 million | 99 million | 1.9 | 71.8% | 77.6% | 80.7% |
| 51 million | 203 million | 4.0 | 77.7% | 81.3% | 82.9% |
| 51 million | 309 million | 6.1 | 79.0% | 81.7% | 82.8% |
| 31 million | 53 million | 1.7 | 72.2% | 77.0% | 80.3% |
| 31 million | 203 million | 6.5 | 76.5% | 80.6% | 82.6% |

One point is 6 packages. Harmless code brought most of the gain, up to 4 to 1. Beyond that 2% stays flat and only stricter limits still gain. 63% more malware added 0.3 points at 2%, and 1.2 at 1%.
**So more data of the same kind does not reach 95%.** A single split, which `halves.py` makes, moves by 2 points from chance alone and hid this at first.

**The gap is malware without an install script.** Light mode catches 98% of what starts something at install, and about half of the rest. That holds for the check set and for 338 newer packages, reported from
mid-October to December 2026 (`late.py`). Nothing was tuned on those, and they come from another source. All at 2% false alarms:

| | Check set, spring 2026 | Newest malware |
|---|---|---|
| All | 83% of 596 | 53% of 338, and 55% with the 577 new packages counted too |
| With an install script | 405 of 412 | 84 of 86 |
| Without one | 92 of 184 | 111 of 252 |

In spring 31% of the malware had no install script, in the newest 75%. So the total falls although no kind of malware got harder to catch. Work goes to code that acts when it is loaded or called. Precise signs from
public reports are a first step (`tricks.py`): a dependency from a foreign web address, a chat webhook, a plain IP address and the address of cloud keys are in up to 29 of 143 missed newest packages and 11 of 3,000
harmless ones, but in only 5 of the 99 that the check set misses.

**What is counted is a choice** (added by the owner on 2026-12-29). `packguard light` takes the features a scan already has, and the file remembers them, so a scan with that file reads code
in the same way:

| Option | Choices |
|---|---|
| `--view` | `raw`: the bytes of the code. `normalised`: the token stream of the normalised view. `ast`: the syntax tree in one standard form, as today's count model |
| `--fixed-names` | Whether names that nobody can rename stay visible, for `normalised` and `ast` |
| `--clean` | Whether an obfuscator's work is taken off first |

Which choice ships is measured on the check set: the one that catches the most at 2% false alarms.

The file says what it is: format version, what it was counted from, the settings, the limits and a checksum. A damaged, cut or foreign file is refused with a clear message, never read past
its end. When known mode finds no model file it stops with a message; it does not go on with fewer checks.

## Done when

| Check | Pass |
|---|---|
| False alarms | At most 2% of 3,000 random npm packages of any size, none of them counted |
| Malware | At least 95% of the locked test malware: the newest 10% by publish date, sharing no name and no file with anything counted |
| The owner's own malware | Tested last and reported separately. The owner writes it and hands it over; a few samples cannot prove a rate |
| Both commands | Work in the CLI on Windows and Linux and in the app |
| Known mode | The same reports as v20 on the packages of v20's comparison, apart from `seconds`, with the tables read from the file |
| Hostile input | Damaged model files and hostile packages pass under AddressSanitizer and UBSan |
| Review | One independent review against this spec, no open finding |
| Write-up | `experiments/v21/README.md`, `dataset_index.md`, guide chapters 9 and 10, and an open pull request |

If 95% is missed, light mode ships as an option, is not called the default, and the real number is reported.

## Where it starts from

Measured before any work on this spec. The checks that need no references, as they are in v20:

- catch 496 of the 662 test packages that share nothing with the references (74.9%);
- flag 59 of 1,000 random npm packages (5.9%): 12 of 678 up to 128 KiB unpacked, 14 of 185 up to 1 MB, 33 of 137 above.

With one limit for all sizes, the limit that flags 2% of those 1,000 leaves the JavaScript count model 19 of the 662. So a stricter limit alone is no way to 2%. The harmless code counted so
far stops at 128 KiB per package, and a large package gets more chances to look bad because only its worst window counts.

## Steps

1. **Prototype:** both commands, on the references that exist (`p100`).
2. **Lock the test part**, then count 15 GB.
3. **Grow:** 50, 150 and 500 GB, 1 TB, at most 1.5 TB.
4. **Open the locked test once**, then the owner's own malware.

Sizes are those of harmless npm packages unpacked. Stop growing at the goal, or when a step gains less than 1 point of detection at 2% false alarms. The target is 31 December 2026. At the
measured speed (7.5 MB of unpacked packages a second) 1 TB takes 37 hours of downloading, so it may not fit; the goal decides, not the size.

## The parts of the data

| Part | Malware | Harmless | Used for |
|---|---|---|---|
| Locked test | The newest 10% by publish date | 3,000 random npm names | Opened once, at the end |
| Check set | The next newest 10% | 3,000 other random npm names | Every choice: settings, limits, when to stop |
| Counted | The rest | Everything else that is downloaded | The model |

- The parts share no package name and no file (64 bytes or more, whitespace ignored). When they clash, the package leaves the counted part.
- Names in the six test sets in use (`~/pg-curve/test/`) are in none of the parts.
- The rules for files, copies, code on both sides, names and what counts as harmless are those of [`light-mode-data.md`](light-mode-data.md), except for what the next section changes.
- The random npm packages of the check set and the locked test are taken as they come, at any size. Names on a malware list and npm's placeholders for removed malware are left out.
- The lists of both parts are written down with hashes before anything is counted.

## What changes in the older spec

| Older spec | Now |
|---|---|
| Same amount of code on both sides, within 5% | Harmless code may outweigh malware. Whether balancing the counts helps is measured on the check set |
| Stop before 50 GB on disk or 24 hours of downloading | At most 150 GB on disk, no limit on hours. What does not fit is counted as it arrives and thrown away |
| 1,000 packages of each side read by hand | Later. Now only what the check set gets wrong is read |
| At most about 25,000 harmless packages | As many as the steps above need |

Everything else there still holds, above all its section "Safety".

## Malware from more sources

On 2026-12-29 the owner opened the search to sources that `light-mode-data.md` does not name. Backstabber's Knife Collection and MalwareBench are out of reach: they want an institute or a verified researcher.

| Source | What it gives | Script |
|---|---|---|
| Deleted npm packages | The public reports of the [OpenSSF](https://github.com/ossf/malicious-packages) name malicious packages and versions; a public registry mirror still holds some of the files. Reports about reward farming and spam are left out | `more_malware.py`, `add_malware.py` |
| DataDog `compromised_lib` | 1,448 real libraries that somebody took over. Most of their code is harmless, so only what differs from the clean version may count as malware | Not built yet |

- **Real samples only.** Nothing written by a language model or by us goes into the counted malware.
- The new packages go through the same rules as the first ones, and share no name, file or code shape with any package of the test and check parts.
- **What was reported after the check set begins (2026-03-14) takes no part in measuring on it**, because sister packages of the attacks that judge the scanner would make it look better than it is.
- Packages that npm still serves were probably taken over, not made to do harm. They are set aside like `compromised_lib`.

## Limits

- Stage 1 stays compression-only: counts and fixed rules, no neural network, no learned weights.
- No setting is chosen on the locked test or on the six test sets.
- No change under `stage 2 LLM Model/`.
- Malware stays on the server. It is read as text, never installed, imported or run.
- Work on the server happens in `~/pg-light/`. The other folders are read, never changed.
- Every job there runs through `experiments/v21/scripts/capped.sh` with a fixed limit on its memory. The
  machine has 8 GB, no swap and other work to do. A first count of the raw view ran without a limit on
  2026-12-29, took 3.3 GB, and the system stopped another program before it stopped the count.
- The repository is public: no server address, no names of other services there. No package contents.
- At most 10 connections to the npm registry; `429` and `Retry-After` are obeyed.

## Free to decide without asking

The file format, the names of options, how counts are pruned, how the limit depends on package size, which checks vote in light mode, and how the counting is split into jobs.

## Stop and ask before

- using a malware source that needs an account, an application or a payment (public ones are free to use since 2026-12-29);
- leaving less than 100 GB free on the server;
- deleting anything this task did not make;
- reporting a package to npm or anyone else.

Commits, the push and the pull request are approved. The owner merges.
