# The PackGuard app: how it is built and what was measured

Spec: [`../specs/packguard-app.md`](../specs/packguard-app.md). How to use and build it:
[`../frontend/README.md`](../frontend/README.md).

## How the parts work together

```
packguard-app.exe (Rust, GPUI)
 ├── packguard.exe --jobs      Stage 1: loads the references once, then one path in, one report out
 └── python bridge.py          Stage 2: keeps the model loaded, one report in, one answer out
```

- **Verdicts.** The window only shows what the stages answered. Both read every package: when both flag it, it is
  malicious; when only one does, flagged; when neither does, harmless. Without a Stage 2 answer a package is
  "flagged by Stage 1" or "not flagged by Stage 1", and one that could not be read is "not judged". None of these three
  is ever shown as harmless.
- **Code for Stage 2.** The app asks the scanner for the code of every package (`--all-code` in light mode; the other modes
  always send it). Reports that wait for Stage 2 are few at a time, so that a large project cannot fill the memory.
- **Nothing goes missing without a word.** The scanner never reads `node_modules` below a package. In a folder
  the app finds the packages in there and scans each on its own. Inside a `.tgz` it cannot, so such a package
  is "not judged" unless its own code was flagged, with the number of files that were left out. Folders that
  look like packages but cannot be read are listed too.
- **A package does not choose its name.** It is shown under the folder it is installed in. When its
  `package.json` says something else, the list says so.
- **The scanner stays running.** At most 8 packages are at the scanner at a time, 2 with Stage 2, so a new scan after Stop does
  not wait long: later answers of a stopped scan are ignored and the references stay loaded. Other options or
  references start the scanner again.
- **Nothing is unpacked to disk.** Reference zips and `.tgz` packages are read in memory by the C core.
  Reports travel through pipes, because they hold the package's code.
- **npm packages** come only from `registry.npmjs.org` over https, are checked against the registry's
  SHA-512 (or SHA-1 for old packages), are handed to the scanner unopened and are deleted after the scan.
- **Child processes** start directly, without a shell or a console window, and end with the app.

## Reading archives

[`../src/archive.h`](../src/archive.h) describes both readers. An archive is a flat list of files, sorted as
a folder walk would meet them, which is why reports from zips and folders are the same.

A package file is read the way npm installs it: the first folder is taken off every name, links and
entries at the top level are left out, and the last entry of a name wins. What cannot be read in full is an
error and never a verdict: damage, data after the end, names that lead outside, or sizes over the limits.

npm's own tar reader is forgiving in ways that could hide a file from a scanner: it silently passes over
headers it does not like and reads their contents as more headers, reads pax records line by line, and puts
some names elsewhere on Windows than on Linux. An independent review of the first version found 29 crafted
archives where npm installed a file that the scanner did not see. The scanner does not imitate those
corners. It refuses such a package, so it shows as "not judged". The cases are in
`tests/archive_open_tgz_test/` (`bad_npm_*`). 627 versions of about 160 popular packages, old and new, were
read without one refusal.

## Stage 2 through the bridge

Compared with v8.2 as published, on 45 reports of flagged malware (Linux server) and 80 reports of benign
packages (this PC):

| Bridge against `stage2_filter.py --reports` | Same verdict | Same probability |
|---|---|---|
| on a folder with only that report, malware | 45 of 45 | 45 of 45, to the last digit |
| on a folder with only that report, benign | 80 of 80 | 80 of 80, to the last digit |
| on the folder with all 45 malware reports | 45 of 45 | 0 of 45, at most 0.033 apart |
| on the folder with all 80 benign reports | 80 of 80 | 0 of 80, at most 0.059 apart, 0.002 on average |

The difference is the filter's own: it runs the model on several reports at once, so its probabilities depend
a little on which other reports are in the folder. Run on half of a folder it differs from its run on the
whole folder too (38 of 40 benign reports). The app sends one report at a time, so a package always gets the
same probability whatever else is scanned.

**What this means for the spec:** "the same probability for every report of a test folder" holds only for one
report at a time. A package within about 0.06 of the model's threshold could get another verdict than in a
folder run. None of the 125 did.

**Since 2026-12-30 the bridge prepares a report before the model reads it,** so its answers are no longer those
of the filter to the last digit. The table above was made before that.

- **Whole files.** A report holds a file in pieces that overlap by half. The bridge puts them together again,
  as the model was trained on whole files.
- **A limit.** Stage 2 now also gets packages with 40 MB of code and more, and one of them took over 6.6 GB of
  memory on the server. The bridge now passes on at most 1 MiB of a file and 4 MiB of a package: install
  scripts and what they start first, then the files a package usually starts with. The largest packages then
  take 1.8 GB. When something was left out, the box of the package says that Stage 2 read only a part.
- **No file is skipped for its name.** Stage 2's own folder reader leaves out names such as `readme.js`, where
  malware could hide. The bridge does not.

How often its verdict differs from Stage 2 on the files themselves is in
[`experiments/v22`](../experiments/v22/README.md#stage-2-on-every-package).

## Measured on the owner's PC

Windows 10 Pro, i3-1315U, Intel UHD Graphics, 1920x1080 at 60 Hz, 8 GB of which 1.6 to 1.7 GB was free.

| What | Result |
|---|---|
| 5,000 made-up packages through the gates, 20 s | 60.0 fps, 2 of 1,201 frames later than 25 ms (longest 31 ms), 1.1 ms on the graphics chip, no grouping needed. With all animations, 2026-12-30 |
| Window opens | 0.24 to 0.25 s, 0.55 s the first time |
| Memory of the window alone | 58 to 59 MB |
| Idle for 10 s | no frame drawn, 1 to 2.5% of one processor core. gitnewton measures the same; it is GPUI's own loop, in `vendor/`, which is not edited |
| Loading the half set | 28 to 34 s, scanner peaks at 556 MiB |
| Loading the full set | 71 s, scanner peaks at 1,403 MiB |
| Stage 2 | ready after 4.5 s, peaks at 904 MiB, about 3 s per package |
| `left-pad` by npm name, references loaded | answer after 0.4 to 0.5 s, download included |
| The 144 packages that npm itself installs, half set | 344 s with loading, 272 s the second time |

**Nothing is unpacked to disk.** A file watcher over the whole C: drive ran during the scans with the half and
the full set. The app made only a marker file in its download folder, and the `.tgz` of the npm name, which
was gone after the scan. No event was lost.

**Windows Defender** did not react to the app, the reference zips or the downloads. It did react three times to
an older test file of the scanner, `tests/write_package_test/targets_rule/script_only@1.0.0/package.json`, a
made-up install script.

**Installer.** 22 MB. Installing, starting, installing over it, and removing with and without data were run on
this PC. Removal is refused while the app is open, and files that are not the app's stay.

**Second scan.** Nothing is loaded again, so it starts at once. The first *answer* takes as long as the first
packages need: 0.4 s for a small one, 14 s for npm's own package with several hundred files.

## A false alarm to know about

Scanning npm's own packages gave 133 not flagged, 10 cleared by Stage 2 and one **malicious: `debug@4.4.3`**.
That is a false alarm of the detection, not of the app. The malware set holds `debug-glitz`, a copy of the real
`debug` with a harmful addition, and the real `debug` is not among the benign references. So the untouched files
match at a distance of 0.0, the benign check does not help, and Stage 2 says 92.5%. `debug` is in most projects,
so this will be seen often. Adding the originals of copied packages to the benign references would address it.
That changes detection data and is left to the owner.

## Light mode in the app (v21, 2026-12-30)

Spec: [`../specs/light-rules.md`](../specs/light-rules.md). How to use it: [`../frontend/README.md`](../frontend/README.md#light-mode).

- **Scanning needs no setup.** The two model files come with the installer and lie next to the scanner. Settings hold a
  path only when the user chose files of their own.
- **The rules page holds no copy of the language.** Every check of a rule is a run of `packguard rules --check --json`, so
  the page and a scan can never disagree. What the page adds is finding a rule's place in the text and changing only that
  part, so comments and spacing of all other rules stay.
- **A save cannot damage a file.** The scanner writes the new malware file beside the old one and moves it over in one
  step. The file that comes with PackGuard is never changed.
- **Trying rules** runs only the rules on the chosen packages, in batches, and nothing of a package is run.
- **Why a package was flagged** is shown with the rules that are true for it, strong ones first, next to what the counts
  and the map say.

## What moves, and what never waits for it (2026-12-30)

Spec: [`../specs/app-stage2-every-package.md`](../specs/app-stage2-every-package.md). The code is in
[`lively.rs`](../frontend/crates/window/src/lively.rs) and [`shield.rs`](../frontend/crates/window/src/shield.rs).

| Where | What moves |
|---|---|
| Switches | The knob stretches while it travels |
| Tabs and choices | One glass pill glides to the new choice |
| Menu of actions of a rule | Grows out of its button |
| List | Rows that wait for Stage 2 shimmer until its answer takes the place |
| Search in the list | Unrolls from its button |
| Scan button | Fills up with the share of judged packages |
| Buttons that delete | Have to be held; let go early, and nothing is deleted |
| Box of a package | Can be dragged and swings |
| Pages | Stretch a little past their ends |
| Shield after a scan | Fills like a glass, in the colour of the worst verdict of the scan |

- **No animation delays a verdict.** The number or word is there first; what moves only comes after it.
- **At rest nothing is drawn.** With "Reduced motion" the end state shows at once. "Hold to delete" keeps its waiting time,
  because that is what protects against a slip.
- **Colours with a meaning stay for that meaning.** Red, orange and green are verdicts; red is also used for deleting and for mistakes in rules.
  Everything else is grey and steel blue, with one white button for the next step.

## Independent reviews

| Review | Found | Now |
|---|---|---|
| Stage 2 on every package, the new verdicts and the animations | 5 problems, none with a verdict. The worst: "Hold to delete" went on after the key was let go when the button had lost the keyboard, and deleted the history. Others: eight very large reports at once, a list that was drawn all the time, keys that did nothing after a menu closed | All fixed, two of them with a test |
| Light mode, C core and app, v21 | 6 problems, and 5 more in a second look at the fixes. The worst: a save of rules that was cut short damaged the malware file, a package could switch off its own behaviour map or hide from the rules behind filler text, and the app never said which rule had flagged a package | All fixed, nine of them with a test |
| C core, after step 1 | 29 crafted archives that could hide a file, names outside the memory limit, an over-long line that ended `--jobs` silently | All fixed, each with a test |
| Whole app against the spec, at the end | 15 problems. The worst: code bundled inside a package was never judged and never mentioned, Stage 2 ran after a failed self-test, packages got lost when the scanner died, a package chose the name it was shown under | All fixed, most with a test |

## Where the owner would normally have been asked

The owner was away and had said to continue. These were decided without them:

1. **The logo.** The spec lets the owner choose. Logo 1 is in use; the others are in `frontend/mockups/logos/`.
2. **Starting at all.** The spec says the owner says when. Their message was taken as that.
3. **`.github/workflows/release.yml`** is outside the folders the spec names. It built `packguard-cli`, which no
   longer exists, so releases would have failed. It now builds the installer. It has not run yet.
4. **The old terminal interface is gone,** as the spec says. It is in the git history.
5. **"Same probability" for Stage 2** cannot hold for a whole folder, see above. The verdicts are the same.
6. **Malware reports were made and compared on the Linux server** only, as the spec asks.
7. **Stricter `.tgz` reading than asked for:** what npm would read in another way is refused.
8. **627 package files were downloaded from npm** to a temporary folder to test the reader. None was unpacked.

Not done, because it needs the owner: publishing a release or the reference sets, any security setting, and any
change to detection.

## Limits

- The app needs the reference zips on the PC, and there is no download for them. Without a checkout of the
  repository, the user has to supply their own.
- The programs are not signed, so Windows SmartScreen may warn when the installer starts.
- Packages bundled inside a `.tgz` or an npm download are not scanned; such a package is "not judged".
- Scripts without a known extension, and code in other languages, are not read by the scanner.
- After Stop, a new scan first waits for the at most 8 packages the scanner already has. How long that takes
  with very large packages was not measured.
- The side-by-side look with gitnewton was done with measurements only. Setting up Stage 2 was tested through the
  core with the real download, not by pressing the button in the window.

## Decisions that the spec left open

| Decision | Reason |
|---|---|
| Logo: a package seen from its corner with a shield as its outline | The owner was away. It is the only one of the five that still reads at 16 pixels. The others are in `frontend/mockups/logos/` |
| The full and half sets are made by `scripts/build_reference_zips.py` from the committed zips | The spec said they exist only on the server. `data/from-instance/` holds exactly the full malware set, and the full benign set plus the 600 test packages, which the script leaves out |
| The Setup page holds references, Stage 2 and reduced motion | One place for what is set once |
| Until a setting is changed, the app uses the reference set it suggests, counting 1 GB for Stage 2 when that is on | On a PC with 8 GB the full set often does not fit |
| References load when the app starts only if enough memory is free, otherwise with the first scan | They would push other programs out of memory |
| Flagged code is kept in memory up to 64 MB per scan | A scan without benign references can flag thousands of packages |
| The app's file is `packguard-app.exe` | Windows does not tell `PackGuard.exe` from `packguard.exe` |

