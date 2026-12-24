# The PackGuard app: how it is built and what was measured

Spec: [`../specs/packguard-app.md`](../specs/packguard-app.md). How to use and build it:
[`../frontend/README.md`](../frontend/README.md).

## How the parts work together

```
packguard-app.exe (Rust, GPUI)
 ├── packguard.exe --jobs      Stage 1: loads the references once, then one path in, one report out
 └── python bridge.py          Stage 2: keeps the model loaded, one report in, one answer out
```

- **Verdicts.** The window only shows what a stage answered. A flagged package without a Stage 2 answer is
  "flagged, not confirmed", and a package that could not be read is "not judged". Neither is ever shown as
  safe.
- **Nothing goes missing without a word.** The scanner never reads `node_modules` below a package. In a folder
  the app finds the packages in there and scans each on its own. Inside a `.tgz` it cannot, so such a package
  is "not judged" unless its own code was flagged, with the number of files that were left out. Folders that
  look like packages but cannot be read are listed too.
- **A package does not choose its name.** It is shown under the folder it is installed in. When its
  `package.json` says something else, the list says so.
- **The scanner stays running.** At most 8 packages are at the scanner at a time, so a new scan after Stop does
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

