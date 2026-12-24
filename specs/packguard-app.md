# Spec: the PackGuard app

Status: **built 2026-12-24** (agreed with the owner the same day), branch `app/glass-ui`. Open: the
owner's own scan and side-by-side look, the last point under "Done when". Results, decisions made without the owner,
and limits: [`docs/packguard-app.md`](../docs/packguard-app.md).

## Purpose

A quick, good-looking window for people who don't want to use a command line. It does not replace
the C program: **`packguard` stays the core and does all Stage 1 work**, and the app sits on top of
it. Everything runs on the user's PC. There is no server.

There is one Rust program, in `frontend/`. It replaces the terminal interface and `packguard-cli`.
The C command line stays as it is, for scripts.

**Priorities when goals conflict:** correct verdicts and safety, then speed and memory, then looks.

## Two rules that must not be broken

1. **Stage 2 is not rewritten and not changed.** The app runs the owner's v8.2 Python code as it is
   (`stage 2 LLM Model/v8/`, commit `c127bbb8`). No file in `stage 2 LLM Model/` is added, removed
   or edited. The owner first considered a Rust version and dropped it: the tokenizer, the
   preparation of the code and the decision steps are too easy to break unnoticed.
2. **`C:\Users\fr9rx\projects\gitnewton` is only read.** What the app needs is copied from it.

## Part 1: the C core

| Addition | What it does |
|---|---|
| `--ref-zip <file or folder>`, `--benign-zip <file or folder>` | Reads the references from zip files and keeps them in memory. **Nothing is unpacked to disk**, because Windows Defender removes such files. Repeatable; a folder means every `.zip` in it. They replace `<reference_dir>` and `-B` |
| `--zip-password <text>` | Default `infected`, the password of the project's zips |
| Packages as `.tgz` | A package path may be an npm `.tgz`, also read in memory |
| `--jobs` | Loads the references once, then reads one package path per line from standard input until it closes. Each report goes to standard output as one line of JSON, with progress and errors as JSON lines too |

- The committed zips (`data/v1/`, `data/v2/`) use deflate and the classic zip password scheme, checked
  2026-12-24. Support exactly that, plus stored files. Anything else gives a clear error.
- Own C code for zip, deflate, tar and gzip, no new dependency, like the project's own parser. Limits
  on the size and number of files, so that a hostile archive cannot fill the memory. Paths inside an
  archive are names only and are never opened.
- **References from zips must give the same reports as the same references from folders**, byte for
  byte apart from `seconds`. So the walk order is that of the folders, not of the zip.
- `calibrate` takes the zip options too.
- `packguard` without the new options behaves exactly as before.

Why `--jobs`: loading the full references takes about 85 s and 1.6 GB on the 3-core server. The app
must pay that once, not per scan. And reports hold the package's code, so writing them to disk could
make Defender remove them.

## Part 2: Stage 2 in the app

- Runs by itself after Stage 1, on the packages Stage 1 flags. A switch turns it off.
- **Setup on one click**, with progress and a clear message for each failure: a private Python
  environment in the app's data folder, the libraries at fixed versions (`onnxruntime` 1.23.2, which
  v8.2 was made with, `tokenizers`, `numpy`), a copy of the unchanged Python files, and the model
  (147 MB, `packguard-stage2-v8-onnx.tar.gz`, SHA-256 `1DC6D847...745EA7`, as in `install_model.ps1`).
  This PC has Python 3.12 but not the libraries. When Python is missing, the app says how to get it.
- The app checks the hashes of the copied Python files against the repository's at build time and at
  every start of Stage 2. A changed file stops Stage 2 with a message.
- One small file of our own, `frontend/stage2/bridge.py`, imports `stage2_filter.py`, keeps the model
  loaded and passes reports and answers through standard input and output. It holds no detection logic.
- After setup, run the owner's own `--self-test` and show the result (35 of 35 for v8.2).
- **Test:** the bridge and `stage2_filter.py --reports` give the same probability and verdict for every
  report of a test folder. Benign packages on this PC; malware reports on the Linux server only.
- The final verdict is that of `stage2_filter.py`: malicious when Stage 1 flags it **and** Stage 2
  confirms it. A package Stage 2 clears is shown as "cleared by Stage 2", never hidden.
- When Stage 2 is off, missing or fails, the app shows Stage 1's verdict and says that Stage 2 did
  not run. It never shows such a package as safe.

## Part 3: the window

**Taken from gitnewton** (the owner's own project, MIT or Apache-2.0; read it at commit `bc172e5` or
later on `main`):

| From gitnewton | For |
|---|---|
| `vendor/gpui`, `vendor/gpui_renderer_d3d11` and the `=0.3.0` pins | GPUI with the owner's glass added to its Direct3D 11 renderer. Copy with licence files, and never edit |
| `crates/glass` | The liquid glass panels. Leave out the branch tree |
| `crates/window/src/intro.rs` | The splash screen |
| `motion.rs`, `grow.rs`, `parts.rs`, `field.rs`, `dialogs.rs`, `bench.rs` | Glide and spring motion, growing boxes, controls, text fields, measuring. Only what is needed |
| Fonts, colours, dotted ground, `rust-toolchain.toml` (1.100.1) | The same look |
| `crates/setup`, `scripts/build-installer.ps1` | The installer for one Windows user |

PackGuard's comment rule applies to everything outside `vendor/`: only a purpose comment above a
function, and one line above a struct. Rework copied files to it.

**Main view: two glass gates.** Packages are small points moving from left to right on the dotted
ground, through one tall glass gate per stage. The glass bends and blurs what passes behind it.

- Most points pass both gates to "safe". What Stage 1 flags lights up and waits at the second gate.
  Stage 2 clears it or it stays there in red, with its name.
- Counts above each gate: in, stopped, cleared. The motion follows the real reports. It never shows a
  result that has not arrived.
- With thousands of packages, points are grouped; the frame rate decides, not the count.
- Clicking a package grows a glass box with the reason: verdict, score, the closest known malware, the
  install-script rule and its categories, Stage 2's probability, and the flagged code on a solid
  panel. Malware text is only shown, never run or opened.
- A list view of the same results, worst first, with search and a filter.

**The rest:**

- **Scan:** a project folder (every package in its `node_modules`, nested ones and `@scope` too), package
  folders, or an npm name with an optional version. Drag and drop for folders.
- **npm names:** downloaded from the npm registry as `.tgz`, checked against the registry's hash, handed to
  the core unopened, and deleted after the scan. No package code or install script is ever run.
- **Advanced:** every option of `packguard scan`, with the scanner's defaults and a short explanation each.
  `calibrate` and `clean` have a page too. A test compares the page with `packguard -h`, so that a new
  option cannot be forgotten.
- **Glass switches** (asked for by the owner on 2026-12-24). On the glass panel where the user chooses how
  to run a scan, everything the core can turn on or off is one row: the option's name, and right next to
  it a switch. The switch is a horizontal glass capsule with a round knob in it. Pressing it slides the
  knob to the other side with a small spring, and the knob and capsule change colour.
  - Switches: Stage 2, normalised view (`-n`), AST view (`-a`), install-script rule (`--script-rule`),
    repeat collapsing (`-x`), dropping compiled stubs (`-b`), and the benign check (`-B`).
  - Options with more than two values are not switches. Mode (known, new), `--clean` (off, only, both),
    `-c` and `-e` use a glass capsule with one segment per value, and the knob slides between them.
    Numbers, such as thresholds, use a field. A switch that needs a number, such as `-a`, shows its field
    when it is on.
  - Every switch starts at the scanner's default for the chosen mode, and changing the mode moves them. A
    switch that cannot be used with the others is dimmed and says why.
  - On and off also differ by the knob's place, not only by colour. Space or Enter presses a switch. With
    reduced motion the knob changes place without sliding.
- **References:** choose zips or folders. Two sets are offered: full (p100: 8,440 malware and 1,949 benign
  packages) and half (p050). The app suggests one from the free memory. In v9 half the references caught
  94.7% instead of 98.0% of the test malware, so the app says that half catches less.
- **History:** past scans with their results, on this PC only, without package code.
- **Export** of results as JSON.
- Empty, loading, running, cancelled and error states for every view. A scan can be cancelled.
- With reduced motion on, nothing travels: things fade.
- Keyboard use for everything, and text that stays readable on glass.

**Logo.** First draw several as SVG on one page, `frontend/mockups/logos/`, and let the owner choose. Ideas:
a letter P made of the edges of a package with a shield as its hole; a package seen from its corner with
a shield as outline; two glass panes in front of a package. Then make `logo.svg` and `icon.ico`.

**Splash screen.** gitnewton's, with its timing (1.7 s and a 0.7 s fade): light crosses a dark sky, hits the
middle, the pieces of our logo lock together and "PackGuard" unfolds from it. It hides the start of the
app, not the 85 s of loading references: those load in the background with visible progress. A click or
key skips it.

## How it is built

A Cargo workspace in `frontend/`: `core` (runs `packguard` and the bridge, npm download, history; no GPUI),
`glass`, `window` and `setup`, plus `vendor/`. The old `main.rs` and `tui.rs` go away; their tests that
still apply move to `core`. JSON is read with a proper parser. Child processes start without a console
window, directly and never through a shell, and end with the app.

| Step | Result | Check before the next |
|---|---|---|
| 0 | Logo ideas on one page | **The owner picks one** |
| 1 | C core: zips, `.tgz`, `--jobs` | Reports equal those from folders; sanitizers and 10,000 mutated archives without a finding |
| 2 | Stage 2 setup and bridge | Same verdicts as `stage2_filter.py`; self-test 35 of 35 |
| 3 | Empty window with glass, splash and logo | 60 fps, compared with gitnewton side by side |
| 4 | Scanning, gates, list, details | Works on a real project of the owner's |
| 5 | Advanced, references, history, states | Every option reachable, every state seen |
| 6 | Installer, README, docs | Installs and removes cleanly |

Opus leads and does the C code, the renderer work and the reviews. Subagents in moderation, as in
`CLAUDE.md`: Sonnet for defined pieces and tests, one independent Opus review after step 1 and one at
the end. The session carries on between steps without waiting, except for the logo.

## Done when

- [x] Reports from zips equal reports from folders on at least 60 packages, on Windows with harmless
      references and on Linux with the real ones (64 of 64 and 60 of 60)
- [x] No reference and no scanned `.tgz` file is ever unpacked to disk, checked while a scan runs
- [x] A second scan starts within 1 second, because the references stay loaded (a small package is answered
      after 0.4 s, a large first one takes longer)
- [x] Stage 2's files are unchanged (`git diff` shows nothing) and its verdicts are the same through the app
      (125 of 125; the probabilities are the same only for one report at a time)
- [x] 60 fps while 5,000 packages pass the gates, on the owner's PC (59.9)
- [x] The window opens within 1 second and uses under 150 MB, without the scanner and Stage 2 (0.25 s, 59 MB)
- [x] Almost no processor use when idle (1 to 2.5% of one core, as gitnewton)
- [x] Every scanner option is on the Advanced page, proven by the test
- [x] Tests for the core, image tests for the glass as in gitnewton, and the existing C tests pass
- [ ] The owner has scanned a real project and an npm package with it

## Ask the owner first

- publishing anything: a release, or the reference sets as files (live malware, only ever as encrypted zips)
- changing Windows Defender or any security setting
- changing thresholds, defaults or detection rules
- any change to gitnewton or to `stage 2 LLM Model/`

Approved with this spec: work in `frontend/`, `src/`, `tests/`, `docs/` and `specs/`; the Rust crates and
Python libraries named or needed here, with permissive licences; the model download; local commits. Push and
pull request at the end, when the owner says so.

## Known risks

- **Memory.** The PC has 8 GB with about 1 GB free. The full references need about 1.6 GB, so they may be
  too much here. Not measured on this PC; the memory of the half set is not measured at all.
- **Defender** may still react to a downloaded `.tgz` or to the scanner's memory. If it does, show what
  happened. Never work around it.
- **Loading time** on this PC is not measured. On the server it is 85 s for the full set.
- **Building the reference zips** needs the server, because the p100 set exists only there. Until they are
  published, the app works with the committed `data/v2` malware zips. Whether the committed
  `data/from-instance/benign` zips can serve as benign references is not checked; without benign
  references known mode gives many false alarms.
- **Pull requests 47 and 48** are not merged yet.

## Not in this version

macOS and Linux windows, scanning by server, a Rust version of Stage 2, automatic updates, watching
`npm install`, the count model of install scripts, light mode.

## Facts checked on 2026-12-24

- PC: Windows 10 Pro, i3-1315U, Intel UHD Graphics, 1920x1080 at 60 Hz, 8 GB. Rust 1.99.1 and 1.100.1
  installed. gitnewton measured 57 MB and 60 fps there with the same glass.
- gitnewton's changes to GPUI are 310 lines in 5 files. Its renderer is Direct3D 11, so Windows only.
- `data/v1`: 39,119 files, 123 MB zipped. `data/v2`: 38,623 files, 122 MB zipped.
- v8.2 on this branch is the merged one, and the published model has the checksum its installer expects.
- v8.2 measured 123 ms per package with 3 threads and 411 MB of memory
  (`STAGE2_V8_TO_V8_2_EVOLUTION.md`, on another machine).
- The current app looks for Stage 2 in `v3`, and one of its tests expects `v2`: both are out of date.
