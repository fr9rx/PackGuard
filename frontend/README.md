# The PackGuard app

A Windows window on top of the C scanner, for people who don't want to use a command line. It replaces
the earlier terminal interface and `packguard-cli`. `packguard` stays the core: the app starts it,
sends it packages and shows its reports. Everything runs on this PC.

What it must do is in [`../specs/packguard-app.md`](../specs/packguard-app.md); how it was built and
measured is in [`../docs/packguard-app.md`](../docs/packguard-app.md).

## Install or build

`target\packguard-setup.exe` installs the app for the current Windows user, without an administrator:
the app, the scanner, an uninstaller and shortcuts. Build it from the repository root:

```powershell
.\scripts\build-windows.ps1
.\frontend\scripts\build-installer.ps1
```

To build and start the app alone:

```powershell
cd frontend
cargo run --release -p packguard-window
```

It needs Rust 1.100.1 (chosen by `rust-toolchain.toml`), the Windows SDK for the shader compiler, and
a graphics chip with Direct3D 11. The app looks for `packguard.exe` next to itself, then in the
repository's `build` folder.

## References

Stage 1 compares packages with known malware, so it needs reference zips. They hold live malware and are
not part of the installer. From a checkout, make both offered sets, still encrypted:

```powershell
python scripts\build_reference_zips.py
```

The app finds them in `build\references`, or in `%LOCALAPPDATA%\PackGuard\references` with the same
folders (`full\malware`, `full\benign`, `half\malware`, `half\benign`). Your own zips or folders of zips
can be chosen on the Setup page. They are read in memory and never unpacked to disk.

## Light mode

A scan in light mode judges with two **model files** alone: a **malware file** and a **harmless file**, which works
as the veto against false alarms. They hold counts of what such packages look like, so no references are needed,
loaded or asked for. Both files come with PackGuard and are used unless you choose others, so a light scan works
right after installing. Each file is trained on its own, so one can be trained again without touching the other.

**Make your own files** on Advanced, under **Light model** (`packguard light`):

1. Malware and harmless packages come from the reference set chosen on Setup, or from your own zips or one folder
   for each side.
2. Choose the **view**: what the model reads of JavaScript. **AST** (the syntax tree, the default), **Normalised**
   (tokens with names made the same) or **Raw** (the bytes as they are). The other options of the command are below it,
   at the scanner's defaults.
3. Press one of the buttons. Each asks where to write, shows the progress and can be stopped.

| Button | Writes |
|---|---|
| Train both files… | `name-malware.model` and `name-harmless.model`, with their limits |
| Only the malware file… | the file you name; it has no limits yet |
| Only the harmless file… | the file you name; the malware file's limits no longer fit it |
| Measure limits | the limits of the two files chosen on the page, into the malware file (`--limits`) |

After training one side alone, **measure the limits** before a scan: choose the two files, and choose packages that
neither file counted. Without limits a scan does not start; with limits measured with another harmless file it runs
and warns that false alarms may differ. Merging files counted in parts (`--merge`) is for the command line only.

**Scan** by choosing **Light** as the mode in the scan panel. The button **Use it for scans** puts your own files in
place of those that come with PackGuard, and **Clear** goes back to them. **False alarms (%)** sets the share of harmless packages that may be flagged: 0.1, 0.5, 1, 2 (usual), 3, 5 or
10. Lower means fewer false alarms and less malware caught. The files fix how code is read, so the other scan options
are shown as unavailable; only the threads still count. Stage 2 works as in known mode: it judges every package. One whose
report holds no code is never put to it, because it would call an empty report clean; the package then keeps Stage 1's
answer, marked "Stage 2 did not check it". The box of a package names the two files by their checksums, says what the package
does that is most like malware, and lists the written rules that are true for it, each with its sentence and the file.

An app that remembers a single model file from before uses the two files that come with PackGuard.

### Rules

The malware file can also hold **written rules**, such as "sends all environment variables to the web". On Advanced,
under **Rules** (`packguard rules`), they can be read, changed, added, copied, deleted and switched on and off. The
malware file chosen for light mode is filled in. The language is explained in
[`../docs/writing-rules.md`](../docs/writing-rules.md).

- A press on a rule opens it: its name, group, sentence, strength, texts and condition. **Add an action…** lists what a
  package can do in plain words and puts the one you press into the condition.
- Only the scanner checks rules. A mistake is shown at its rule with its line, and rules with a mistake cannot be saved.
- Nothing is written before **Save** or **Save as…**. Leaving the page keeps the changes; opening another file or closing
  the app asks first. Rules that were not changed stay as they were written, with their comments.
- The malware file that comes with PackGuard is never changed, as the next version replaces it: **Save** asks for a file
  of your own, which light mode uses from then on.
- **Try a folder…** and **Try .tgz files…** show which rules match each package and what the package does, with the
  changes that are not saved. Only the rules are tried there, without the counts of the model files.
- **Read a text file…** and **Write a text file…** exchange rules with others. A read file is added or replaces all.

Saving leaves the limits of the malware file as they were. After adding many rules, measure them again.

## Stage 2

The Setup page installs Stage 2 with one click into `%LOCALAPPDATA%\PackGuard\stage2`: a private Python
environment with fixed library versions, unchanged copies of the files in `stage 2 LLM Model/v8/`, and the
model (147 MB). It ends with the model's own self-test. Python 3.10 to 3.13 must be installed.

The app checks the SHA-256 of every copied file before Stage 2 starts, and refuses to run a changed one. That also holds after an
update of the app that brings new Stage 2 files, such as the one of 2026-12-30: press the button on the Setup page once more.
[`stage2/bridge.py`](stage2/bridge.py) puts the overlapping pieces of each file in a report together again and passes on at most
1 MiB of a file and 4 MiB of a package, what runs first at the front, so that a large package cannot fill the memory. The box of
such a package says that Stage 2 read only a part. The bridge holds no detection logic.

## What the verdicts mean

Both stages judge every package, in all three modes. What Stage 1 says shows at once, and Stage 2's answer follows.

| Shown as | Colour | Meaning |
|---|---|---|
| Malicious | red | Both stages flagged it |
| Flagged by Stage 1 only | orange | Stage 1 flagged it, Stage 2 read it and did not. A false alarm, or malware that Stage 2 does not know |
| Flagged by Stage 2 only | orange | Stage 2 flagged it, Stage 1 knows nothing like it |
| Harmless | green | Neither stage flagged it. That is no proof: part of the newest malware gets past both |
| Flagged by Stage 1 | orange | Stage 1 flagged it and Stage 2 did not check it (off, not installed, failed, or no code to read) |
| Not flagged by Stage 1 | pale grey-green | Stage 1 did not flag it and Stage 2 did not check it, so it is not called harmless |
| Not judged | violet | It could not be read or scanned, so nothing is known about it. Also a `.tgz` or npm package that nothing flagged but that has other packages bundled inside, whose code the scanner does not read |

The box of a package says which stage said what, and why Stage 2 did not check it. Scans kept in the history from before this
rule still open: "cleared by Stage 2" reads as flagged by Stage 1 only, and "not flagged" as not checked by Stage 2.

Putting every package to Stage 2 takes longer: about 3 s for each on the owner's PC. Without it, switch Stage 2 off in the scan
panel.

The box of a package also has a line for the **JavaScript count model**: whether it flagged the package, its
score with the limit, and the file. The model looks at how code is built, not for a copy, so it can be the only
reason for a flag. Harmless code that went through `javascript-obfuscator` is flagged by it as well, and Stage 2 usually confirms that
false alarm. Its switch is in the
scan panel and on the Advanced page (`--count-model`), on in known mode.

With **Count model code shapes** (`--grammar`, next to it, off by default) the model reads whole pieces of code instead of
single tokens. The box of a package it flags then lists the shapes that weighed most, such as `I.I(S)` for a call
with a string. They explain the score; none of them is a reason on its own. The signs are explained in the
[running guide](../docs/running-guide.md#reading-code-shapes). The switch needs the count model, so each of
the two switches the other along when it has to.

Two more switches are about **install scripts**, both on in known mode:

- **Install tracing** (`--trace`) follows what an install script starts. The box then lists every started file or script, what the
  keyword rule found in it, and what could not be read. That list explains; the keyword rule on started files has no vote.
- **Install-command count model** (`--script-model`) judges the commands themselves. The box shows its score with the limit, the piece of
  the command that weighed most, and what the keyword rule says. Switched off, the keyword rule decides again.

Two more switches are in the scan panel and on the Advanced page:

- **Readable fixed names** (`--fixed-names`, on in known mode) keeps names that Node or the browser fix, such as `execSync`, readable when
  code is compared, because the author cannot rename them. Calibrate has the same switch. A calibration made before this version
  hid all names; a scan that uses it warns, and calibrating again fixes that.
- **Points for telling words** (`--word-points`, off, because they caught too little in their test) also flags a package whose JavaScript has enough telling words. A word
  scores more the more often malware uses it than harmless code does. The box shows the sum with its limit, whether it
  flagged, the words with the most points and how many more there are.

## Keys

| Key | Does |
|---|---|
| Tab, Shift+Tab | Next or previous control |
| Space, Enter | Press it; open the marked package |
| Arrow keys | Pick a segment; move through the results |
| Ctrl+1 to Ctrl+5 | Gates, List, Advanced, Setup, History |
| Ctrl+O, F5 | Choose a project, scan |
| Ctrl+S | Save the rules, on their page |
| Ctrl+F | Open the search of the list |
| Ctrl with an arrow key | Move the box of a package, as dragging it by its head does |
| Space or Enter, kept pressed | Delete, on the buttons that say "Hold to delete". Letting go early deletes nothing |
| Escape | Close the box, the menu of actions, the message, a past scan or a question about the rules |

With **reduced motion** on the Setup page, or switched on in Windows, nothing swings, stretches or grows. Holding to delete
works the same.

## Folders

| Folder | Holds |
|---|---|
| `crates/core` | Everything without a window: scanner process, npm download, Stage 2, history |
| `crates/glass` | The glass panels, the ground and the points, drawn with Direct3D 11 |
| `crates/window` | The app |
| `crates/setup` | The installer and uninstaller |
| `vendor` | GPUI 0.3.0 and its renderer with the glass hook, copied from gitnewton and never edited |
| `mockups/logos` | The logo ideas; `assets/logo.svg` is the one in use |

After changing the logo: `cargo run --release -p packguard-window --example icon`.

## Tests and measurements

```powershell
cargo test --release
cargo test --release -p packguard-core -- --ignored
target\release\packguard-app.exe --bench flow --packages 5000 --report bench.txt
powershell -File scripts\measure-idle.ps1 target\release\packguard-app.exe --no-intro
```

The second line needs the network and an installed Stage 2. The image tests save their pictures to
`target/images`.

## Licences

The glass, the splash screen, the text field and the installer come from gitnewton (MIT or Apache-2.0,
see `LICENSE-MIT` and `LICENSE-APACHE`). GPUI is Apache-2.0. The Fira fonts are under the SIL Open Font
License (`assets/fonts`).
