# 7. The data: sources, filters, sizes, limits

Stage 1 is a nearest-neighbour detector, so its reference sets are not a side issue: they are
half of the detector. This chapter describes every dataset the guide mentions, where it came
from, how it was filtered and what is still missing. The source for nearly everything here is
`dataset_index.md`, which the project keeps up to date whenever a dataset changes.

## 7.1 Why data decides so much

**Hardware picture: a lookup table instead of logic.** A ROM-based function generator is only as
good as its table. If an input pattern is not in the table, there is no logic to fall back on.

**Software reality.** For Stage 1, "the table" is the malware references (what counts as close to
malware) and the benign references (what is too close to normal code to count). The improvement
plan sums up the observation of the whole project: "every time the malware and benign reference
sets grew, detection improved and false alarms dropped", with the warning that growing them
carelessly does the opposite (`docs/stage1-improvement-plan.md`, section 6; chapter 8 shows the
v9 case).

## 7.2 Where the malware comes from

### DataDog's malicious software packages dataset

The main source is DataDog's public dataset, folder `samples/npm/malicious_intent/`: packages
created to attack, each stored as an encrypted zip (password `infected`). For v1, 23,825 of the
25,460 zips were used; the 1,635 zips over 1 MiB (about 21.6 GB) were skipped
(`dataset_index.md`, "v1 malware set"). DataDog also has a `compromised_lib` folder (real libraries
with injected code), which PackGuard has not used yet.

### Other providers (v9)

v9 checked other sources (`experiments/v9/providers.md`):

| Source | Status |
|---|---|
| NPMAnalysis (`lxyeternal/NPMAnalysis`) | Open; 6,420 tgz, 4,286 names; compiled from Backstabber's Knife Collection, DONAPI, GuardDog and others |
| malicious-package-dataset (`lxyeternal`) | Open; 19,061 usable tgz, 4,390 names; built from OSV and Snyk reports; labels not independently verified |
| npm-zoo | Open; 7 packages with doubtful labels |
| Backstabber's Knife Collection | Access on request from an institutional address |
| MalwareBench | Access on request |
| OpenSSF malicious-packages | Reports only, no package contents; used to confirm detections |
| Amalfi artifact, MalOSS | Names and hashes only |

The v9 references built from these were later removed (section 7.8).

## 7.3 Code shapes

Malware campaigns publish many near-identical packages: the same code with a different name,
endpoint or string. Keeping all of them wastes memory and load time and over-weights a few
campaigns. PackGuard groups packages by **code shape** and caps how many it keeps per shape.

**Hardware picture: a hash of the structure, not the values.** Like hashing a netlist with every
constant tied to a placeholder: two boards with the same circuit and different resistor values get
the same hash.

**Software reality.**

- **v1's shape:** the code with strings, numbers, comments and `_0x…` obfuscator names blanked out
  (`dataset_index.md`, "Filtering (static ratios)").
- **v2's shape:** per JavaScript file, strings, numbers, comments and `_0x…` names blanked and
  whitespace removed (`js_shape()`); per install-script text, words longer than 10 letters or
  holding digits replaced by `#` (`script_shape()`); the package shape is the hash of its sorted
  file shapes. It is finer than v1's (9,583 shapes over the usable packages), so v2's shape ids
  differ from v1's folder names (`dataset_index.md`, "v2 malware set"). These functions are in the
  Python builder `experiments/v2/scripts/build_dataset.py`, not in `src/`.

In the shipped reference sets, the code-shape id is the first folder: `<code-shape-id>/<package>@<version>/<file>`.
That is the **group** that `-k` reports and that `drop_repeats()` tracks (chapter 4, section 4.8).

## 7.4 The v1 malware set

| | |
|---|---|
| Location | `data/v1/malware_js_0.zip` to `malware_js_f.zip`, 16 encrypted zips, 123.8 MiB, split by the first hex character of the code-shape id |
| Size | 5,904 packages, 39,119 JavaScript files, about 708 MiB extracted; 4,778 code-shape groups (`experiments/v1/README.md`) |
| Built | 2026-10-23 |

Filtering, in order (`dataset_index.md`):

1. Packages whose JavaScript is identical to one already kept, ignoring whitespace: 5,342 dropped.
2. At most 3 packages per code shape: 5,089 dropped.
3. At most 3 versions per package name: 3,632 dropped.
4. Earliest published kept first.

Also dropped: 2,970 packages whose malware is only in an install script, 883 with no JavaScript, and
5 unreadable zips.

Profile: median package about 2.9 KB of JavaScript; 4,538 packages (77%) have 16 KiB or less. By
publish year: 11 from 2018–2022, 515 from 2024, 3,371 from 2025 and 2,007 from 2026.

Split into v1 chunks, the set has 190,939 chunks but only 69,249 distinct ones: many campaigns share
files byte for byte. The scanner scores each distinct chunk once.

## 7.5 The v2 malware set

| | |
|---|---|
| Location | `data/v2/malware_js_0.zip` to `malware_js_f.zip`, 16 encrypted zips, 123 MiB |
| Size | 6,500 packages in 6,500 code shapes, 38,623 files, 654 MiB of content |
| Built | 2026-10-26 by `experiments/v2/scripts/build_dataset.py` |

What changed from v1 (`dataset_index.md`):

- **Install scripts.** Each root `package.json` is reduced to its `preinstall`, `install` and
  `postinstall` commands and stored as `install_scripts.txt`, never as `package.json`. Commands that
  only launch a local `.js` file are left out. 1,991 packages keep install scripts; 952 of them have
  no JavaScript at all, so v1 could not have kept them.
- **A tuned ratio:** at most **1 package per code shape** and **3 versions per name**, **newest
  first**. The ratio experiment (`experiments/v2/README.md`) found that more examples per shape
  caught no extra malware and only cost memory and load time, and that newest-first raised AUC at
  the lowest cost. This is the project's general direction: start with the fewest features and static
  ratios, then tune each by accuracy against time.

Source: all 23,825 DataDog zips of 1 MiB or less; 22,907 usable; 8,689 dropped as identical to one
already kept; then the ratio keeps 6,500. By year: 469 from 2024, 3,900 from 2025, 2,131 from 2026.

## 7.6 The combined malware set: today's references

| | |
|---|---|
| Built | 2026-11-06 by `experiments/v7/scripts/merge_malware_refs.py` |
| Size | 8,440 package folders, 23,444 files, 486 MiB; 54,298 identical files dropped |
| Coverage | 91,639 distinct raw chunks and 19,213 normalised chunks, against 72,518 / 16,720 for v1 and 73,420 / 17,221 for v2 |

It folds v1 and v2 into one directory, keeping a single copy of every file. A package whose files
all duplicate an earlier one keeps no folder of its own. A benign control (`accepts@1.3.8`) scores
the same 0.6193 against the combined set as against v1 or v2 alone, so merging changed no verdict
(`dataset_index.md`).

**This is the "p100" malware reference set** of the learning curve and of the current headline
result: "8,440 malware folders" (`experiments/v10/README.md`, `experiments/v11/README.md`). Its
layout is `<package>@<version>/<file>`, without a code-shape level. The first folder is therefore a package version, not a
family, which is why calibrate groups by package name (chapter 5, section 5.18): 1,609 of the 5,142 names have several versions
(`experiments/v12/README.md`).

**What is inside, seen by later versions.** 713 of the 8,440 packages hold output of `javascript-obfuscator`, and none of the 1,949
benign references does (`experiments/v13/README.md`). This one imbalance explains most of what chapter 9 says about obfuscated code: every
check that compares the two sides learns that the tool belongs to malware.

### The references as they are shipped: full and half

The combined malware set and the benign references are in the repository as encrypted zips (`data/from-instance/`), and the
scanner can read such zips directly, without unpacking them (`--ref-zip`, `--benign-zip`). The Windows app uses one of two selections
(`dataset_index.md`, "The app's reference sets"):

| | Malware | Benign | Loading and memory on the owner's PC |
|---|---|---|---|
| Full (p100) | 8,440 packages | 1,949 | 71 s, 1,403 MiB |
| Half (p050) | 4,240 | 974 | 28 to 34 s, 556 MiB |

These loading times are the best argument for the planned light mode (chapter 10, section 10.3).

### The counts built into the program

Since v17 part of the data is inside `packguard` itself: two tables of counts, one from malware and one from benign code, made once from all p100
references, 7.95 million tokens per side (`experiments/v17/README.md`). v18 added the 256 grammar rules and a second pair of tables. v19 added a
third, much smaller pair for install commands: 34,000 characters per side (`experiments/v19/README.md`). They hold how often short
runs of syntax pieces occurred, no names, no strings and no files. Both sides are cut to the same number of tokens, because a model that has seen
more of one side would lean towards it.

## 7.7 Benign data

Benign data has two jobs: the **benign references** for the veto (`-B`) and **benign test packages**
for measuring false alarms. They must never overlap.

### v6 corpus and references

- **Raw corpus** (2026-10-29): 6,014 npm tarballs, 3,556 popular (random latest versions from the
  `npm-high-impact` list) and 2,458 long-tail (npm search results for generic keywords, at most
  2,000 downloads a month). Every DataDog `malicious_intent` name and every earlier benign test name
  was excluded (13,380 names), so no test package could enter the references.
- **Benign references:** 5,211 packages, 67,703 files, 171 MB of JavaScript; the scanner keeps 76,909
  distinct raw chunks and 50,211 distinct normalised chunks. Filter: `.js`, `.cjs`, `.mjs` outside
  `node_modules`; files of 64 KiB or less, smallest first, at most 128 KiB per package; identical
  files dropped.
- **Validation benign:** 120 packages set aside for tuning v6 (section 7.9).

### v7 corpus and references

- Downloaded on 2026-11-05 with the `npm` CLI (`npm search`, `npm pack`), because the registry API
  used in v6 was rate limited (`experiments/v7/README.md`).
- 2,821 tarballs (1,348 popular, 1,473 long-tail); 12,819 DataDog names excluded.
- **Reference set:** 2,549 packages, 29,654 files, 70.4 MiB of JavaScript, same filter as v6, no
  validation split.

### The learning-curve split

The learning curve (v8, v9) splits the 2,549 v7 packages into **600 benign test packages** and a pool
of the rest. At 100% the pool gives **1,949 benign references**
(`experiments/v8/results/results_seed1.md`). The build script asserts that no test name appears in
the pool or among the malware names (`experiments/v8/scripts/build_curve_sets.py`).

### Benign install scripts (v15)

The benign references and the 600 benign test packages hold no install scripts, and the 64 benign script packages of the v2 set were too few to say how
often a script rule raises a false alarm. v15 collected 1,922
benign npm packages that have one, from the metadata of the registry: 1,302 with a command of their own and 620 that only start a local file. It
is the first large set of its kind in the project. Its limit: nearly all were found by keyword search, partly with words such as `postinstall`,
so they are not an average of npm (`dataset_index.md`, "v15 benign install scripts").

### Install scripts of random npm packages (v19)

v19 filled that gap: 100,000 names drawn at random from the 4,777,506 on npm. 1,207 of the 99,693 looked up (1.2%) have an install script, and 667 of those hold a command
of their own. Half of them (334) were counted into the model of install commands, the other half (333) was kept aside to measure false alarms on scripts the model has
never seen (`dataset_index.md`, "v19 install scripts of random npm packages").

For tracing, v19 also fetched 730 benign packages whose install script starts a file, 591 of them a `.js` file. They are read in memory and never run.

### Random npm packages (v20)

The 600 benign test packages hold at most 128 KiB of JavaScript each, and large packages have more chances to raise a false alarm. v20 therefore drew 1,000 packages at random from all names on
npm, of any size up to 20 MB (`dataset_index.md`, "v20 random npm packages"). They only measure. A curious detail: 33 of the 1,052 names looked at were npm's placeholders for removed malware, about 3%.

**Their label is weaker than it sounds.** "Harmless" means that no list named them when they were drawn. Nobody read them, so a flagged one can also be a real find.

### Benign labels

Benign means: on the registry, not deprecated, not in any DataDog list. The labels were not audited
one by one. The v10 triage checked all 98 benign packages that were flagged at some point against the
npm registry and the OSV database: none had a malware advisory or a security holding version
(`experiments/v10/README.md`).

## 7.8 The v9 additions, and why they were removed

To test whether more data would help beyond 100%, v9 built new references from the other providers
(`dataset_index.md`, "v9 malware reference additions"):

- **Quality filter:** of 49,947 archives, 42,856 pass (unreadable, empty, placeholder, stub-only and
  under-256-byte packages dropped).
- **Leakage filter:** every package whose name is in a test set is dropped, and every exact test sample.
- **Deduplication** against the combined set and each other, a 1 MiB JavaScript cap, and the v2 ratio.
- **Result:** 1,604 new package folders, merged to 10,044 (+19%), plus 2,489 new benign references
  grown alongside.

Recall did not move (98.0% at 100%, 110%, 120% and 125%), while benign false alarms rose from 11.50% to
15.33% (`experiments/v9/results/curve_results.md`). The v10 triage traced 29 of the 92 false alarms at
125% to references added at 125%: they brought templates, short files and copied library code
(`experiments/v10/README.md`). The additions were deleted on 2026-11-16, and the combined set of 8,440
folders stayed the reference set.

The lesson for the fair: **more data is not automatically better data.** Unverified labels and
template-heavy samples add references that match normal code.

## 7.9 Test sets

| Set | Size | Built from | Used in |
|---|---|---|---|
| v1 detailed test | 195 packages: 50 `mal_known`, 35 `mal_newver`, 35 `mal_newname`, 50 `ben_popular`, 25 `ben_longtail`; at most 32 KiB of JavaScript each | v1 and DataDog, npm registry | v1 |
| v2 ratio / time-split set | 964 packages: `mal_shape` 300, `mal_stream` 200 (published on or after 2026-04-01), `ben_general` 400, `ben_scripts` 64 | DataDog, `npm-high-impact` | v2, v3, v5, v6 |
| v4 mangling benchmark | 712 targets: 480 malware variants and 232 benign controls, T1–T4 | v1 detailed test (120 malware, 58 benign with JavaScript) | v4, v5, v6 |
| v6 validation set | 960 targets, same design as v4, different packages, seed 20261030 | v1, DataDog, v6 raw corpus | v6 tuning |
| Mode test sets | 20,135 packages in many categories, real (downloaded) and invented (authored, inert) | v1/v2, DataDog pool, generators in `test-sets/scripts/` | sampling, source of the curve set |
| Learning-curve set, "the six test sets" | 1,846 malware in 5 categories, 600 benign | real categories of the mode test sets, v7 benign | v8 to v14, v16 to v20 |
| Real tools (v13) | 200 malware and 200 benign packages, each as published and after `terser`, `esbuild` and `javascript-obfuscator` (default and high preset) | p100 malware references, benign test packages | v13, v17, v18 |
| Real tools (v14) | 200 and 200 other packages, with two versions and three settings of the obfuscator | the same | v14 |
| Calibrate sample | 2,000 malware and all 1,949 benign references, each scanned with its own name hidden | p100 | v12 to v20 |

The four tiers of the v4 benchmark (`dataset_index.md`, "v4 mangling benchmark"):

| Tier | Transform |
|---|---|
| T1 format | Re-indent and add comments |
| T2 rename | Rename identifiers, strings, numbers and files |
| T3 padding | Insert 18 KiB of dead code |
| T4 base64 | Wrap the whole file in base64 |

The learning-curve set's malware categories and sizes, with the detections at p100
(`experiments/v11/README.md`, `experiments/v19/README.md`):

| Category | Packages | Detected (v11) | Detected today (v19 and v20) |
|---|---:|---:|---:|
| `known_mal_newname` | 500 | 481 | 499 |
| `new_mal_encoded` | 336 | 335 | 335 |
| `new_mal_scripts` | 285 | 280 | 280 |
| `new_mal_shape` | 225 | 214 | 215 |
| `new_mal_stream` | 500 | 492 | 493 |
| **Total** | **1,846** | **1,802** | **1,822** |

The categories come from the "real" (downloaded) part of the mode test sets: `known_mal_newname` from
the known set, the four `new_*` from the new set (the categories listed in `build_curve_sets.py`). They
are DataDog packages that were meant to have names outside v1 and v2. That is not quite true: 168 share a name with a reference
under another spelling, and 1,184 share a name or a whole file. The 662 that share nothing are counted separately since v14 (chapter 6,
section 6.8). `dataset_index.md` describes the mode test sets but has no entry of its own for the
learning-curve set; its description here comes from the v8 build script and the result files.

## 7.10 Handling live malware safely

The project handles real, working malware. The rules, from `dataset_index.md` and the README's safety
section:

- **Encrypted at rest.** Samples are committed only as ZipCrypto zips with the password `infected` (the
  same convention as DataDog), each under GitHub's 100 MB file limit.
- **Extracted only in WSL or on the server.** On Windows, antivirus quarantines files and many paths
  exceed 260 characters. This is why the guide's exercises use benign code only.
- **No `package.json`** is ever stored in a malware set, so npm lifecycle scripts cannot run;
  install scripts are stored as `install_scripts.txt`.
- **No execute bits**, and git stores `data/` byte for byte (`-text` in `.gitattributes`), so
  line-ending conversion never changes NCD results.
- **Read as text only.** The scanner never runs code, and nobody runs a sample with `node`, `npm` or
  Windows Script Host.
- **Reports** that contain malware text stay in WSL or on the server; the committed results are CSV
  and JSON with scores, sizes and names only (`experiments/v1/README.md`, "Files").
- **Authored test packages** are inert: endpoints under `.invalid`, dummy credential paths, no
  destructive or persistent commands.

## 7.11 What is still missing

From `dataset_index.md`, "Not yet collected", and the improvement plan:

- DataDog `compromised_lib` samples: real libraries with injected code. They need a diff against the
  clean version, which is also the plan's version-diff idea.
- Backstabber's Knife Collection and MalwareBench: access on request.
- The original archives of 87 malware references that only start a `.js` file. The stored copies lack that command, so tracing could not be measured on them (v19).
- DataDog zips over 20 MiB.
- **Newer malware.** v20 looked for packages that DataDog added since November and found none: its newest sample is from 2026-10-12.
- A larger benign **test** set, including packages over 32 KiB; the v4 benchmark has only 58 benign
  packages per tier.
- Bundled output, where many modules end up in one file (webpack, `esbuild --bundle`). Minified and
  obfuscated copies from `terser`, `esbuild` and `javascript-obfuscator` were added in v13
  (`docs/stage1-improvement-plan.md`, section 1); T1–T4 are synthetic transforms from `mangle.py`.
- Benign packages that were obfuscated by their own authors. None is in the references or the test sets, and how common they are on npm
  has not been measured.
- **The data set for light mode.** Its spec is confirmed and not started (`specs/light-mode-data.md`): every different real malware package from the
  public lists (about 10,000), the same amount of real benign code, labels checked by reading 1,000 packages of each side, and a test part that shares
  no name and no file with the rest. Chapter 10, section 10.3 says what it is for.

## Exercises

### 7.1 Groups and packages come from folders

The scanner learns groups and packages only from the folder layout. Scan the copy target and look at
`matched_packages`:

```powershell
$lab = "docs\stage1-guide\lab"
$r = build\packguard.exe -p 0 "$lab\refs" "$lab\targets\copy@1.0.0" | Out-String | ConvertFrom-Json
$r.matched_packages | Format-Table package, group, ncd, chunks
$r | Select-Object package, version | Format-List
```

**What you should see:** the match is package `invoice@1.0.0` in group `groupA`, exactly the two folder
names below `lab\refs`. The target's own `package` and `version` (`copy`, `1.0.0`) come from its folder
name, split at the last `@` (`package_id()` in `src/main.c`).

### 7.2 The two layouts

```powershell
$lab = "docs\stage1-guide\lab"
Get-ChildItem "$lab\refs" -Recurse -File | ForEach-Object { $_.FullName.Substring((Resolve-Path "$lab\refs").Path.Length + 1) }
Get-ChildItem "$lab\benign" -Recurse -File | ForEach-Object { $_.FullName.Substring((Resolve-Path "$lab\benign").Path.Length + 1) }
```

**What you should see:** malware references three levels deep, `<group>\<package>@<version>\<file>`;
benign references two levels deep, `<package>@<version>\<file>`. `docs/folder-layout.md` gives the exact
rules for both trees.

### 7.3 Think about it

The v9 additions raised false alarms without raising recall. Using section 7.8 and chapter 5's benign
check, explain in three sentences why adding malware references that contain copied library code can
raise false alarms even with the benign veto on. (Hint: what happens when the library itself is not in
the benign references?)
