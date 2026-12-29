# 3. Architecture: one scan from command line to report

This chapter follows one run of `packguard` from start to finish, at the level of "which
function does what, in which order". Chapter 4 then opens each source file.

## 3.1 The shape of a run

The program has three commands. `scan` is the one you use, and it is the default, so the word can be
left out. `calibrate` and `clean` are covered in section 3.11.

```
packguard [scan] [options] <reference_dir> <package_path>...

main()
 ├─ parse_args()                      options, --mode presets
 ├─ read_calibration()                only with -C
 ├─ stdout_binary()                   same bytes on Windows and Linux
 ├─ count_model_open()                only with --count-model 1 or --script-model 1
 ├─ open_zips()                       only with --ref-zip or --benign-zip
 ├─ load_references_from()  ×1 to 6   malware: raw, normalised, AST
 │    │                               benign:  raw, normalised, AST
 │    ├─ collect() or collect_archive()     read and chunk the files
 │    ├─ assign_holders(), assign_packages()  group, name and package per file
 │    ├─ drop_repeats()               keep one copy of each identical chunk
 │    ├─ is_boilerplate()             drop compiled stubs (raw malware only)
 │    ├─ exact_hash_build()           (token views of malware, all benign sets)
 │    ├─ run_pass(cache_worker)       C(x) for every reference, on all threads
 │    └─ build_digests()              LZJD digests and inverted index
 ├─ for each batch of packages: scan_batch()      (run_jobs() with --jobs)
 │    ├─ load_package()               every view of one package, then score_javascript()
 │    │    ├─ follow_scripts()           only with --trace 1 or --script-model 1
 │    │    └─ score_commands()           only with --script-model 1
 │    ├─ score_malware(), score_against()  every chunk against each reference set
 │    └─ write_package()              verdicts, scores, report
 │         └─ write_report()          JSON to stdout or a file
 └─ free everything, in reverse order
```

**Hardware picture:** boot ROM plus a streaming pipeline. The references are like a large
table loaded into memory once at boot. After that, packages stream through a fixed
sequence of stages (read, split, score, decide, write), and the table is only read.

**Software reality.** Loading is the expensive, one-time part: reading tens of thousands of
files, compressing every reference chunk once, building indexes. The README's speed table
for the v1 detailed test shows 43 s of loading against 25 s of scanning for 195 packages.
That is why the scanner takes many packages in one run: "many packages per run is much faster
than one run per package" (`README.md`).

## 3.2 Step 1: parsing the command line

`parse_args()` in `src/main.c` fills an `options` struct. It starts from
`default_options()`:

| Field | Default | `--mode known` sets | Option |
|---|---|---|---|
| `nthreads` | all logical processors (`cpu_count()`) | | `-j` |
| `candidates` | 256 | | `-p` |
| `min_js_bytes` | 256 | | `-m` |
| `min_norm_bytes` | 0 | 256 | `-M` |
| `drop_boilerplate` | 1 | 1 | `-b` |
| `use_cdc` | 0 | 2 (normalised view only) | `-c` |
| `normalised` | 0 | 1 | `-n` |
| `decode` | 1 | 2 (payload files) | `-e` |
| `collapse` | 0 | 1 | `-x` |
| `threshold` | −1 (off) | 0.70 | `-t` |
| `script_threshold` | 0.45 | 0.50 | `-s` |
| `norm_threshold` | −1, then copied from `threshold` | 0.65 | `-u` |
| `benign_candidates` | −1, meaning "use `-p`" | 64 | `-q` |
| `margin`, `norm_margin` | 0 | 0.10, 0.07 | `-g`, `-G` |
| `script_rule` | 0 | 1 | `--script-rule` |
| `count_model` | 0 | 1 | `--count-model` |
| `grammar` | 0 | 0 | `--grammar` |
| `trace` | 0 | 1 | `--trace` |
| `script_model` | 0 | 1 | `--script-model` |
| `fixed_names` | 0 | 1 | `--fixed-names` |
| `word_points` | 0 | 0 | `--word-points` |
| `ast_threshold` | −1 (no AST view) | | `-a` |
| `rule` | R1 | | chosen by `-C` |
| `clean` | off | | `--clean` |

Then it walks `argv` left to right. `--mode known` and `--mode new` are **presets**: they
overwrite a group of fields at the point where they appear. Because options are processed in
order, anything written **after** `--mode` overrides the preset. `--mode known -M 0`, for
example, gives v6's known mode without the v11 change.

`set_known_mode()` is the known preset shown in the table. `--mode new` sets fixed windows, no
normalised view, no decoding, boilerplate dropping, the primitive rule on, and 0.50 as the threshold
for JavaScript and install scripts.

Three more groups of options say where the input comes from: `--ref-zip` and `--benign-zip` (with
`--zip-password`) read references straight from encrypted zips, and `--jobs` reads the package paths
from standard input (sections 3.12 and 3.13).

After the options come the positional arguments: the reference directory, then one or more
package paths. With `--ref-zip` there is no reference directory, only packages. `parse_args()` then
rejects combinations that cannot work, for example:

- `-o` together with `-d`;
- more than one package without `-d` (one report file per package);
- package paths together with `--jobs`;
- `-B` together with `--benign-zip`;
- `--script-rule 1`, `--count-model 1`, `--trace 1`, `--script-model 1`, `--word-points 1` or `-C` without any threshold;
- `--grammar 1` without `--count-model 1`;
- `-a` without the normalised view and a threshold.

The exit status is 0 on success, 1 if anything failed and 2 for a usage error; `-h`
prints the usage and exits with 0.

## 3.3 Step 2: loading the references

`main()` calls `load_references_from()` once for each **view** of the malware references and, with
benign references, once for each view of those. A view is one way of reading the same files
(chapter 5, sections 5.1 and 5.13). Each call builds a separate `reference_set` (struct in
`src/scanner.h`), so there are two sets at the least in known mode and six at the most:

| Set | When | How files are read | Boilerplate dropped | Exact hash |
|---|---|---|---|---|
| malware raw | always | fixed windows (or CDC with `-c 1`), payload files with `-e 2` | yes, with `-b 1` | no |
| malware normalised | with `-n 1` | normalised token stream, CDC with `-c 1` or `-c 2` | no | yes |
| malware AST | with `-a`, or a `-C` file that holds a threshold for it | the syntax tree in one standard form | no | yes |
| benign raw, normalised, AST | with `-B` or `--benign-zip`, for each view above | like the malware view | no | yes |

Three functions in `src/main.c` decide how each view reads files: `raw_view_options()`,
`norm_view_options()` and `ast_view_options()`. They turn the options into a `view_options` struct
with six fields: `use_cdc`, `normalise` (0 raw, 1 normalised, 2 AST), `decode`, `collapse`,
`clean` and `fixed_names` (names the author cannot choose stay visible; chapter 5, section 5.22).

A `reference_source` says where the files come from: a folder, or an archive made from zips. From
here on the two behave the same.

Inside one `load_references_from()` call:

1. **Workers and threads.** It allocates one `scan_worker` per thread, each with its own LZMA
   encoder (`compressor_init()`), and starts a thread pool (`pool_create()`). Every
   reference set has its own pool and its own encoders.
2. **Files.** `collect()` walks the directory in sorted order (or `collect_archive()` walks the
   archive in the same order) and reads every `.js`, `.cjs`, `.mjs` and `install_scripts.txt` file
   into memory, split into chunks. A reference `package.json` is read for its install scripts too,
   near the top of the folder.
3. **Names.** `assign_holders()` gives each file a **group** and a **package name**;
   `assign_packages()` gives it a **package** (`<package>@<version>`, the second folder below the
   reference directory, or the first). The group is the first folder below the reference directory,
   the code-shape id in the v1 and v2 layout. In a flat set, where that first folder is itself
   `<package>@<version>`, the group is the package name without its version, so two versions of one
   package never count as two groups.
4. **One entry per chunk.** It builds an array of `ref_chunk`, one per chunk, pointing into
   the file buffers.
5. **Repeats.** `drop_repeats()` keeps one copy of each byte-identical chunk and remembers
   which other holders had a copy. In v1 this turns 190,939 chunks into 69,249
   (`dataset_index.md`), and it never changes a score: identical bytes give identical NCDs.
6. **Boilerplate.** For the raw malware set, `is_boilerplate()` drops chunks that are only a
   compiled module stub (chapter 5, section 5.7).
7. **Exact hash.** For the token views and the benign sets, `exact_hash_build()` builds a hash
   table of the kept chunks, so a byte-identical target chunk can be scored 0 without compression.
8. **C(x).** `run_pass(set, &p, cache_worker)` compresses every kept chunk once, on all
   threads, and stores the size in `csize`.
9. **Prefilter.** If `candidates` is non-zero and smaller than the number of kept chunks,
   `build_digests()` computes an LZJD digest per chunk and builds the inverted index.

Before all of this, with `--count-model 1` or `--script-model 1`, `count_model_open()` unpacks the count
tables that are compiled into the program. They are not references and are not read from disk.

The progress line on stderr summarises the result, for example the lab's
`4 reference files, 4 chunks, 3 distinct (1 boilerplate dropped), 3 packages`. When all sets are
loaded, the zips are closed: from then on everything is in memory.

## 3.4 Step 3: scanning in batches

`main()` hands the packages to `scan_batch()` 64 at a time (`BATCH_PACKAGES`). Batching has
one purpose: to give the threads enough work. A single small package might have one chunk;
64 packages usually have hundreds.

`scan_batch()` works in four phases.

### Phase A: read every package of the batch

For each package path it calls `load_package()`, which:

1. looks at the name: a file ending in `.tgz` or `.tar.gz` is an npm package file, and
   `archive_open_tgz()` reads it into memory;
2. reads the package once per view that is in use, into a `file_list` of `loaded_file`s, each holding
   its chunks (`collect_files_ex()` for a folder, `collect_archive()` for a package file);
3. with `--trace 1`, follows what the install scripts start (`follow_scripts()`, right after the raw
   view; chapter 4, section 4.23). A started JavaScript file with another name, say `build.dat`, is
   added to every view;
4. with `--script-model 1`, calls `score_commands()`, which scores the install commands against the
   count model of install commands (chapter 4, section 4.18);
5. with the count model or `--word-points 1`, calls `score_javascript()`, which reads the JavaScript once
   more as a syntax tree, scores it against the model (same section) and marks the telling words in it
   (chapter 4, section 4.24).

Everything is kept in one `package_job` per package, together with where its chunks begin in the batch
(`first[v]`) and how many it has (`count[v]`) in each view. The time spent here becomes the start of
the package's `seconds`. This phase runs on the main thread.

What gets read from a package (`collect()` in `src/scanner.c`):

- every `.js`, `.cjs` and `.mjs` file below the path, in sorted order, except inside
  `node_modules`;
- the `package.json` at the root only, reduced to its install scripts (raw view only);
- with `--trace 1`, also the files that those scripts start, whatever they are called;
- with `-e 2`, every encoded payload inside a JavaScript file, as an extra file named
  `<file>#payload<n>`.

For a package file, JavaScript inside bundled `node_modules` folders is counted and announced:
"N files of packages bundled inside it were not judged".

A package that cannot be read fails on its own; the rest of the batch goes on.

### Phase B: flatten

For each view, all chunks of all loaded packages go into one array of pointers. The pointers point
into the file buffers; nothing is copied.

### Phase C: score

`score_malware()` scores each view's array against that view's malware set. Then `score_against()`
scores the same arrays against the benign sets. Both call `score_chunks()`, which fills an array of
`chunk_score` (`ncd` and the index of the closest reference) and an array of per-chunk times.

When the closest groups are wanted (`-k`, or a rule from `-C` that reads more than one), the malware
scoring runs 256 chunks at a time (`BATCH_CHUNKS`), so the table of per-group results, which has one
row per chunk and one column per group, never grows past 256 rows.

### Phase D: decide and write

For each package in order, `scan_batch()` adds the chunk times to the package's `seconds`,
then calls `write_package()`, which finds the package's slice of each score array.

## 3.5 Step 4: the decision for one package

`write_package()` in `src/main.c` turns scores into a verdict. A package is **flagged when any one of
these channels says so**. There is no vote and no sum.

| Channel | In `--mode known` | What flags |
|---|---|---|
| Raw chunk distances | on | one counted chunk within its threshold and, for non-scripts, past the benign check |
| Normalised chunk distances | on | the same, with its own threshold and margin |
| Install-script rule (`--script-rule`) | on, but without a vote while `--script-model` is on | a script that combines network use with host, environment, command, encoding or a sensitive path |
| Count model (`--count-model`) | on | the package's best window of JavaScript scores above the model's threshold |
| Count model of install commands (`--script-model`) | on | the best window of the commands scores above that model's threshold; the rule's verdict on commands is then only reported |
| AST chunk distances (`-a`) | off | like the normalised view, with the AST threshold |
| Points for telling words (`--word-points`) | off | the points of all telling words in the package's JavaScript add up to more than the limit |

Three options change what the channels read but add no channel of their own: `--clean` takes an
obfuscator's work off before every view (off by default), `--grammar 1` makes the count model
read whole code shapes (off by default), and `--fixed-names` leaves the names visible that Node and the
browser fix (on in known mode; chapter 5, section 5.22).

A fourth one, **install tracing** (`--trace`, on in known mode), follows what the
install scripts start (chapter 5, section 5.20). Started files are compared and counted like any
`.js` file, and the commands of started shell files and `npm run` scripts count as install scripts for
the keyword rule and the command model. The keyword rule also judges each started JavaScript file.
That last verdict does **not** flag the package: it failed its test (99 of 591 harmless packages), so the
constant `STARTED_RULE_VOTES` is 0. The report gives it as `install_trace.flagged`, next to `votes: false`.

In detail:

1. **Raw chunks, one by one.**
   - Is it a JavaScript chunk shorter than `-m` (default 256 bytes)? Then it is marked
     `ignored`: it is still reported, but does not count.
   - Its threshold is `-s` for install scripts and `-t` for everything else.
   - The distance that is judged comes from `judged_distance()`: with the default rule R1 it is the
     chunk's NCD to its closest reference. Other rules, chosen by `-C`, ask for several close groups
     (chapter 5, section 5.18).
   - It is flagged when `chunk_flagged()` says so: distance at or below the threshold and, with
     benign references, `distance + margin < benign_ncd`. Install scripts skip the benign check.
   - A chunk that is not ignored, is within its threshold, and was rejected by the benign check
     adds 1 to `benign_vetoed`.
   - The lowest NCD among non-ignored chunks is the raw score.
2. **Fallback.** If every raw chunk was ignored, the largest one is un-ignored and sets the raw
   score, and the report gets `low_confidence: true`. Being un-ignored, it can also flag. Every
   package with JavaScript keeps a score for Stage 2. If the normalised score turns out lower, the
   `low_confidence` mark is removed.
3. **Normalised chunks**, the same way in `judge_view()`, with `-u` and `-G`, and with `-M` as the
   minimum length. There is no fallback for this view. The AST view, when on, goes through the same
   function.
4. **Package score** = the lower of the raw and normalised scores; `score_view` says which. The AST
   view has its own `score_ast` and does not change `score`.
5. **Install-script rule.** `package_primitive_hits()` collects the keywords of the install scripts
   and `primitives_flagged()` judges them. In `--mode new` the same rule reads the JavaScript too.
   With `--trace 1` the commands found behind the scripts are read with them.
6. **Count model of install commands**, with `--script-model 1`:
   `job->commands.score > count_model_threshold()`. It takes over the vote of step 5 on commands
   (chapter 5, section 5.21).
7. **Count model.** `job->habit.score > count_model_threshold()`. The benign references have no say
   here; the model has its own benign counts.
8. **Points for telling words**, with `--word-points 1`: the points of all telling words of the package,
   added up, are above the limit (`word_points_sum() > js_word_points.threshold`; chapter 5, section 5.23).
9. **`matched_packages`**: every reference package that was the closest match of at least one
   non-ignored raw chunk, with its lowest NCD and how many chunks it matched, closest first.

Note the subtle point that the README stresses: `flagged` is **not** `score <= threshold`.
Different chunk kinds have different thresholds, the benign check can reject a close chunk, and some
of the channels do not use distances at all. A package can have a high score and be flagged by a
count model or the script rule, with `score` still showing the distance.

## 3.6 Step 5: the report

`write_package()` fills a `package_report` struct (in `src/report.h`) with pointers into
memory it already holds, and `write_report()` in `src/report.c` prints it as JSON. Optional
fields appear only when they mean something:

| Fields | Appear when |
|---|---|
| `threshold`, `flagged` | a threshold is set (`-t` or a mode) |
| `score_raw`, `score_normalized`, `score_view`, `normalized_match`, `normalized_chunks` | the normalised view is on |
| `score_ast`, `ast_match`, `ast_threshold`, `ast_flagged`, `ast_chunks` | the AST view is on |
| `ignored_small_chunks`, `ignored_small_norm_chunks`, `ignored_small_ast_chunks`, `low_confidence` | there is something to report |
| `rule`, and `rule_ncd` per chunk | `-C` |
| `clean` | `--clean only` or `both` |
| `primitive_score`, `primitive_flagged`, `primitive_hits` | `--mode new`, or `--script-rule 1` (install scripts only) |
| `count_score`, `count_threshold`, `count_flagged`, `count_match` | `--count-model 1` |
| `count_grammar`, `count_shapes` | `--grammar 1` (shapes only when the model flagged) |
| `names`, always `fixed` | `--fixed-names 1`, when the normalised view or the count model reads such names |
| `word_points`: `score`, `threshold`, `flagged`, `words` | `--word-points 1` (`score` is `null` without JavaScript) |
| `script_model`: `score`, `threshold`, `flagged`, `keywords`, `text` | `--script-model 1` (`score` is `null` and `text` is left out without commands) |
| `install_trace`: `flagged`, `votes`, `items` | `--trace 1` |
| `benign_vetoed`, `benign_ncd`, `benign_match` | benign references |
| `near` per chunk | `-k`, or a `-C` rule that reads several groups |

Numbers have four decimals.

Where the JSON goes:

- with `-d <dir>`: one file per package, `<dir>/<package folder name>.json`;
- with `-o <file>`: that file;
- with `--jobs`: one line on stdout, inside a `report` event;
- otherwise: stdout.

Progress goes to stderr: one line per raw chunk (not with `--jobs`), one summary line per package, then
a line for the primitive rule and one for the count model when they are on. The count model of install
commands adds a line when there are commands, and tracing when the scripts lead somewhere:

```
packguard:   index.js @0: ncd 0.7655
packguard: docs\stage1-guide\lab\targets\renamed@1.0.0: 1 files, 1 chunks, score 0.0000, raw 0.7655, normalised 0.0000, 0.0 s
packguard: docs\stage1-guide\lab\targets\renamed@1.0.0: primitive score 0
packguard: docs\stage1-guide\lab\targets\renamed@1.0.0: count model -0.1111 in index.js
```

One oddity to know before someone points at it: when the normalised view is on but every normalised
chunk of a package is ignored, the summary line on stderr prints an enormous number after
`normalised` (the program's "no value" marker, the largest number a `double` holds). The JSON report
leaves the field out, so only the progress line looks strange.

Keeping the two streams apart is what lets scripts pipe the JSON straight into a parser.

## 3.7 Where the memory lives

A short ownership map, which helps when asked "how do you avoid leaks?" (chapter 4 goes into
each function):

| Memory | Owner | Freed by |
|---|---|---|
| File bytes | one `chunk_list.buffer` per file | `free_chunks()`, via `free_files()` |
| Chunks | `file_chunk` structs that point into that buffer, never copies | same |
| Reference arrays, names, indexes, digests | the `reference_set` | `free_references()` |
| LZMA encoder state | one `compressor` per worker thread | `compressor_free()` in `free_references()` |
| Count tables | one `count_model` each | `count_model_free()` at the end of `main()` |
| Trace of install scripts: item names, command text, started files | `package_job.trace` | `free_trace()` at the end of `scan_batch()` |
| Zip and `.tgz` contents | an `archive` | `archive_free()`: zips after loading, a package file after its package is read |
| Batch arrays (chunks, scores, times, near lists) | one `view_scores` per view in `scan_batch()` | the end of `scan_batch()` |
| Per-package files, error text, window file name | `package_job` | the end of `scan_batch()` |
| Report rows and shape texts | `write_package()` | its `done:` label |

Every allocating function returns −1 or NULL on failure and leaves its outputs empty or
freed. The code uses a single `goto done` or `goto fail` exit per function, the usual C
pattern for releasing everything in one place.

## 3.8 Where the time goes

For each package, the report's `seconds` is its read time (which includes scoring it with the count
model) plus the scoring time of each of its chunks, summed over every reference set it was scored
against. When chunks are scored one per thread, a chunk's time is the time of the thread that scored
it; when one chunk is split over all threads, it is the wall time of that split.

The cost per target chunk is roughly:

- one compression of the chunk alone (its `C(y)`);
- one LZJD digest and one index query (if the prefilter is on);
- up to 256 compressions of the chunk with a reference preloaded (`C(y|x)`);

and that again for each further reference set. That is why known mode with benign references
is slower than plain raw scoring: in v6 it was 469 s for the 712 benchmark targets, of which
94 s were loading the four reference sets (`experiments/v6/README.md`).

The count model is cheap beside this, because it looks at no reference: about 2 ms per package
(`experiments/v17/README.md`).

## 3.9 One package end to end: the renamed lab target

Here is everything above applied to one real run: the lab's `renamed@1.0.0` (the invoice code with
every name, string and number changed and the layout rewritten) in known mode with the lab's benign
references.

```powershell
build\packguard.exe --mode known -B docs\stage1-guide\lab\benign docs\stage1-guide\lab\refs docs\stage1-guide\lab\targets\renamed@1.0.0
```

The numbers below are from the Windows build and a checkout whose lab files end their lines in
CR LF. Raw distances see every byte, so with other line endings the raw numbers differ a little.

### What stderr says

```
packguard: 4 reference files, 4 chunks, 3 distinct (1 boilerplate dropped), 3 packages, loaded in 0.0 s on 8 threads, no prefilter: NCD on every chunk
packguard: normalised view: 3 reference files, 3 chunks, 3 distinct, 3 packages, loaded in 0.0 s
packguard: benign references: 2 files, 2 distinct chunks, 2 normalised, 2 packages, loaded in 0.0 s
packguard:   index.js @0: ncd 0.7655
packguard: docs\stage1-guide\lab\targets\renamed@1.0.0: 1 files, 1 chunks, score 0.0000, raw 0.7655, normalised 0.0000, 0.0 s
packguard: docs\stage1-guide\lab\targets\renamed@1.0.0: primitive score 0
packguard: docs\stage1-guide\lab\targets\renamed@1.0.0: count model -0.1111 in index.js
```

Read it line by line:

1. **Malware raw set.** Four files (`invoice`'s and `calendar`'s `index.js`, `calendar`'s
   `install_scripts.txt`, the `reexport` stub), each one chunk. The stub was dropped as boilerplate,
   so three remain. With three references and `-p 256`, there is nothing to prefilter. The thread
   count is the machine's processor count; yours may differ.
2. **Malware normalised set.** Three files: the normalised view reads JavaScript only, so the install
   script is not here, and it keeps every chunk, so the stub is here (boilerplate dropping applies to
   the raw malware set only).
3. **Benign sets.** Two packages, one chunk each, in both views.
4. **One raw chunk** of the target, at NCD 0.7655 to its closest malware chunk. Only raw chunks get a
   progress line.
5. **The summary:** one file, one raw chunk, package score 0.0000, which came from the normalised view.
6. **The two extra channels.** The primitive rule read the install scripts, of which there are none:
   score 0. The count model read `index.js` and found that the benign counts predict it better than
   the malware counts: −0.1111, far below its threshold of 0.6866. Tracing (`--trace`) and the count
   model of install commands (`--script-model`) have nothing to work on here, since the package has no
   install scripts: when on, they add only an empty `install_trace` and a `script_model` whose score
   is `null`.

### What the report says

The JSON on stdout, with the long `text` field shortened and the empty `script_model` and `install_trace` left out here:

```json
{
  "package": "renamed",
  "version": "1.0.0",
  "score": 0.0000,
  "score_raw": 0.7655,
  "score_normalized": 0.0000,
  "score_view": "normalized",
  "normalized_match": { "file": "groupA/invoice@1.0.0/index.js", "package": "invoice@1.0.0", "start": 0, "ncd": 0.0000 },
  "threshold": 0.7000,
  "flagged": true,
  "names": "fixed",
  "primitive_score": 0,
  "primitive_flagged": false,
  "primitive_hits": "",
  "count_score": -0.1111,
  "count_threshold": 0.6866,
  "count_flagged": false,
  "count_match": { "file": "index.js", "token": 88, "tokens": 256 },
  "benign_vetoed": 0,
  "seconds": 0.0024,
  "matched_packages": [
    { "package": "invoice@1.0.0", "group": "groupA", "ncd": 0.7655, "chunks": 1 }
  ],
  "chunks": [
    { "file": "index.js", "kind": "js", "start": 0, "ncd": 0.7655, "threshold": 0.7000, "flagged": false, "match": { "file": "groupA/invoice@1.0.0/index.js", "package": "invoice@1.0.0", "start": 0 }, "benign_ncd": 0.9002, "benign_match": "calendar@2.0.0/index.js", "text": "..." }
  ],
  "normalized_chunks": [
    { "file": "index.js", "start": 0, "length": 684, "ncd": 0.0000, "match": "groupA/invoice@1.0.0/index.js", "benign_ncd": 0.6520, "benign_match": "slugs@1.4.0/index.js", "threshold": 0.6500, "flagged": true }
  ]
}
```

Follow the decision in `write_package()`:

- **Package and version** come from the folder name `renamed@1.0.0`, split at the last `@`.
- **The raw chunk** is 0.7655 from `invoice`, above the raw threshold 0.70, so `flagged: false`. It
  was never within the threshold, so it is not counted as vetoed either. Its closest benign chunk is
  `calendar`, at 0.9002.
- **The normalised chunk** is 684 bytes, above `-M 256`, so it counts. Its distance is 0.0000 (an exact
  hash hit: the renamed code has exactly the original's token stream), under the normalised threshold
  0.65, and 0.0000 + 0.07 is less than its benign distance 0.6520, so `flagged: true`.
- **The package** is flagged because one counted chunk is. The primitive rule and the count model
  stay quiet, and they do not need to agree: any one channel is enough. Its `score` is the lower of
  the two views, and `score_view` says the normalised view set it. The top-level `threshold` is the
  raw one; each chunk carries its own.
- **`names`** says that names fixed by Node or the browser were left visible. This file uses none, so its
  normalised text is the same as with all names hidden.
- **`count_match`** names the window the count score came from: 256 tokens from token 88 of the file's 346
  (a window holds up to 256).
- **`matched_packages`** lists `invoice@1.0.0` with the raw chunk's NCD, because it is built from raw
  chunks only; the normalised match is in `normalized_match`.
- **`seconds`** is the package's read time plus its chunks' scoring times across all four reference
  sets; it varies from run to run.

## 3.10 The design in five sentences

1. Load every reference set once, compress each reference chunk once, index it once.
2. Read packages in batches of 64 and split their files into chunks without copying.
3. For each chunk, use LZJD to pick 256 likely references, then compute NCD against them on
   all threads.
4. Decide per chunk with a threshold and, in known mode, a benign margin, and add checks that need no
   reference: the install-script rule, the count model and, with `--script-model 1`, the count model of
   install commands; any one of them flags the package.
5. Write one JSON report per package that shows every chunk, its closest match and why it
   was or was not flagged.

## 3.11 The other two commands: `calibrate` and `clean`

`main()` looks at the first argument before anything else:

```c
if (argc > 1 && strcmp(argv[1], "calibrate") == 0)
    return run_calibrate(argc, argv);
if (argc > 1 && strcmp(argv[1], "clean") == 0)
    return run_clean(argc, argv);
if (argc > 1 && strcmp(argv[1], "scan") == 0) {
```

**`packguard calibrate`** answers one question from the references alone: how many close reference
groups should a chunk need before it counts? `run_calibrate()` takes the views and limits of
`--mode known`, loads the references, hides one sampled package at a time, scans it against the rest
and writes the chosen rule to `calibration.json`. A later `scan -C calibration.json` applies it.
Details in chapter 4, section 4.17, and chapter 5, section 5.18. It does not measure the install-script
rule or the count model, because neither looks at the references.

```
calibrate:  load references → draw samples → scan each with itself hidden → judge all 7 rules → write JSON
```

**`packguard clean <file>`** shows what the de-obfuscator makes of one file (chapter 5, section
5.14). `run_clean()` reads the file, calls `clean_js()`, writes the cleaned code to stdout and one
summary line to stderr. No references are involved. On the lab's obfuscated target:

```
packguard: docs/stage1-guide/lab/targets/obfuscated@1.0.0/index.js: changed, solved; tables 1, strings 26, lookups 0, joins 0, calls left 0
```

## 3.12 Where the files can come from: folders, zips and `.tgz` packages

The PackGuard datasets are stored as encrypted zips, because unpacked malware must not lie on a
disk. npm itself delivers a package as a `.tgz` file. The scanner reads both **in memory, without
unpacking anything to disk** (chapter 4, section 4.21).

- `--ref-zip <path>` gives the malware references as one zip, or as every `.zip` in a folder, in
  place of the reference directory. `--benign-zip` does the same for `-B`. The zips are read as if
  unpacked into one folder one after another, so the resulting `reference_set` is the same as from a
  folder.
- A package path that is a file ending in `.tgz` or `.tar.gz` is opened as an npm package.

```
folder ──────────────── collect() ───────────┐
zip(s) → archive list → collect_archive() ───┼→ file_list → chunks
.tgz ─→ archive list → collect_archive() ────┘
```

**Hardware picture:** memory-mapped I/O. One set of load instructions reaches RAM and a device
register alike, because both sit behind the same address interface. **Software reality.** Both
paths end in `collect_one()`, which takes an `input_file` that is either a path on disk or an entry
of an archive. Everything after it cannot tell the difference.

## 3.13 `--jobs`: a scanner that stays running

Loading the references is the slow part, so a graphical program should not start the scanner once per
package. With `--jobs` the scanner loads once and then waits:

- paths arrive on standard input, one per line;
- every answer is one JSON object on one line of standard output, with an `event` field:
  `loading`, `warning`, `ready`, `unscanned`, `report`, `failed` or `fatal`;
- each path gets exactly one `report` or one `failed`;
- the program ends when standard input closes.

`run_jobs()` takes whatever lines are waiting, at most 16 (`JOB_BATCH`), and hands them to the same
`scan_batch()`. A single line therefore starts at once. For two paths, one of which does not exist
(the report line cut short here):

```
{"event":"loading","set":"malware","view":"raw","step":"read","done":0,"total":0}
{"event":"ready","seconds":0.00,"threads":8,"malware_packages":3,"benign_packages":0}
{"event":"report","path":"docs\\stage1-guide\\lab\\targets\\copy@1.0.0","report":{"package": "copy", ...
{"event":"failed","path":"docs\\stage1-guide\\lab\\targets\\missing@0.0.0","message":"docs\\stage1-guide\\lab\\targets\\missing@0.0.0: no such file or directory"}
```

## Exercises

### 3.1 Usage and exit codes

```powershell
build\packguard.exe -h
"exit code: $LASTEXITCODE"
build\packguard.exe docs\stage1-guide\lab\refs
"exit code: $LASTEXITCODE"
build\packguard.exe -p 0 docs\stage1-guide\lab\refs docs\stage1-guide\lab\targets\missing@0.0.0
"exit code: $LASTEXITCODE"
```

**What you should see:** the usage text and 0; the usage text and 2 (a reference directory
but no package is a usage error); then a report-free failure,
`no such file or directory` and `scan failed`, and 1.

### 3.2 Many packages, one run

Scan every lab target in one run, one report per package:

```powershell
$lab = "docs\stage1-guide\lab"
$out = Join-Path $env:TEMP "pg-lab-reports"
New-Item -ItemType Directory -Force $out | Out-Null
$targets = (Get-ChildItem "$lab\targets" -Directory).FullName
build\packguard.exe -p 0 -d $out "$lab\refs" @targets
Get-ChildItem $out -Filter *.json | Select-Object Name, Length
```

**What you should see:** on the console, the references are loaded once (one load line),
then for each package its chunk lines and a summary line with its score. In the report
folder, one JSON file per package, named after the package folder. `Get-ChildItem` returns
the targets in alphabetical order, so the scanner sees and reports them in that order too.

### 3.3 Options after `--mode`

Run the one-line `tiny` target in known mode twice, once as is and once with `-M 0` after
the mode:

```powershell
$lab = "docs\stage1-guide\lab"
$a = build\packguard.exe --mode known -B "$lab\benign" "$lab\refs" "$lab\targets\tiny@1.0.0" | Out-String | ConvertFrom-Json
$b = build\packguard.exe --mode known -B "$lab\benign" -M 0 "$lab\refs" "$lab\targets\tiny@1.0.0" | Out-String | ConvertFrom-Json
"default: $($a.ignored_small_norm_chunks)   with -M 0: $($b.ignored_small_norm_chunks)"
```

**What you should see:** `1` for the first run (the tiny file's normalised chunk is under
256 bytes and is left out) and nothing for the second (with `-M 0` no normalised chunk is
ignored, so the field is not written). The later option won. In the first run's progress
lines you also see the very large `normalised` number described in section 3.6.
