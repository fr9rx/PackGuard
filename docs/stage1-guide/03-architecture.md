# 3. Architecture: one scan from command line to report

This chapter follows one run of `packguard` from start to finish, at the level of "which
function does what, in which order". Chapter 4 then opens each source file.

## 3.1 The shape of a run

```
packguard [options] <reference_dir> <package_path>...

main()
 ├─ parse_args()                     options, --mode presets
 ├─ stdout_binary()                  same bytes on Windows and Linux
 ├─ load_references_ex()  ×1 to 4    malware raw, malware normalised,
 │                                   benign raw, benign normalised
 │    ├─ collect()                   walk folders, read and chunk files
 │    ├─ assign_names()              group and package per file
 │    ├─ drop_repeats()              keep one copy of each identical chunk
 │    ├─ is_boilerplate()            drop compiled stubs (raw malware only)
 │    ├─ exact_hash_build()          (normalised and benign sets)
 │    ├─ run_pass(cache_worker)      C(x) for every reference, on all threads
 │    └─ build_digests()             LZJD digests and inverted index
 └─ for each batch of 64 packages: scan_batch()
      ├─ collect_files_ex()          raw view, then normalised view, per package
      ├─ score_chunks()  ×1 to 4     every chunk against each reference set
      └─ write_package()             verdicts, scores, report
           └─ write_report()         JSON to stdout or a file
```

**Hardware picture: boot ROM plus a streaming pipeline.** The references are like a large
table loaded into memory once at boot. After that, packages stream through a fixed
sequence of stages (read, split, score, decide, write), and the table is only read.

**Software reality.** Loading is the expensive, one-time part: reading tens of thousands of
files, compressing every reference chunk once, building indexes. The README's speed table
for the v1 detailed test shows 43 s of loading against 25 s of scanning for 195 packages.
That is why the scanner takes many packages in one run: "many packages per run is much faster
than one run per package" (`README.md`).

## 3.2 Step 1: parsing the command line

`parse_args()` in `src/main.c` fills an `options` struct. It starts from defaults:

| Field | Default | Option |
|---|---|---|
| `nthreads` | all logical processors (`cpu_count()`) | `-j` |
| `candidates` | 256 | `-p` |
| `min_js_bytes` | 256 | `-m` |
| `min_norm_bytes` | 0 | `-M` |
| `drop_boilerplate` | 1 | `-b` |
| `use_cdc` | 0 | `-c` |
| `normalised` | 0 | `-n` |
| `decode` | 1 | `-e` |
| `collapse` | 0 | `-x` |
| `threshold` | −1 (off) | `-t` |
| `script_threshold` | 0.45 | `-s` |
| `norm_threshold` | −1, then copied from `threshold` | `-u` |
| `benign_candidates` | −1, meaning "use `-p`" | `-q` |
| `margin`, `norm_margin` | 0 | `-g`, `-G` |

Then it walks `argv` left to right. `--mode known` and `--mode new` are **presets**: they
overwrite a group of fields at the point where they appear. Because options are processed in
order, anything written **after** `--mode` overrides the preset. `--mode known -M 0`, for
example, gives v6's known mode without the v11 change.

`--mode known` sets: CDC on the normalised view only (`use_cdc = 2`), normalised view on,
payload files (`decode = 2`), repeat collapsing, boilerplate dropping, thresholds 0.70 raw,
0.65 normalised and 0.50 install scripts, margins 0.10 and 0.07, benign prefilter 64, and
`min_norm_bytes = 256`. `--mode new` sets fixed windows, no normalised view, no decoding,
primitives on, and 0.50 for both thresholds.

After the options come the positional arguments: the reference directory, then one or more
package paths. Two checks protect against mistakes: `-o` and `-d` cannot both be given, and
more than one package needs `-d` (one report file per package).

The exit status is 0 on success, 1 if any package failed and 2 for a usage error; `-h`
prints the usage and exits with 0.

## 3.3 Step 2: loading the references

`main()` calls `load_references_ex()` up to four times. Each call builds a separate
`reference_set` (struct in `src/scanner.h`):

| Set | When | How files are read | Boilerplate dropped | Exact hash |
|---|---|---|---|---|
| malware raw | always | fixed windows (or CDC with `-c 1`), payload files with `-e 2` | yes, with `-b 1` | no |
| malware normalised | with `-n 1` | normalised token stream, CDC with `-c 1` or `-c 2` | no | yes |
| benign raw | with `-B` | like malware raw | no | yes |
| benign normalised | with `-B` and `-n 1` | like malware normalised | no | yes |

Two functions in `src/main.c` decide how each view reads files: `raw_view_options()` and
`norm_view_options()`. They turn the options into a `view_options` struct with four flags:
`use_cdc`, `normalise`, `decode`, `collapse`.

Inside one `load_references_ex()` call:

1. **Workers and threads.** It allocates one `scan_worker` per thread, each with its own LZMA
   encoder (`compressor_init()`), and starts a thread pool (`pool_create()`). Every
   reference set has its own pool and its own encoders.
2. **Files.** `collect()` walks the directory in sorted order and reads every `.js`, `.cjs`,
   `.mjs` and `install_scripts.txt` file into memory, split into chunks.
3. **Names.** `assign_names()` gives each file a **group** (the first folder below the
   reference directory, the code-shape id in the shipped sets) and a **package** (the second
   folder, `<package>@<version>`).
4. **One entry per chunk.** It builds an array of `ref_chunk`, one per chunk, pointing into
   the file buffers.
5. **Repeats.** `drop_repeats()` keeps one copy of each byte-identical chunk and remembers
   which other groups held a copy. In v1 this turns 190,939 chunks into 69,249
   (`dataset_index.md`), and it never changes a score: identical bytes give identical NCDs.
6. **Boilerplate.** For the raw malware set, `is_boilerplate()` drops chunks that are only a
   compiled module stub (chapter 5, section 5.7).
7. **Exact hash.** For the other sets, `exact_hash_build()` builds a hash table of the kept
   chunks, so a byte-identical target chunk can be scored 0 without compression.
8. **C(x).** `run_pass(set, &p, cache_worker)` compresses every kept chunk once, on all
   threads, and stores the size in `csize`.
9. **Prefilter.** If `candidates` is non-zero and smaller than the number of kept chunks,
   `build_digests()` computes an LZJD digest per chunk and builds the inverted index.

The progress line on stderr summarises the result, for example the lab's
`4 reference files, 4 chunks, 3 distinct (1 boilerplate dropped), 3 packages`.

## 3.4 Step 3: scanning in batches

`main()` hands the packages to `scan_batch()` 64 at a time (`BATCH_PACKAGES`). Batching has
one purpose: to give the threads enough work. A single small package might have one chunk;
64 packages usually have hundreds.

`scan_batch()` works in four phases.

### Phase A: read every package of the batch

For each package path it calls `collect_files_ex()` with the raw view and, when the
normalised view is on, again with the normalised view. Each call returns a `file_list` of
`loaded_file`s, each holding its chunks. It also records where each package's chunks begin
in the batch (`first`, `norm_first`) and how many it has (`count`, `norm_count`), in a
`package_job` struct. The time spent here becomes the start of the package's `seconds`.

What gets read from a package (`collect()` in `src/scanner.c`):

- every `.js`, `.cjs` and `.mjs` file below the path, in sorted order, except inside
  `node_modules`;
- the `package.json` at the root only, reduced to its install scripts;
- with `-e 2`, every encoded payload inside a JavaScript file, as an extra file named
  `<file>#payload<n>`.

### Phase B: flatten

All chunks of all packages go into one array of pointers, `chunks` (and `norm_chunks` for
the normalised view). The pointers point into the file buffers; nothing is copied.

### Phase C: score

`score_chunks()` scores the whole array against the malware raw set, then the normalised
array against the malware normalised set, then (with `-B`) the raw array against the benign
raw set and the normalised array against the benign normalised set. Each call fills an array
of `chunk_score` (`ncd` and the index of the closest reference) and an array of per-chunk
times.

With `-k` (closest groups), the raw scoring runs 256 chunks at a time (`BATCH_CHUNKS`), so the
table of per-group results, which has one row per chunk and one column per group, never
grows past 256 rows.

### Phase D: decide and write

For each package in order, `scan_batch()` adds the chunk times to the package's `seconds`,
then calls `write_package()` with the slices of the score arrays that belong to it.

## 3.5 Step 4: the decision for one package

`write_package()` in `src/main.c` turns scores into a verdict. In outline:

1. **Raw chunks, one by one.**
   - Is it a JavaScript chunk shorter than `-m` (default 256 bytes)? Then it is marked
     `ignored`: it is still reported, but does not count.
   - Its threshold is `-s` for install scripts and `-t` for everything else.
   - It is flagged when `chunk_flagged()` says so: NCD at or below the threshold and, with
     benign references, `ncd + margin < benign_ncd`. Install scripts skip the benign check.
   - A chunk that is not ignored, is within its threshold, and was rejected by the benign check
     adds 1 to `benign_vetoed`.
   - The lowest NCD among non-ignored chunks is the raw score.
2. **Fallback.** If every raw chunk was ignored, the largest one is un-ignored, sets the raw
   score, and the report gets `low_confidence: true`. Every package with JavaScript keeps a
   score for Stage 2.
3. **Normalised chunks**, the same way with `-u` and `-G`, and with `-M` as the minimum
   length. There is no fallback for this view.
4. **Package score** = the lower of the raw and normalised scores; `score_view` says which.
5. **Package `flagged`** = any non-ignored raw chunk flagged, **or** any non-ignored
   normalised chunk flagged, **or** the primitive rule (new mode).
6. **`matched_packages`**: every reference package that was the closest match of at least one
   non-ignored raw chunk, with its lowest NCD and how many chunks it matched, closest first.

Note the subtle point that the README stresses: `flagged` is **not** `score <= threshold`.
Different chunk kinds have different thresholds, so a package can have a low score from an
ignored chunk and not be flagged, or be flagged by an install script at 0.45 while its score
is the JavaScript one.

## 3.6 Step 5: the report

`write_package()` fills a `package_report` struct (in `src/report.h`) with pointers into
memory it already holds, and `write_report()` in `src/report.c` prints it as JSON. Optional
fields appear only when they mean something: `threshold` and `flagged` only with `-t` (or a
mode), `primitive_*` only in new mode, `benign_*` only with `-B`, `near` only with `-k`,
`normalized_chunks` only with `-n 1`. Numbers have four decimals.

Where the JSON goes:

- with `-d <dir>`: one file per package, `<dir>/<package folder name>.json`;
- with `-o <file>`: that file;
- otherwise: stdout.

Progress always goes to stderr, one line per chunk and one summary line per package, for
example:

```
packguard:   index.js @0: ncd 0.0361
packguard: docs\stage1-guide\lab\targets\copy@1.0.0: 1 files, 1 chunks, score 0.0361, raw 0.0361, 0.0 s
```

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
| Batch arrays (chunks, scores, times) | `scan_batch()` | the end of `scan_batch()` |
| Report rows | `write_package()` | its `done:` label |

Every allocating function returns −1 or NULL on failure and leaves its outputs empty or
freed. The code uses a single `goto done` or `goto fail` exit per function, the usual C
pattern for releasing everything in one place.

## 3.8 Where the time goes

For each package, the report's `seconds` is its read time plus the scoring time of each of
its chunks, summed over every reference set it was scored against. When chunks are scored
one per thread, a chunk's time is the time of the thread that scored it; when one chunk is
split over all threads, it is the wall time of that split.

The cost per target chunk is roughly:

- one compression of the chunk alone (its `C(y)`);
- one LZJD digest and one index query (if the prefilter is on);
- up to 256 compressions of the chunk with a reference preloaded (`C(y|x)`);

and that again for each further reference set. That is why known mode with benign references
is slower than plain raw scoring: in v6 it was 469 s for the 712 benchmark targets, of which
94 s were loading the four reference sets (`experiments/v6/README.md`).

## 3.9 One package end to end: the renamed lab target

Here is everything above applied to one real run: the lab's `renamed@1.0.0` (the invoice code with
every name, string and number changed and the layout rewritten) in known mode with the lab's benign
references.

```powershell
build\packguard.exe --mode known -B docs\stage1-guide\lab\benign docs\stage1-guide\lab\refs docs\stage1-guide\lab\targets\renamed@1.0.0
```

### What stderr says

```
packguard: 4 reference files, 4 chunks, 3 distinct (1 boilerplate dropped), 3 packages, loaded in 0.0 s on 8 threads, no prefilter: NCD on every chunk
packguard: normalised view: 3 reference files, 3 chunks, 3 distinct, 3 packages, loaded in 0.0 s
packguard: benign references: 2 files, 2 distinct chunks, 2 normalised, 2 packages, loaded in 0.0 s
packguard:   index.js @0: ncd 0.7703
packguard: docs\stage1-guide\lab\targets\renamed@1.0.0: 1 files, 1 chunks, score 0.0000, raw 0.7703, normalised 0.0000, 0.0 s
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
4. **One raw chunk** of the target, at NCD 0.7703 to its closest malware chunk. Only raw chunks get a
   progress line.
5. **The summary:** one file, one raw chunk, package score 0.0000, which came from the normalised view.

### What the report says

The JSON on stdout, with the long `text` field shortened here:

```json
{
  "package": "renamed",
  "version": "1.0.0",
  "score": 0.0000,
  "score_raw": 0.7703,
  "score_normalized": 0.0000,
  "score_view": "normalized",
  "normalized_match": { "file": "groupA/invoice@1.0.0/index.js", "package": "invoice@1.0.0", "start": 0, "ncd": 0.0000 },
  "threshold": 0.7000,
  "flagged": true,
  "benign_vetoed": 0,
  "seconds": 0.0030,
  "matched_packages": [
    { "package": "invoice@1.0.0", "group": "groupA", "ncd": 0.7703, "chunks": 1 }
  ],
  "chunks": [
    { "file": "index.js", "kind": "js", "start": 0, "ncd": 0.7703, "threshold": 0.7000, "flagged": false,
      "match": { "file": "groupA/invoice@1.0.0/index.js", "package": "invoice@1.0.0", "start": 0 },
      "benign_ncd": 0.9020, "benign_match": "calendar@2.0.0/index.js", "text": "..." }
  ],
  "normalized_chunks": [
    { "file": "index.js", "start": 0, "length": 684, "ncd": 0.0000, "match": "groupA/invoice@1.0.0/index.js",
      "benign_ncd": 0.6520, "benign_match": "slugs@1.4.0/index.js", "threshold": 0.6500, "flagged": true }
  ]
}
```

Follow the decision in `write_package()`:

- **Package and version** come from the folder name `renamed@1.0.0`, split at the last `@`.
- **The raw chunk** is 0.7703 from `invoice`, above the raw threshold 0.70, so `flagged: false`. It
  was never within the threshold, so it is not counted as vetoed either. Its closest benign chunk is
  `calendar`, at 0.9020.
- **The normalised chunk** is 684 bytes, above `-M 256`, so it counts. Its distance is 0.0000 (an exact
  hash hit: the renamed code has exactly the original's token stream), under the normalised threshold
  0.65, and 0.0000 + 0.07 is less than its benign distance 0.6520, so `flagged: true`.
- **The package** is flagged because one counted chunk is. Its `score` is the lower of the two views,
  and `score_view` says the normalised view set it. The top-level `threshold` is the raw one; each chunk
  carries its own.
- **`matched_packages`** lists `invoice@1.0.0` with the raw chunk's NCD, because it is built from raw
  chunks only; the normalised match is in `normalized_match`.
- **`seconds`** is the package's read time plus its chunks' scoring times across all four reference
  sets; it varies from run to run.

## 3.10 The design in five sentences

1. Load every reference set once, compress each reference chunk once, index it once.
2. Read packages in batches of 64 and split their files into chunks without copying.
3. For each chunk, use LZJD to pick 256 likely references, then compute NCD against them on
   all threads.
4. Decide per chunk with a threshold and, in known mode, a benign margin; a package is
   flagged if any counted chunk is.
5. Write one JSON report per package that shows every chunk, its closest match and why it
   was or was not flagged.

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
ignored, so the field is not written). The later option won.
