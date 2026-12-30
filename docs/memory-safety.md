# Memory safety and ownership

The scanner is C, but it follows Rust's ownership and borrowing rules by convention: every allocation has exactly one owner, borrows never outlive their owner, and no memory is mutated by one thread while another can see it. This page records the model and how it was checked.

## Ownership model

| Owner | Owns | Borrows handed out | Released by |
|---|---|---|---|
| `chunk_list` | the file buffer and the `file_chunk` array | `file_chunk.data` points into the buffer | `free_chunks()` |
| `loaded_file` / `file_list` | the path string and its `chunk_list`; the item array | | `free_files()` |
| `reference_set` | `files`, `refs`, `group_names`, `names`, `package_names`, `file_package`, `file_holder`, `extra_holders`, `group_refs`, `name_refs`, `digest_len`, the LZJD `index`, the thread `pool`, and `workers` (each worker owns its `compressor`, `group_best`, `lzjd_builder`, `lzjd_query` and candidate `subset`) | `ref_chunk.chunk` borrows from `files`; the index borrows `digest_len`; group and package names are lent to reports | `free_references()`, which stops the pool first |
| `thread_pool` | its threads, mutex and condition variables | each job borrows its argument until `pool_run()` returns | `pool_free()` |
| `lzjd_index` | the distinct values, the posting offsets and the posting lists | `digest_len` is borrowed from its owner | `lzjd_index_free()` |
| `lzjd_builder` | the phrase hash set and hash list, grown on demand and reused | | `lzjd_builder_free()` |
| `compressor` | the liblzma encoder state | `compressed_size_given()` borrows `dict` only for the call and clears `preset_dict` before returning | `compressor_free()` |
| `list_dir()` caller | the returned name array | | `free_names()` |
| `js_tree` | one array of nodes, which refer to each other by index and to the source by offset, so the tree holds no pointers | | `js_tree_free()` |
| `js_parse()` | the tree while it is built and the lexer's stack of open braces | the source, for the duration of the call; the finished tree moves to the caller | the brace stack before it returns, the tree too when memory runs out |
| `write_program()` in `ast_view.c` | the tree and the writer's array of steps still to do; a decoded payload is owned by the function that decoded it | the source, the nodes and the caller's `out_buffer`, for the duration of the call | at the end of the call |
| `js_names` | the per-node arrays, the bindings and the scopes, which refer to each other by index | the source and the nodes of a `js_tree`, which must outlive it | `js_names_free()` |
| `const_pool` | the constants, their UTF-16 units, the lists and a work stack, all grown on demand; constants refer to each other by index | `const_text()` lends a pointer into the units that is good until the next constant is added | `const_pool_free()` |
| `clean_pass` in `clean.c` | one pass over one file: a `js_names`, a `const_pool`, five arrays with one entry per node, and the tables, decoders (each with its array of decoded entries), lookup objects and drop groups | the source and the nodes; `run_pass()` owns the tree and frees it after the pass | `close_pass()`, also when `open_pass()` failed half-way |
| `clean_js()` | the text between two passes | the input, for the duration of the call | each pass's input is freed when the next text is there; the last one moves to the caller, who frees it. Never `NULL` unless memory ran out |
| `add_cleaned_file()` in `scanner.c` | the file as read and its cleaned text | both to `add_text()`, which copies what it keeps, and to `find_clean_payloads()` | at the end of the call; the payload list by `free_payloads()` |
| `grammar` | how many tokens each symbol stands for and the table that finds a pair's rule | the rules themselves are borrowed from the program's constant data | `grammar_free()` |
| `grammar_join()` | the neighbours of every symbol and the heap of places, sized once for the whole file | the caller's symbols, changed in place only after both exist | at the end of the call |
| `count_model` | the hash table of runs and, in a model with rules, its `grammar` | the packed table and the word list, constant data | `count_model_free()` |
| `write_package()` | the texts of up to 5 code shapes from `count_model_shape_text()` | the report borrows them until it is written | its `done` label, on every path |
| `scan_batch()` | the batch's target files and, in one `view_scores` per view, the chunk pointers, scores, timings and near lists (group rows live only inside `score_malware()`) | `write_package()` builds report rows and the matched-package list that borrow target text, paths, near lists, group and package names | rows freed in `write_package()`, the rest at the end of `scan_batch()`; nothing reads a borrow after its owner is freed |
| `calibrate()` | both `reference_side`s (one `reference_set` per measured view each, plus the package map), the samples, the group rows, one verdict row per sampled package and the open CSV | the sampled packages are not read again: `view_batch.chunks` borrows chunks from the reference sets themselves, and verdict rows borrow package names | `free_batch()` when a sample is done, then `free_side()` |
| `package_report` | nothing | everything, for the duration of `write_report()` | |
| `side_file` | everything read from or written to one model file for light mode: counts, words, maps, the text of the rules and the limits | `side_files_join()` and `light_open_sides()` copy what they keep, so both files can be freed once a model is open | `side_file_free()` |
| `light_model` | the joined counts and the count models over them, the maps of both sides, the rules and the limits | all threads of a scan read it, nobody writes to it | `light_close()`, after the pool is gone |
| `rule_set` | a copy of the source, and the rules, texts and steps, which refer to each other by index | each `rule_finds` and the steps of a report borrow it | `rules_free()` |
| `package_text` | the install trace, the code, the map and the finds of one package | `rule_finds` borrows the rules of the model and owns the file names it noted; its `trails` point back to it, so it stays in place until it is freed | `free_package_text()` |
| `light_verdict` | the names of the best files, one byte per telling word and one per rule | reports borrow it until they are written | `free_light_verdict()`, also when `light_judge()` failed |
| `behaviour_add()` | one record per syntax node and per name of the file, in arrays of fixed size | the code, for the duration of the call; the map belongs to the caller and holds no pointers | at the end of the call, on every path |

Rules the code keeps:

- **Moves leave an empty value.** Every `free_*()` resets its struct to `{0}`, like `Option::take()`, so a second free or a use after free finds an empty value instead of a dangling pointer. Failed constructors (`split_file()`, `load_references()`, `list_dir()`) leave their output empty.
- **Ownership transfers are explicit.** `add_file()` moves the path copy and the `chunk_list` into the list. `drop_repeats()` hands its `extra_holders` array to the reference set through an out-parameter and clears its local pointer before the shared cleanup.
- **Pinned values.** `compressor` points into itself (`filters[0].options == &options`) and Win32 `thread_handle` is passed to `CreateThread()` by address, so neither may be moved after it is initialised. Both live in a heap array that is never reallocated while in use (the workers, and the pool's thread array). This is documented on `compressor_init()` and `thread_start()`.
- **No mutable globals.** The de-duplication sort used to pass data to its `qsort()` comparator through a file-scope pointer (a `static mut`). Each sort key now carries a borrowed pointer to its chunk instead. There are two exceptions. The key of `keyed_hash()` is written once by `keyed_hash_start()`, the first thing `main()` does, before any thread exists. And `big_work_begin()` uses one lock, so that only one thread at a time holds the syntax tree of more than 1 MiB of code, which can need 570 MiB with what is worked out from it.
- **Borrows end with their owner.** Each pool thread clears its worker's pointer to the stack-allocated `pass` as soon as its part of the job ends (`run_body()`), and `pool_run()` returns only after every thread has done so. No struct holds a reference that outlives its referent.

## Threads

The threads are started once, in `load_references()`, and kept in a pool until `free_references()`. Every job is still a scoped spawn: `pool_run()` posts the job, wakes all threads and returns only after each has finished it, so every borrow a thread takes ends before `pool_run()` returns. There are two kinds of job:

- **A pass over the references** (`run_pass()`): caching C(x), building digests, finding each digest value's slot in the index, or scoring one target chunk's candidates. Threads claim blocks with an atomic `fetch_add`: 64 references, or 16 candidates when scoring.
- **A batch of target chunks** (`score_chunks()`): each thread claims whole chunks with an atomic `fetch_add` and ranks and scores each one alone with its own worker.

Light mode has no references and uses a pool of its own. There a thread claims a whole package with an atomic `fetch_add`, reads it and judges it. This holds for `scan_light()`, for counting in `build_light()` and for `packguard rules --check`. The model is read-only, each package has its own slot in the batch, and the reports and counts are put together on the main thread, in the order of the packages, after `pool_run()` has returned.

Rules:

- **Shared, read-only:** the reference chunks and their C(x), `extra_holders`, the holder counts, what each target chunk hides, the LZJD index and `digest_len`, the target chunks, the pass or batch settings, and during a pass the lead worker's candidate `subset`.
- **Exclusive per thread (`&mut`):** the worker's own `compressor`, `lzjd_builder`, `lzjd_query`, `subset`, `best` and `group_best`. Pool thread `i` only ever uses worker `i`.
- **Disjoint writes:** each slot is written only by the thread that claimed it: `refs[i].csize` while C(x) is cached, a reference's digest block and `digest_len[i]` while digests are built, the reference's slots while the index is built, and `out[i]`, `seconds[i]` and group row `i` for a chunk of a batch. This is the `chunks_mut()` pattern. Packing the digests, sorting the distinct values and filling the posting lists happen on the main thread between passes.
- **Synchronisation:** the pool's mutex and two condition variables, which order each job's writes before `pool_run()` returns, plus `atomic_size_t next` and `atomic_int failed` inside a job.
- **Determinism:** ties keep the reference that comes first, inside a thread and when the threads' results are merged. The index returns the same candidates in the same order as a full sort. A chunk scored alone and a chunk split across threads give the same result, so reports are identical for any thread count and batch size.

## Checks run

All runs use the benign npm test corpus (8 reference packages, 8 target packages including broken UTF-8, an empty file and a non-ASCII path), every error path of the command line, and a v1 subset with cross-group duplicates.

| Tool | Build | Result |
|---|---|---|
| AddressSanitizer + UndefinedBehaviorSanitizer (Linux, GCC 15.2) | `-O1 -g -fsanitize=address,undefined -fno-sanitize-recover=all` with leak detection | 0 reports across 31 command lines (normal, edge and error cases, prefilter on and off, `-p 1` to more candidates than references) plus a `-k 256` run on the v1 subset; the LZJD and report test harnesses also run under both |
| ThreadSanitizer | `-fsanitize=thread`, 4 and 8 threads | 0 data races |
| Valgrind memcheck 3.26 | `-O0 -g`, `--leak-check=full --errors-for-leak-kinds=all --track-origins=yes` | 0 errors, 0 bytes leaked (not even still-reachable), also on the failure path |
| Valgrind Helgrind and DRD | 4 threads | 0 reports |
| UBSan, Windows (zig/clang) | `-fsanitize=undefined -fsanitize-trap=undefined` | no traps across the corpus and edge cases |
| GCC `-fanalyzer` | static | 2 distinct reports, both false positives (below) |
| cppcheck 2.19 | `--enable=warning,style,performance,portability --inconclusive` | 2 false positives (below); one valid style finding fixed |
| Strict warnings | `-Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wcast-qual -Wformat=2 -Wnull-dereference` | 0 warnings |
| Output identity | release vs ASan build; Linux 1 vs 4 threads vs Windows 8 threads, with the prefilter on and off | byte-identical reports |
| De-duplication exactness | the same v1 subset with and without de-duplication, `-k 256` | all 1,536 per-group minimums equal |

### Rerun after the thread pool and the inverted LZJD index (2026-10-26)

The pool, the batch scoring and the index changed how threads share memory, so the dynamic checks were run again on the new code. The runs used the test corpus, every `install_scripts_test` JSON edge case, and 80 v1 detailed-test packages against a v1 subset (code-shape groups starting with `0`: 4,553 distinct chunks). They covered batch mode (`-j 4 -k 8`), split mode (`-j 8`, one package), `-p 1`, `-p 0`, `-p 1000000`, a missing package and a missing reference folder.

| Tool | Result |
|---|---|
| AddressSanitizer + UndefinedBehaviorSanitizer with leak detection (GCC, `-O1 -g`) | 0 reports in 11 runs |
| ThreadSanitizer, 2 to 8 threads | 0 data races in 11 runs |
| Valgrind Helgrind, 4 threads, `-O0 -g` | 0 errors |
| Valgrind memcheck, `--leak-check=full --errors-for-leak-kinds=all` | 0 errors, 0 bytes leaked |
| Strict warnings `-Wall -Wextra -Wpedantic -Wshadow` (GCC) and the zig Windows build | 0 warnings |
| Output identity: batch mode against split mode, 195 v1 detailed-test packages, `-k 5` | 195 of 195 reports identical apart from `seconds` |
| Output identity: new build against the 1 MiB, thread-per-pass, full-comparison build, 195 packages, `-k 32` | 195 of 195 reports identical apart from `seconds` |

### Rerun after the k nearest rules and calibrate mode (2026-12-22)

New here: the hold-outs in `score_chunks_without()`, whose candidate list is longer than the prefilter size by as many references as one name and one group can hide (`max_ranked_count()`), the near lists of both views, and `calibrate()`. The runs used the made-up packages of `tests/calibrate_test/`.

| Check | Result |
|---|---|
| AddressSanitizer + UndefinedBehaviorSanitizer with leak detection (GCC 14.2, `-O1 -g`) | 0 reports in 6 runs: calibrate on the flat and the group-folder layout and without `-B`, `scan -C -k 7 -p 4`, a missing calibration file, a missing benign folder |
| ThreadSanitizer, 4 threads | 0 data races in calibrate and in `scan -C -k 5 -p 4` |
| Strict warnings `-Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wcast-qual -Wnull-dereference` (GCC) and the zig Windows build | 0 warnings |
| Output identity: calibrate with 3 and with 4 threads | the same verdict for every package and rule |

The limits check of `scan -C` (`read_limits()`, `same_limits()`) was added after these sanitizer runs; it only reads numbers from the already checked text buffer.

### Rerun after the AST view (2026-12-23)

New here: the JavaScript lexer and parser, the writer of the standard form, a third view in `scan_batch()` and `calibrate()`, and the per-view structs both now use. The parser reads hostile input on the main thread, so its C stack was checked too. Reference packages were only read as text.

| Check | Result |
|---|---|
| AddressSanitizer + UndefinedBehaviorSanitizer with leak detection (GCC 14.2, `-O1 -g`) | 0 reports: every C check program under `tests/`, 10,002 mutated JavaScript files, one scan with the view on (16 packages, p010 references), `calibrate --ast 1` on `tests/calibrate_test/rewritten` |
| ThreadSanitizer, 3 threads | 0 data races in the same scan and the same calibrate run |
| C stack | 46 hostile inputs of 1 MiB each pass on a 1 MiB main stack on Windows. Nesting is limited to 500 counted steps (`JS_MAX_DEPTH`); at a limit of 1,000 the worst input needed between 512 and 640 KiB. Of 45,704 p100 files one nests past 125 steps and none past 250 |
| Strict warnings `-Wall -Wextra -Wpedantic -Wshadow -Wconversion` (zig) on the new and changed files, `-Wall -Wextra -Wpedantic` for the GCC and zig builds | 0 warnings |
| Output identity, 60 packages | view off against v12's binary on p100 and on p010, and view on with 1 against 3 threads on p010: all 60 reports identical each time, apart from `seconds` |
| Output identity, Linux against Windows, view on | 62 of 62 benign packages identical with two sets of options, apart from `seconds` |
| Repeated on the final code, after five fixes from a review | AddressSanitizer and UndefinedBehaviorSanitizer: 0 reports on every C check program, 10,000 mutated files and the same scan. ThreadSanitizer, 2 threads: 0 data races in the same scan. `calibrate --ast 1` was not repeated under the sanitizers |

**Valgrind was not rerun** for this version: memcheck, Helgrind and DRD have not seen the parser, the AST view or the per-view structs.

### Rerun after the de-obfuscator (2026-12-23)

New here: `clean_js()` with its scopes, constants, string tables and writer, exact ranges in the parser, and the cleaned files in `add_cleaned_file()`. All of it reads hostile input on the main thread. Malware was only read as text.

| Check | Result |
|---|---|
| AddressSanitizer + UndefinedBehaviorSanitizer with leak detection (GCC 14.2, `-O1 -g`) | 0 reports: 10,002 mutated copies of 416 files through `clean_js()` and `find_clean_payloads()`, and one scan with `--clean both -a 0.45` (16 package folders from four real-tools sets, p010 references) |
| ThreadSanitizer, 3 threads | 0 data races in the same scan |
| Memory running out | with `malloc()` made to fail at every place in turn, an earlier version returned `NULL` and leaked nothing; this was not repeated on the final code |
| Hostile input, 1 MiB each | all under 1 s. What is not linear counts its steps (`clean_spend()`) and gives the file up when 20 million plus 32 per node are used; texts are limited to 6 units per input byte plus 1 MiB, the result to 4 times the input plus 64 KiB, and constant strings that are run as code to the same |
| C stack | recursion is limited to 64 steps (`MAX_DEPTH`) on top of the parser's 500. One input needs between 1 and 2 MiB of stack; the main thread has 8 MiB on Linux and 16 MiB in the zig build |
| Strict warnings `-Wall -Wextra -Wpedantic -Wshadow -Wconversion` (zig), and the Makefile and `scripts/build-windows.ps1` builds | 0 warnings |
| Output identity, cleaning off | 60 of 60 packages identical to v13's binary, apart from `seconds` |

**Valgrind was not rerun** for this version.

### Rerun after zips, `.tgz` packages and `--jobs` (2026-12-24)

New here: readers for zip, deflate, gzip and tar, archives as a source of files, a thread that reads lines from standard input, and one-line reports. An archive is a flat list of files, so nothing recurses over its folders. It owns every name and, for a package file, the bytes; `archive_read()` always returns a copy, so no reference borrows from an archive that is closed after loading.

| Check | Result |
|---|---|
| AddressSanitizer + UndefinedBehaviorSanitizer with leak detection (GCC 14.2, `-O1 -g`) | 0 reports: 194 good, odd and hostile archives (all answered as expected), 10,200 damaged copies of them, a `--jobs` scan with zip references and the AST view (12 packages, one good and one damaged `.tgz`), and `--jobs` with an over-long line, a zero byte and Ctrl+Z in its input |
| ThreadSanitizer, 3 threads | 0 data races in the same kind of `--jobs` scan (12 packages) |
| UBSan with traps, Windows (zig) | 4,500 damaged archives without a trap |
| Hostile input | limits in `src/archive.h`: a package file unpacks to at most 4 GiB, of which 512 MiB of JavaScript with their names are kept, in at most 500,000 entries with names of at most 4,096 bytes; a zip file entry has at most 256 MiB. Announced sizes are checked against what really comes out |
| Strict warnings `-Wall -Wextra -Wpedantic` (GCC and zig) | 0 warnings |
| Output identity, Linux, p100 references | 60 of 60 packages (45 from malware sets, 15 benign; 45 flagged) byte-identical apart from `seconds`: folder, zips, zips with `.tgz` packages, and the scanner from before the change. `--jobs` gives the same reports |
| Output identity, Windows, harmless references | 64 of 64, the same five ways |

**Valgrind was not rerun** for this version.

### Rerun after the grammar layer (2026-12-25)

New here: `grammar_join()` and `grammar_expand()`, a second packed table in `count_model_open()` with two bytes per symbol, the code shapes of the best window, and `shape_text()`, which writes into a fixed buffer. All of it runs on the main thread. The rules and tables are constant data of the program; what a scanned package decides is only which tokens they meet. Malware was only read as text.

| Check | Result |
|---|---|
| AddressSanitizer + UndefinedBehaviorSanitizer with leak detection (GCC 14.2, `-O1 -g`) | 0 reports: the four C check programs of the count models, the grammar and the shapes, among them 2,000 damaged tables and 200,000 random token sequences written as shapes; scans with `--grammar 1` in each of the three `--clean` modes (28 package folders: 8 harmless test packages, 20 from the obfuscated real-tools sets) |
| ThreadSanitizer, 3 threads | 0 data races in the same scan with cleaning off |
| Hostile input, 1 MiB each | 9 files, among them one token a million times, pairs that join at every level and tokens that no rule joins: the model with rules takes at most 215 ms on top of the syntax tree. Joining costs time by the number of tokens, not by the number of rules |
| C stack | `shape_text()` stops at 48 nested parts; `grammar_expand()` nests as deep as the shipped rules, whose longest shape has 16 tokens |
| Strict warnings `-Wall -Wextra -Wpedantic -Werror` (GCC and zig), and the Makefile and `scripts/build-windows.ps1` builds | 0 warnings |
| Output identity, `--grammar 0` | 60 of 60 packages identical to the scanner from before, on p100, apart from `seconds` |
| Output identity, `--grammar 1` | 60 of 60 packages with 1 against 3 threads on p010, and 729 of 729 reports on harmless files on Linux against Windows, apart from `seconds` |

**Valgrind was not rerun** for this version.

### Rerun after install tracing and the count model of install commands (2026-12-27)

New here: `commands.c` cuts shell text into commands, `jsloads.c` reads which files a script loads from its syntax tree, `trace.c` follows both through a package, and the count model reads bytes. All of it runs on the main thread, on text a stranger wrote. The walk is a queue, not a recursion, and stops after 3 steps, 2,000 started things, 100 scripts and 20,000 commands, loads and matching files (`src/trace.h`). Names are resolved inside the package's own list of files, so a path that leaves the package finds nothing. An `install_trace` owns its items, texts and the started files; the views borrow from it until the package is freed.

| Check | Result |
|---|---|
| AddressSanitizer + UndefinedBehaviorSanitizer with leak detection (GCC 14.2, `-O1 -g`) | 0 reports: the checks of the commands and the loads, 80,000 made-up packages with random install scripts, the checks of all count models with 2,000 damaged tables, 194 good, odd and hostile archives and 3,000 damaged ones, the 65 tracing cases as folders and as `.tgz`, 19 hostile packages, and scans of 113 real packages |
| ThreadSanitizer, 2 threads | 0 data races in the same 113 scans |
| UBSan with traps, Windows (zig) | the checks of the commands and the loads, 120,000 made-up packages and the older tests without a trap |
| The older tests, both systems | all pass. Under the sanitizers up to four time limits of `clean_js_check` are exceeded by at most 0.4 s, and without them they hold. `balance_check` and `grammar_model_check` need `qsort_r()` and are built on Linux only |
| Strict warnings `-Wall -Wextra -Wpedantic -Werror` (GCC and zig) | 0 warnings |
| Output identity with `--trace 0 --script-model 0` | 60 of 60 packages on p100, and 61 of 61 `.tgz` files with an install script, identical to the scanner from before apart from `seconds` |
| Folder against `.tgz` | 64 tracing cases give the same report both ways |
| Hostile input | 19 packages of at most 515 KB, each made to keep the walk busy: at most 4.6 s and 59 MiB (`tests/trace_install_test/hostile.py`). Before the fixes some took minutes, and one took 1.4 GB |

**Valgrind was not rerun** for this version.

### Rerun after visible names and points for telling words (2026-12-28)

New here: `platform_names.c` decides which names and which kinds of strings stay visible, `word_points.c` adds up points, and `count_model.c` has a second pair of tables with 873 tokens. All of it runs on the main thread, on text a stranger wrote. Neither new file allocates memory: names are looked up in sorted constant tables, a string is decoded into a fixed buffer, and the found words are one byte each in an array of the caller. `hide_fixed_names()` works in place and only ever makes the text shorter.

| Check | Result |
|---|---|
| AddressSanitizer + UndefinedBehaviorSanitizer with leak detection (GCC 14.2, `-O1 -g`) | 0 reports: the checks of the names, strings, points and count models, 3 × 1,206 texts, whole and damaged, that must turn into the old ones when the names are hidden again, 22 hostile packages, and scans of 143 real packages with cleaning off and on |
| ThreadSanitizer, 2 threads | 0 data races in the same 143 scans |
| UBSan with traps, Windows (zig) | the new checks and the older tests without a trap |
| The older tests, both systems | all pass. In an earlier round, next to other work, one time limit of `js_parse_check` and three of `clean_js_check` were exceeded under the sanitizers; in the round with the shipped tables none was. `balance_check`, `grammar_model_check` and `count_model_score_check` need `qsort_r()` and are built on Linux only |
| Strict warnings `-Wall -Wextra -Wpedantic -Werror` (GCC and zig) | 0 warnings |
| Output identity with `--fixed-names 0 --word-points 0` | 60 of 60 packages on p100 identical to v19's scanner, apart from `seconds` |
| Hostile input | 22 packages made to keep the names, strings and points busy: at most 2.0 s and 45 MiB, 3.0 s and 91 MiB under the sanitizers (`experiments/v20/scripts/hostile.py`) |

**Valgrind was not rerun** for this version.

### Rerun after light mode (2026-12-30)

New here: two model files that a stranger may have made (`side_file.c`), behaviour maps (`behaviour.c`), written rules and their patterns (`rules.c`, `pattern.c`), `packguard rules`, and a pool whose threads each read and judge whole packages. A map is a value without pointers. Patterns are automata of at most 255 places in a fixed number of bits, so searching needs no memory and no recursion; conditions are read to a depth of 32.

| Check | Result |
|---|---|
| AddressSanitizer + UndefinedBehaviorSanitizer with leak detection (GCC 14.2, `-O1 -g`) | 0 reports: 18 C check programs, the tests that build and join model files, read damaged ones, parse rules, search with them and scan in light mode, 130 hostile packages (`experiments/v21/scripts/build_tests.sh`), and 120,000 random packages (`tests/trace_install_test/random_packages.c`) |
| ThreadSanitizer, 3 threads | 0 data races in light scans of 188 real packages, 8 of them of 2 to 5 MB, and in `packguard rules --check` on the same packages |
| UBSan with traps, Windows (zig) | 7 check programs and the four tests of model files, rules and light scans without a trap |
| Strict warnings `-Wall -Wextra -Wpedantic -Werror` (GCC), and `scripts/build-windows.ps1` (zig) | 0 warnings |
| Output identity, `--mode known` and `--mode new` | 180 of 180 packages each identical to v20's scanner, apart from `seconds` (`same_modes.py`) |
| Output identity, `--mode light` | 3,934 of 3,934 packages get the same report before and after the last fixes below. None of them reaches the budget of the rules. 12 reach another limit and are flagged for it: 6 malware packages and 6 harmless ones, 4 of which a rule matches as well (`same_light.py`) |
| Hostile input | 130 packages made to keep the maps, the rules, the walk behind the install scripts or `package.json` busy, or to hide something behind filler. On the server, three at a time, at most 60 s and 1,072 MiB, for 57 MB of code in 8 files; under the sanitizers 326 s (`experiments/v21/scripts/hostile.py`) |

**Valgrind was not rerun** for this version.

### Bugs the tools found and that were fixed

- Light mode, found in an independent review: a save of rules that was cut short left a damaged malware file (54 of 150 tries; now the new file takes the old one's place in one step, 0 of 150). A package with 150 names whose hashes collide switched off its own behaviour map without a word, and names are now hashed with a random key. A small file of rules could keep a scan busy for minutes, and a model file could be made to hang when it was opened: rules have a budget now, and such a model is refused. Several threads working on large files at once needed 570 MiB each, and now take turns.

- The second look at those fixes found more. Filler text could use up the budget of the rules, so that the rest of the package was never searched and was called clean: such a package is flagged now. Comparing long texts was not counted as work, so 1 MB of rules took minutes: it is counted now. Only one of five places that make a syntax tree took turns: all five do, and four packages of 16 MiB on four threads take 935 MiB instead of 2,416. A save wrote over a file of the user that happened to be called `<name>.part`: the new file has a random name now.

- The third look found three smaller ones. A limit on cleaning, on encoded code or on file names left part of a package unread without a word: whatever a limit leaves out is recorded now, the report says why, and the package is flagged. And on Windows a save to a path of 238 to 259 letters failed, because the random name behind it was too long: it is shorter there now.

- The fourth look found older limits of the same kind. The worst was in every mode: a `package.json` with 512 brackets inside each other lost its install scripts, because the reader gave up at that depth. It has no limit on depth now and needs no recursion. Code that install scripts reach only after more than three steps was dropped without a word: light mode follows the chain to its end now. Data handed on through more than five functions, each placed before the one that calls it, was lost too: it is followed through up to 32 now, and with more the package is flagged. An address behind thousands of blanks, slashes or letters of a user name was not recognised, and code in a constructor or a method did not count as running at load: both work now. A file of more than 8 MiB is still followed in parts, which 11 of 3,000 ordinary packages need, so the report only says it.

- The fifth look was at the fixes of the fourth. Following a chain to its end reads the `.tgz` again for each step, and that was counted by the sizes of its files: 500 MB of zeros behind the end of the archive cost nothing, and 510 KB kept a scan busy for 87 s. The bytes that are really unpacked count now. One `f.apply()` with many parameters, repeated often, took quadratic time (66 s): each value is handed to a function once now. And a started script could still run another file without a word, as in `execSync('node f.dat')`: light mode follows the commands and the file names in the strings of such a script now.

- The sixth look was at that new part. A file 990 folders deep with 4 million words took 46 s, because a word cost the same however long the folder in front of it is. Two names whose hashes collide on purpose could hide one of them, so the hash has a random key now. A file with a zero byte in a comment, or one of 9 MB, was taken for something else than JavaScript, and a `$` in a file name for a variable. All of these are test cases now.

- The seventh look found that 40 text files of 8 MB, 330 KB when packed, kept a scan busy for 190 s when an install script started them. There was a limit on every file, but none on all of them together. Now the code that install scripts start is read up to 32 MiB, a package with more than 64 MiB of JavaScript is not searched at all, and both are flagged with the reason. The same case takes 19 s. A file that no longer fitted the 512 MiB that a scan reads was left out without a word: that is said now, too.

- The eighth look found the same for data that is handed on through many functions: 18 files of 8 MB took 160 s, because the limit of 32 looks held for each file alone. The looks at all files of a package are counted together now, and the slowest package anybody could make then took about a minute on a laptop. Programs and archives that a script names no longer count as code, so naming a few large ones flags nothing.

- Repeated commands and files whose names differ only in capital letters multiplied each other in `trace_install()`, and one `package.json` was read again for every command that named it. A package of 10 KB could keep a scan busy for a minute (found in an independent review). Repeats are dropped now, items are found through a hash table, and matches count against a limit.

- `sort_commands()` read the text inside `npm exec $(…)` twice at each level, so eight levels made 256 copies: a package of 582 bytes took 1.4 GB. And every `cat <<A` without an end searched the rest of the file again, so 200,000 of them took over a minute (both found in the same review). What is read or searched more than once now counts against one budget, 16 times the length of the text.

- An empty text was copied from a null pointer with a length of 0 in the new code (UBSan), and a dependency folder spelled `Node_Modules` was followed in a folder but not in a `.tgz` (found while the guide was written, now a test case).

- The first `.tgz` reader followed the tar format but not every habit of npm's own reader, so 29 crafted archives could hide a file from the scanner. It also kept names of up to 1 MiB outside the memory limit, and `--jobs` stopped without a word at a line of more than 1 MiB (found in an independent review). Such archives and lines are now refused, each with its own answer.

- `clean_js()` returned `NULL` for a file whose names collide in the hash table on purpose, which failed the scan of its package. Such a file then counted as unsolved and was scanned as it is (found in a review of the de-obfuscator). Since v21 names cannot be made to collide, and it is cleaned like any other.

- `list_dir()` called `qsort(NULL, 0, ...)` on an empty directory, which is undefined behaviour (UBSan). It now sorts only when there are at least two entries. `lzjd_digest()` had the same path on empty input; it was caught in review before its first run.
- The comparator global and the dangling `pass` pointer described above (found in the ownership review).
- `scan_batch()` counted the raw chunks of a package that then failed to load in another view, which shifted the scores of the packages after it (found while the views moved into one struct). A package now counts only when every view has loaded.
- The test program `install_scripts_check` passed a null pointer to `fwrite()` when there was no text (UBSan).
- De-duplication first dropped repeated chunks without remembering which other groups held them, which made `-k` group minimums too high. Each kept chunk now records every group that held a copy, and the exactness check above proves it.

### Reviewed false positives

- `-fanalyzer`, `load_references()`: "leak of `malloc(group_count * 8)`". The array is stored in `set->workers[i].group_best` and freed by `free_references()`; Valgrind confirms no leak.
- `-fanalyzer`, `load_references()`: "use of uninitialized value" for `file_group[i]`. `assign_names()` writes `file_id[i]` for every file before that line, and when it fails `load_references()` returns before reaching it; the analyser does not follow the function-pointer call. Valgrind's `--track-origins` reports nothing.
- cppcheck, `add_file()`: "memory leak: copy". The string is moved into `list->items[...]` and freed by `free_files()`.
- cppcheck, `compresser.c`: "undefined function-like macro `UINT32_C`". cppcheck was not given the system headers; the code compiles cleanly with every compiler.

### Rerun after v3 (2026-10-27)

The v3 changes add `loaded_file.kind`, the per-chunk report path, the
`is_boilerplate()` temporary buffer and the `used[]` score array in
`write_package()`. `is_boilerplate()` owns one `malloc(len)` buffer and frees it
on every return path; `used[]` is freed at the single `done` label; the new
report fields borrow the same chunk text and reference names as before.

| Check | Result |
|---|---|
| AddressSanitizer + UndefinedBehaviorSanitizer with leak detection (GCC 15.2, `-O1 -g`) | 0 reports across `write_package_test`, `load_references_test`, `collect_files_test`, `is_boilerplate_test`, `-m 0`, `-p 0` and `-p 1` |
| ThreadSanitizer, 4 threads | 0 data races |
| Valgrind memcheck, `--leak-check=full --errors-for-leak-kinds=all --track-origins=yes` | 0 bytes leaked; 2 uninitialised-value reports inside liblzma's `bt_skip_func` / `lzma_lz_encoder_init`, none in PackGuard code |
| Strict warnings `-Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wcast-qual -Wformat=2 -Wnull-dereference` | 0 warnings |
| Batch mode against split mode, `tests/score_chunks_test` | 12 of 12 reports identical apart from `seconds` |
| Scanner `flagged` against an independent Python recomputation, 964 v2 reports | 964 of 964 agree |
| Boilerplate filter on the v2 reference set | 322 of 51,351 distinct chunks dropped; 0 dropped in the test reference sets |
| `is_boilerplate()` fixtures | 11 of 11 cases as expected |

The two Valgrind reports are not from v3 code. Their complete stack is
`bt_skip_func` → `lzma_mf_bt4_skip` → `lzma_lz_encoder_init` →
`lzma_raw_encoder`, with the uninitialised allocation made by
`lzma_lz_encoder_init`. Earlier runs recorded 0 errors with a different liblzma
and a different set of inputs; this run used the system liblzma 5.8.3 and the
BT4 match finder. No report names a PackGuard function other than the
`compressed_size_given()` call that enters liblzma.
