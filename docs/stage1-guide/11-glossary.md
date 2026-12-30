# 11. Glossary

Every technical term used in the guide, in alphabetical order, in one or two lines. Code names
(functions, options, report fields) are in `code font`; the chapter in brackets is where the term
is explained in full.

## A

**Ablation.** Switching one component off and measuring the difference, to learn which part of a
change did the work. Example: v6's benign-veto ablation [5, 6].

**Accidental match.** A false alarm where unrelated code of 256 bytes or more happens to be
moderately close (NCD 0.40 to 0.64 in v10) to some malware chunk [9].

**acorn.** The JavaScript parser whose trees PackGuard's own parser was compared with in v13 [8].

**`add_chunks()`, `add_file()`, `add_manifest()`, `add_normalised_file()`, `add_payloads()`.**
Helpers in `src/scanner.c` that read, split and append files, manifests and payloads to a
`file_list` [4].

**AST (abstract syntax tree).** The tree a parser builds from source code: statements, expressions
and their nesting, without formatting [4, 5].

**AST view.** The third view (`-a`, off by default): the syntax tree written out in one standard form
(`ast_js()`), chunked and compared like the normalised view, for code whose structure was rewritten [5].

**Atomic fetch-add.** An indivisible "read the counter and add to it" operation
(`atomic_fetch_add`), used by worker threads to claim the next block of work without a lock [4].

**AUC (area under the ROC curve).** The probability that a random malicious package scores as more
suspicious than a random benign one; 1.0 is perfect, 0.5 is chance [6].

## B

**Base rate.** How common the positive class is in the population. With rare malware, even a small
false-alarm rate gives many false alarms, so precision is low [6].

**Base64.** A text encoding of bytes using 64 characters (`A–Z`, `a–z`, `0–9`, `+`, `/`, padding
`=`). Attackers use it to hide code; PackGuard decodes it [5].

**Batch.** A group of up to 64 packages (`BATCH_PACKAGES`) whose chunks are scored together, so the
threads have enough work [3].

**Benign check, benign veto.** The two-class rule: a JavaScript or normalised chunk counts only when
`ncd_malware ≤ threshold` and `ncd_malware + margin < ncd_benign`. Options `-B`, `-g`, `-G`, `-q` [5].

**`benign_ncd`, `benign_match`.** Report fields: a chunk's distance to, and the file of, its closest
benign reference [5].

**Behaviour map.** What a whole package does, as light mode sees it: which of 64 kinds of things (*actions*) it can do, which run as soon as
it is loaded, whose result goes into what (*flows*), and 29 *facts* about the package. A scanned map is compared with the maps in the two
model files (`src/behaviour.c`) [4].

**`benign_vetoed`.** Report field: how many chunks of a package were within their threshold but were
not closer to malware than to benign code by the margin [3, 5].

**Bits (of evidence).** `−log₂ p` is the number of bits the best code spends on something with probability `p`. The
count model adds up how many bits fewer the malware counts need than the benign ones [2, 5].

**Boilerplate (compiled module stub).** A chunk that only holds `"use strict"`, TypeScript helpers,
`__esModule` markers and re-export statements. Dropped from the raw malware references with `-b 1`
(`is_boilerplate()`) [4, 5].

**Bootstrap interval.** A confidence interval obtained by resampling the test set with replacement
many times and taking the middle 95% of the recomputed statistic (used for AUC in v1, and for the difference
between rules and tokens in v18) [6].

**Bottom-k min-hash.** A digest of a set made of the k smallest hash values of its elements. Two
digests that share many values come from sets that share many elements. PackGuard uses k = 1,024
(`LZJD_K`) [2, 4].

**BPE (byte-pair encoding).** Repeatedly replace the most frequent pair of symbols with a new symbol: the
same idea as Re-Pair, which the grammar uses [5].

**Brute force.** Running NCD against every reference chunk, with no prefilter (`-p 0`). Exact but
slow: a median of 33.6 s per package in v1 [2].

**Bundler.** A tool (webpack, Rollup, esbuild) that combines many modules into one file, with runtime
code of its own. A source of false alarms [9].

## C

**C(x), C(xy), C(y|x).** The compressed size of `x`, of `x` followed by `y`, and of `y` when `x` is
already known (compressed with `x` as a preset dictionary). PackGuard uses `C(xy) ≈ C(x) + C(y|x)` [2].

**Calibrate mode.** The command `packguard calibrate`, which chooses the k-nearest rule and the AST threshold from
the references by leave-one-out, so no human tunes them on test results. `-C` applies the file it writes [4, 5].

**CDC (content-defined chunking).** Cutting a file where a rolling hash of the content meets a
condition, so cuts move with the code. 2/8/16 KiB minimum/average/maximum; `-c 1` both views,
`-c 2` normalised view only [4, 5].

**Chunk.** A window of a file that is compared as one unit: the whole file up to 16 KiB, otherwise
8 KiB windows every 4 KiB (or CDC chunks). Struct `file_chunk` [2, 4].

**`chunk_flagged()`.** The per-chunk decision in `src/decide.c`, shared by scan and calibrate: within the threshold, and closer to
malware than to benign code by the margin when benign references exist [3, 4].

**`chunk_list`.** A struct that owns one file buffer and an array of `file_chunk` views into it [4].

**`chunk_score`.** A chunk's lowest NCD and the index of the reference that gave it [4].

**`clean_js()`.** The de-obfuscator: takes JavaScript source and returns it with the work of
`javascript-obfuscator` taken off, without running anything (`src/clean.c`) [4, 5].

**Code shape.** Two meanings. In the **dataset**: a fingerprint of a package's code with strings, numbers, comments and
obfuscator names blanked, used to group near-identical malware; in the v1 and v2 sets, the first folder level [7]. In a
**report** (`count_shapes`, with `--grammar 1`): a piece of syntax such as `I[I(N)]` that a grammar rule stands for [5].

**`collapse_repeats()`.** Removes blocks of 16 bytes or more that occur 3 or more times from a
normalised stream (`-x 1`) [4, 5].

**`collect()`, `collect_files()`, `collect_files_ex()`.** Walk a path and read the files the scanner
cares about, as one of the views [3, 4].

**Combined malware set.** v1 and v2 merged with one copy of each file: 8,440 package folders. The p100
references [7].

**`commands.c`.** Splits shell text into commands, as `sh` and as `cmd.exe` read them, and sorts each by what it
starts (`sort_commands()`, `judged_commands()`) [4].

**Compressed sparse row (CSR).** A layout for sparse data: one array of offsets and one packed array of
entries. Used for the LZJD index's posting lists [4].

**`compressed_size()`, `compressed_size_pair()`, `compressed_size_given()`.** The three functions in
`src/compresser.c` that return `C(x)`, `C(ab)` and `C(y|x)` [4].

**`compressor`.** A reusable raw LZMA2 encoder that counts output bytes into a discard buffer; one per
worker thread; must never be moved after `compressor_init()` [4].

**`compromised_lib`.** DataDog's category for real libraries with injected malicious code. Not yet
collected [1, 7].

**Condition variable.** A synchronisation object a thread can sleep on until another thread signals it;
the thread pool uses two (`wake`, `idle`) with one mutex [4].

**Confidence interval (95%).** A range that, by construction, contains the true rate in 95% of repeated
experiments. PackGuard's results use the Wilson interval [6].

**Confusion matrix.** The four counts: true positives, false positives, true negatives, false negatives [6].

**Context, order.** The tokens just before the one that is predicted, and how many of them the model looks at: 3 in the
count model, 1 symbol with the grammar [4, 5].

**Count model.** Two tables of how often runs of syntax tokens occurred, one from malware and one from benign code. They
predict each token of a package, and the difference in bits is the score. `--count-model`, on in known mode [2, 4, 5].

**Count model of install commands.** A second count model, over characters in place of syntax tokens,
that judges install commands (`--script-model`). It takes the keyword rule's vote on them [4, 5].

**`count_score`, `count_threshold`, `count_flagged`, `count_match`.** Report fields of the count model: the best window's
bits per token, the limit, the verdict and the place [3, 5].

**CTW (context-tree weighting).** A method of mixing predictions from contexts of different lengths; an alternative to
PPM that PackGuard does not use.

**CVE-2024-3094.** The backdoor shipped in xz/liblzma 5.6.0 and 5.6.1. `src/compresser.c` refuses to
build against those versions [4].

## D

**DataDog malicious software packages dataset.** The public collection of malicious packages that most
of PackGuard's malware comes from (`malicious_intent` folder) [7].

**De-obfuscation.** Taking off what a tool added to hide a program's words and operators, before the
views compare it (`--clean`, off by default) [5].

**Dependency confusion.** Publishing a public package with the same name as a company's internal one, so
a misconfigured install picks the public one [1].

**Dependency tree.** All packages a project installs, directly and through other packages [1].

**Dictionary (LZMA).** The sliding window of past data that matches can refer to. 64 KiB in PackGuard
(`COMPRESS_DICT_SIZE`), at least twice the largest chunk [2, 4].

**Digest (LZJD).** The sorted bottom-1,024 hashes of a chunk's LZ phrase set [2, 4].

**Dilution.** A small malicious part in a large file compares poorly because most of the file is
unrelated. Chunking, payload files and repeat collapsing fight it [2, 5].

**Distinct chunk.** One copy of each byte-identical reference chunk. v1 has 190,939 chunks and 69,249
distinct ones [3, 7].

**`drop_repeats()`.** Keeps the first copy of each identical reference chunk and records the other holders
of a copy (`extra_holders`) [4].

**Dynamic scheduling.** Threads claim work in small blocks from a shared counter, so faster threads take
more. Used for caching C(x), digests and scoring [4].

## E

**Entropy (Shannon).** The average information per symbol of a source: the fewest bits per symbol any code
can use on average. Random bytes have 8 bits per byte and do not compress [2].

**Exact hash.** An open-addressing table of reference chunks keyed by a 64-bit FNV-1a hash and confirmed
with `memcmp`, giving a byte-identical target chunk distance 0 without compression. Built for the
token views and the benign sets (`exact_hash_build()`, `exact_hash_find()`) [4].

**Escape method C.** How PPM leaves room for the unexpected: after a context that was followed by `n` different tokens,
"something else" gets the weight `n` [4, 5].

**ESTree.** The common naming of JavaScript syntax-tree nodes, used by acorn and by PackGuard's parser [4].

**`extra_holders`.** For a kept reference chunk, the other groups and packages that held an identical copy, so
per-group results and calibrate stay exact [4].

## F

**F1.** The harmonic mean of precision and recall [6].

**False alarm (false positive).** A benign package that is flagged [6].

**False negative (miss).** A malicious package that is not flagged [6].

**`file_chunk`.** Offset, length and a pointer into a shared file buffer [4].

**`file_kind`.** `FILE_JS`, `FILE_INSTALL_SCRIPT` or `FILE_OTHER`, reported as `js`, `install_script`,
`other` [4].

**`find_loads()`.** Finds the files of its own package that a piece of JavaScript loads by a fixed name,
from its syntax tree (`src/jsloads.c`) [4].

**`find_payloads()`.** Finds and decodes base64 and hex payloads in a file, up to two levels deep and 64
payloads [4, 5].

**Fixed name.** A name that Node or the browser gives out and the author of a package cannot change, such as
`hostname`. `--fixed-names 1` leaves it visible where it stands after a dot, as a key or as an imported name [4, 5].

**`flagged`.** Report field. Per chunk: its own rule result. Per package: any counted chunk flagged, the
primitive rule, the count model or the count model of install commands. Not the same as
`score <= threshold` [3].

**FNV-1a.** A simple, fast hash: for each byte, XOR it into the state and multiply by a prime. Used for
chunk hashes, block hashes and LZJD phrases [4].

**`fmix64`.** MurmurHash3's 64-bit finaliser, which spreads every input bit over the output; applied to the
FNV state in LZJD [4].

## G

**Gear hash.** A rolling hash of the form `hash = (hash << 1) + table(byte)`. Its low bits depend only on the
last few bytes, which makes it suitable for content-defined cuts [4].

**Grammar, grammar rule.** 256 built-in rules, each joining two neighbouring symbols into one, so that the count model
reads larger pieces of code. `--grammar 1`, off by default because its gain is not proven [4, 5].

**Group.** The first folder below the reference directory: the code-shape id in the v1 and v2 sets, the package name
without its version in the combined set. Reported by `-k` and in `matched_packages` [4, 7].

**GuardDog.** An open-source rule-based scanner for malicious packages; the planned baseline [1].

## H

**Hex payload.** Code encoded as hexadecimal digits; decoded like base64 when the result is mostly text [5].

## I

**Install script.** The `preinstall`, `install` or `postinstall` command in `package.json`, which npm runs
automatically on install. Read by `install_scripts()`; threshold `-s` [1, 5].

**`install_scripts.txt`.** How reference sets store install scripts, since they never keep `package.json` [5, 7].

**Install tracing.** Following what install scripts start inside their own package, at most 3 steps
deep and in light mode to the end, without running anything (`--trace`, `trace_install()`) [4, 5].

**`install_trace`.** The struct that holds what was followed, and the report field with `flagged`, `votes`
and `items` [3, 4].

**Inverted index.** A map from each digest value to the references that hold it, so a query only looks at
references that share a value (`lzjd_index`, `lzjd_top()`) [4].

**`is_boilerplate()`.** Returns 1 when a chunk is only a compiled module stub [4].

## J

**Jaccard similarity.** `|A ∩ B| / |A ∪ B|`: the share of elements two sets have in common [2].

**`--jobs`.** Keeps the scanner running: package paths arrive on standard input, one JSON line per event goes out. Used by
the Windows app [3, 4].

## K

**k nearest.** Judging a chunk by its k closest reference groups instead of only the closest. Built and measured in v12, no
gain on this dataset [5].

**Known mode.** `--mode known`: raw and normalised views, CDC on the normalised view, payload files, repeat
collapsing, benign veto, thresholds 0.70 / 0.65 / 0.50, `-M 256`, install tracing and the two count models [5].

**Kolmogorov complexity.** The length of the shortest program that prints a string. Not computable; a
compressor gives an upper bound. The theory behind NCD [2].

## L

**`lc` (literal context bits).** How many high bits of the previous byte LZMA uses as context for coding the
next literal; 3 in PackGuard [4].

**Leakage.** Information about the test set reaching the detector before the test, for example a test
package or its near-copy in the references [6].

**Learning curve.** The same test scored with growing fractions of the references, to see whether more data
helps (v8, v9) [6, 8].

**Leave-one-out.** Hiding one item (here: a package, its group, or a benign package) from the references and
scanning it with the rest; the basis of calibrate mode [5].

**liblzma.** The library from the xz project that implements LZMA and LZMA2; PackGuard links it statically [4].

**Light mode.** `--mode light` (v21): scans with two model files, one made from malware and one from harmless packages, and no references at
all. The harmless file is the veto [4, 10].

**`load_references_from()`.** Builds a reference set from a folder or from zips: read, deduplicate, drop boilerplate,
cache C(x), build the LZJD index [3, 4].

**Log-likelihood ratio.** `log₂(p_malware / p_benign)`: how much more one model expected something than the other, in
bits [2].

**`low_confidence`.** Report field set when every JavaScript chunk was under `-m` bytes, so the largest one
was used for the score [5].

**Lookup object.** An object whose entries are small functions and strings, written by an obfuscator so that
`a + b` becomes `o.xyz(a, b)` [5].

**LZ77.** The compressor family that codes repeats as back-references into a sliding window [2].

**LZ78.** The compressor family that builds a dictionary of phrases, each a known phrase plus one byte; its
phrase set is the basis of LZJD [2].

**LZJD (Lempel-Ziv Jaccard distance).** The Jaccard similarity of two LZ phrase sets, estimated with min-hash
digests. PackGuard's prefilter (Raff and Nicholas, 2017) [2, 4].

**`lzjd_digest()`, `lzjd_similarity()`, `lzjd_top()`.** Build a digest, compare two digests, and find the top
candidates through the inverted index [4].

**LZMA2.** The compression format used, raw (no `.xz` container), preset 6 with a 64 KiB dictionary and
`lc = 3` [2, 4].

## M

**`malicious_intent`.** DataDog's category for packages created to attack [1, 7].

**Margin.** How much closer to malware than to benign code a chunk must be: 0.10 raw (`-g`) and 0.07
normalised (`-G`) in known mode [5].

**`matched_packages`.** Report field: every reference package that was the closest match of at least one
counted raw chunk, with its group, lowest NCD and chunk count [3].

**McNemar's test.** Compares two versions on the same packages by looking only at those whose verdict changed. If chance alone were at work, gains and
losses would split like coin tosses [6].

**Medoid.** The member of a cluster closest to all others; proposed for choosing reference representatives [10].

**Minified code.** Code with whitespace removed and names shortened, usually by a build tool [9].

**Mode.** A preset of options: `--mode known` or `--mode new`. Options after it override it [3, 5].

**Model of bytes.** A count model without a word list: each byte is a symbol, 129 in all, since every
byte from 128 up shares one (`count_model_byte()`) [4].

**ModernBERT.** A pretrained language model. Stage 2's small models started from its weights and were taught by larger
ones; outside this guide [1].

**`-M` / `min_norm_bytes`.** Normalised chunks shorter than this are left out of the verdict; 256 in known mode
since v11 [5].

**`-m` / `min_js_bytes`.** JavaScript chunks shorter than this (default 256) are left out of the package score,
with a fallback [5].

## N

**NCD (normalised compression distance).** `(C(xy) − min(C(x), C(y))) / max(C(x), C(y))`; near 0 for similar
strings, near 1 for unrelated ones [2].

**Nearest neighbour.** Classifying an item by its closest stored example. Stage 1 is a 1-nearest-neighbour
detector [2].

**New mode.** `--mode new`: raw NCD plus behavioural primitives at 0.50, no normalised view, no veto [5].

**Normalised view.** A token stream with comments, whitespace and `;` removed, strings `S`, numbers `N`,
identifiers `I`, regexes `R`, keywords kept (`normalise_js()`, `-n 1`) [4, 5].

**`normalized_chunks`, `score_normalized`, `normalized_match`.** Report fields of the normalised view [5].

**Not proven.** The result of a test whose interval for the difference contains 0: it neither shows a gain nor rules one
out. Different from "no gain" [6].

**npm.** The JavaScript package manager and its public registry [1].

## O

**Obfuscator.** A tool that rewrites code so that people and programs find it hard to read, without changing
what it does. The common one for npm is `javascript-obfuscator` [5].

**ONNX.** A portable format for neural-network models; Stage 2 runs as 8-bit ONNX on CPU [1].

**Open addressing.** A hash table that stores entries in the array itself and, on a collision, probes the next
slots (linear probing). Used for the exact hash, LZJD phrase sets and repeat collapsing [4].

**OSV.** The open-source vulnerability database, which also lists malicious packages (`MAL-` advisories); used
to check benign labels [7].

## P

**p100, p125.** The learning-curve points with 100% and 125% of the references: 8,440 and 10,044 malware
folders [8].

**`package_report`.** The struct that `write_report()` prints; it only borrows memory [4].

**Payload file.** A decoded payload scored as a file of its own, `<file>#payload<n>`, with `-e 2` [5].

**`plain_length()`.** The length a piece of a token stream would have with every name and string hidden. Limits in bytes
use it, so that visible names do not make short code count as long [4].

**Points (of a telling word).** `log₂(share of malware packages that use the word / share of harmless ones)`. Added up once
per package; above a limit the package is flagged (`--word-points`, `word_points.c`) [4, 5].

**Posting list.** In an inverted index, the list of items that hold one value [4].

**PPM (prediction by partial matching).** A context-modelling compressor that predicts the next symbol from how often
it followed the same context before, and falls back on shorter contexts. The count model predicts this way, with escape
method C [4, 5].

**Precision.** TP / (TP + FP): of the flagged packages, the share that are malicious. Depends on the test mix [6].

**Prefilter.** LZJD ranking that selects the 256 most similar references per chunk for NCD (`-p`); `-q` for
the benign sets [2].

**Preset (LZMA).** A predefined set of encoder parameters; PackGuard starts from preset 6 [4].

**Preset dictionary.** Data loaded into the encoder's window before compression starts, so the compressed
data can refer to it; how `C(y|x)` is computed [2, 4].

**Primitive (behavioural).** One of ten keyword categories (network, webhook, host, environment, execution,
encoding, sensitive path, obfuscation, evaluation, decoding). New mode reads them in JavaScript and install scripts,
known mode in install scripts only [4, 5].

**`primitive_score`, `primitive_flagged`, `primitive_hits`.** Report fields of that rule [5].

## Q

**Quickselect.** Partition-based selection of the n best items in linear average time, without sorting the
rest (`select_best()`) [4].

## R

**R1, R2, M2 …** The k-nearest rules: R1 is the single nearest, the default and calibrate's choice; Rk needs k groups
within the threshold; Mk uses the mean of the k nearest [4, 5].

**Radix sort.** Sorting integers digit by digit with counting; the LZJD index sorts 32-bit values in two
16-bit passes [4].

**Range coder.** The entropy coder inside LZMA, which codes symbols with adaptive probabilities using
fractions of bits [2].

**Raw view.** The file bytes as they are [5].

**Recall (true-positive rate).** TP / (TP + FN): the share of malware that is flagged [6].

**Reference set.** The files a target is compared with: malware and benign, each once per view (raw, normalised, and AST
when it is on). Struct `reference_set`, each with its own thread pool [3, 4].

**`ref_chunk`.** One distinct reference chunk with its file, its holder, the extra holders and cached C(x) [4].

**`--ref-zip`, `--benign-zip`.** Read references from encrypted zips in memory, without unpacking them to disk [3, 4].

**`regex_ok`.** The one bit of state in the tokenizer that says whether `/` may start a regular expression [4].

**Re-Pair.** Recursive pairing: repeatedly replace the most frequent pair of symbols with a new rule. It found the 256
rules of the grammar [5].

**Repeat collapsing.** See `collapse_repeats()`; option `-x 1` [5].

**ROC curve.** Recall plotted against false-alarm rate for every threshold [6].

**Rule.** In light mode: a written condition on texts, patterns, actions and flows, in the style of YARA. A strong rule flags a package alone, weak
ones add points and flag together from 10 on. The rules are stored in the malware file and can be edited in the app (`src/rules.c`,
[`docs/writing-rules.md`](../writing-rules.md)) [4].

## S

**Score.** The lowest NCD among a package's counted chunks, over both views; `null` when a package has no
JavaScript and no install scripts [3].

**`score_chunk()`, `score_chunks()`, `score_alone()`, `score_range()`.** The scoring functions in
`src/scanner.c`: split one chunk over all threads, score a batch with whole chunks per thread, score a chunk
on one thread, and the inner loop over candidates [4].

**`score_view`.** Report field: `raw` or `normalized`, the view that set the score [5].

**`script_model`.** Report field of the count model of install commands: `score`, `threshold`, `flagged`,
`keywords` (what the keyword rule would have said) and `text`, the window that was judged [3, 4].

**`--script-model`.** Switches on the count model of install commands [4, 5].

**`--script-rule`.** The behavioural rule on install scripts in known mode, on by default since v16: network use together
with host data, environment, a command, encoding or a sensitive path. Since v19 it explains, and `--script-model` decides [5].

**Seed.** The starting value of a random number generator, recorded so a random selection can be repeated
(for example 20261114 for the learning curve) [7].

**Stage 1 / Stage 2.** The compression scanner in C (this guide) and the filter of small language models that reviews only
what Stage 1 flags [1].

**Started file.** A file that an install command runs, directly or through another script; it can have any
name. `install_trace` lists it, or says why it is `unread` [4, 5].

**Sticky error flag.** A flag that, once set, makes later operations do nothing, checked once at the end
(`out_buffer.failed`) [4].

**String kind.** What the views write for a string with `--fixed-names 1` when it is a web address (`"WEB"`), an IP address (`"IP"`),
a shell command (`"CMD"`) or the path of keys or passwords (`"SECRET"`). Found by `string_token()`; other strings stay `S` [4, 5].

**String table.** The array into which `javascript-obfuscator` moves a program's strings, with a decoder
function that reads them. It is rotated at start until a checksum fits, and `clean_js()` finds the same
rotation [4, 5].

**Supply-chain attack.** An attack through something the victim trusts and pulls in automatically, such as a
dependency [1].

**Symbol.** What the grammar model counts: a single token, or the piece of code a rule stands for [4, 5].

## T

**T1–T4.** The four transforms of the mangling benchmark: format, rename, 18 KiB padding, base64 [6, 7].

**Thread pool.** Worker threads started once and reused for every job (`pool_create()`, `pool_run()`,
`pool_free()`) [4].

**Threshold.** The largest NCD at which a chunk can be flagged: `-t` raw, `-u` normalised, `-s` install
scripts [3, 5].

**Time split.** References from before a date, tests from after it, to measure performance on malware that did
not exist yet (v2: 2026-04-01) [6].

**`.tgz`.** The compressed file npm delivers a package in. The scanner reads it in memory [3, 4].

**Telling word.** A name, module or kind of string that malware uses more often than harmless code, and that has points for it. See
Points [5].

**Token.** One piece of the stream a view writes. The count model knows 141 different ones, 873 with fixed names [4, 5].

**Touched list.** The list of counters a query changed, so only those are reset afterwards (`lzjd_query`) [4].

**`--trace`.** Switches on install tracing; needs `--mode known` or a threshold [3, 5].

**Typosquatting.** Publishing a package whose name is a typo of a popular one [1].

## U

**Unsolved.** A file that shows the obfuscator's rotated string table but could not be read; it is scanned
unchanged and counted in the report's `clean` field [5].

**UTF-8.** The variable-length text encoding. The payload check accepts valid multi-byte sequences; the report
writes any invalid byte as `\ufffd` [4].

## V

**Validation set.** Data used to choose settings, kept apart from the test set (v6: 960 targets) [6].

**`view_options`.** The settings that say how a view reads files: `use_cdc`, `normalise`, `decode`,
`collapse`, `clean`, `fixed_names` [3].

## W

**Wilson score interval.** A confidence interval for a proportion that behaves well near 0% and 100% [6].

**Window (count model).** 1,024 tokens in a row. The model scores every such stretch, and the best one is the package's
`count_score` [4, 5].

**Window (sliding).** The part of recent input a compressor can refer back to; see dictionary [2].

**`word_points`.** Report field of the points for telling words: `score`, `threshold`, `flagged` and `words`, each with its
kind and points [3, 5].

**`write_package()`, `write_report()`.** Build a package's verdict and report, and print it as JSON [3, 4].

**WSL.** Windows Subsystem for Linux; where malware is extracted and scanned on the owner's machine [7].

## X

**xz.** The project and file format that provide liblzma [4].

## Z

**zig.** The toolchain the Windows build uses (`zig cc`) to compile the scanner and a static liblzma [4].
