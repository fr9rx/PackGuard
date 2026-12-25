# 2. The core idea: compression as similarity

Stage 1 never learns weights and never runs code. It asks one question, over and over: **do these
two pieces of bytes compress better together than apart?** This chapter explains why that
question measures similarity, what the formula is, where it breaks, and how PackGuard makes it
cheap enough to ask millions of times.

Since v17 there is a second question, which uses compression in another way: **which of two
statistics, one of malware and one of harmless code, would compress this file better?** Section 2.12
explains it. Both questions come from the same idea, that a good description of something
is a short one.

## 2.1 The question

Given a chunk of a package (call it `y`) and a chunk of known malware (call it `x`), we
want a number that is small when `y` is a relative of `x`, even if `y` was renamed,
reformatted or partly changed, and large when they have nothing to do with each other.

We want this without listing features by hand and without training a model. A general-purpose
compressor gives it to us, and it works on any bytes. (PackGuard has had a JavaScript parser of its own since
v13, but the distances of this chapter do not need it.)

## 2.2 Compression in one page

A lossless compressor makes data shorter by removing **redundancy**: things that repeat or
that are predictable.

### LZ77: back-references into a window

The LZ77 family (which includes LZMA, the compressor PackGuard uses) keeps the last part of
the input in a **sliding window**, also called the **dictionary**. When the next bytes
already appear in the window, the compressor writes a short **match**: "go back 812 bytes
and copy 40 bytes". When they do not, it writes the bytes as **literals**.

**Hardware picture: a cache.** The window is a cache of recent data. A match is a cache
hit: a few bits to say where. A literal is a miss: you pay for the full byte. The
compressed size is, roughly, the total cost of all the hits and misses.

**Software reality.** LZMA finds matches with hash chains or binary trees over the
window, and it does not write matches and literals as fixed-size fields. It codes them
with a **range coder** that uses adaptive probabilities: something seen often costs a
fraction of a bit, something rare costs many bits. So the compressed size reflects both
what repeats (matches) and what is predictable (probabilities).

### LZ78: a growing phrase dictionary

LZ78, an older relative, builds an explicit dictionary of **phrases**: it reads the input
one byte at a time, extends the current phrase while it is already known, and when the
phrase becomes new it adds it to the dictionary and starts a fresh phrase. The set of
phrases is a fingerprint of the data's structure. PackGuard's prefilter (section 2.9) uses
exactly this phrase set.

### Entropy, briefly

**Shannon entropy** is the average information per symbol of a source: the fewest bits per
symbol any code could use on average. Text and code have low entropy (a lot is predictable),
random bytes have the maximum, 8 bits per byte. A compressor cannot shrink random data.
That matters twice in PackGuard: encrypted or random-looking strings compress badly and
give poor similarity, and base64 text is detected partly because its decoded form should be
mostly printable text, not random bytes (`mostly_printable()` in `src/normalise.c`,
chapter 5).

## 2.3 From compression to distance

### Kolmogorov complexity

The **Kolmogorov complexity** `K(x)` of a string is the length of the shortest program that
prints it. A string with structure has a short program; a random string does not. The
**conditional complexity** `K(y|x)` is the length of the shortest program that prints `y`
when it is given `x` for free.

If `y` is a small edit of `x`, then `K(y|x)` is tiny: "take `x`, change these few bytes".
If they are unrelated, knowing `x` does not help and `K(y|x)` is close to `K(y)`. That is
the intuition behind every compression distance: **similar means "one helps describe the
other".**

`K` cannot be computed (no program can find the shortest program for every string). A real
compressor `C` gives an upper bound: `C(x)` is the length of one particular description of
`x`. The better the compressor, the closer it gets.

### The normalised compression distance

The **normalised information distance** is the ideal measure built from `K`. Replacing `K`
with a real compressor gives the **normalised compression distance (NCD)**:

```
NCD(x, y) = ( C(xy) − min(C(x), C(y)) ) / max(C(x), C(y))
```

- `C(x)`, `C(y)`: compressed size of each string alone.
- `C(xy)`: compressed size of the two strings concatenated.
- If `y` is a copy of `x`, then `C(xy)` is about `C(x)` (the second copy is one long
  match), so the numerator is near 0 and NCD is near 0.
- If they are unrelated, `C(xy)` is about `C(x) + C(y)`, the numerator is about
  `max(C(x), C(y))`, and NCD is near 1.

### A worked example

These are made-up round numbers, chosen only to make the arithmetic easy; they are not
measurements.

Say a reference chunk compresses to `C(x) = 1,000` bytes and a target chunk to
`C(y) = 800` bytes.

- **Close relative.** Together they compress to `C(xy) = 1,100`. Then
  `NCD = (1,100 − 800) / 1,000 = 0.30`. Most of `y` was explained by `x`.
- **Unrelated.** Together they compress to `C(xy) = 1,780`. Then
  `NCD = (1,780 − 800) / 1,000 = 0.98`. Knowing `x` saved almost nothing.

Lower is more similar. PackGuard flags a chunk when its NCD to some malware chunk is **at
or below a threshold**, for example 0.70 for raw JavaScript in known mode.

## 2.4 The trick that makes it cheap: C(xy) ≈ C(x) + C(y|x)

Computing `C(xy)` naively means compressing `x` and `y` together for every pair. With tens
of thousands of reference chunks and every target chunk, that is the whole cost of the
scanner. PackGuard cuts it roughly in half with two observations:

1. `C(x)` of a reference never changes, so it is computed **once at load time** and stored
   (the `csize` field of `ref_chunk` in `src/scanner.h`).
2. `C(xy) − C(x)` is "how much more it costs to describe `y` once `x` is known", which is
   `C(y|x)`. LZMA can compute that directly: load `x` into the encoder as a **preset
   dictionary** and compress only `y`.

So for each pair PackGuard compresses only the target, with the reference preloaded:

```c
size_t given;
compressed_size_given(comp, r->data, r->length, p->target->data, p->target->length, &given);
double d = ncd(p->refs[i].csize, p->target_csize, given);
```

and `ncd()` in `src/scanner.c` is the formula with `C(xy)` replaced by `cx + cy_given_x`:

```c
static double ncd(size_t cx, size_t cy, size_t cy_given_x)
{
    size_t lo = cx < cy ? cx : cy;
    size_t hi = cx < cy ? cy : cx;
    return ((double)(cx + cy_given_x) - (double)lo) / (double)hi;
}
```

**Hardware picture: a warm cache.** Compressing `x` then `y` from cold is like running a
loop on a cold cache: the first pass pays for loading. A preset dictionary is like
starting the second loop with the cache already warm from the first. You only pay for what
the warm cache does not hold.

**Software reality.** `compressed_size_given()` in `src/compresser.c` sets
`options.preset_dict` to the reference bytes and calls `compressed_size()` on the target.
liblzma then treats the reference as if it had already been seen: every match into it is a
back-reference, but no output is produced for it. The function clears the pointer
afterwards, so the encoder keeps no reference to borrowed memory.

### Why the window size matters

A back-reference can only reach as far back as the dictionary is long. If the dictionary
is smaller than `x` plus `y`, the start of `x` falls out of the window before `y` is
compressed and similarities there are lost. PackGuard's chunks are at most 16 KiB
(`SPLIT_THRESHOLD`, chapter 4), and the dictionary is 64 KiB (`COMPRESS_DICT_SIZE`). A
compile-time check in `src/scanner.c` makes sure this always holds:

```c
_Static_assert(COMPRESS_DICT_SIZE >= 2u * SPLIT_THRESHOLD,
               "the LZMA dictionary must hold a whole reference chunk and a whole target chunk");
```

The dictionary used to be 1 MiB. The v1 experiment found that each LZMA call reset a
2.3 MB hash table sized by that dictionary, which made the work memory-bound and stopped
thread scaling after 4 threads (`experiments/v1/README.md`, "Threads"). Shrinking it to
64 KiB, still enough for two chunks, changed no score (`experiments/v2/README.md`, "Same
results, faster build").

### Why LZMA, and why raw

Any lossless compressor gives an NCD. PackGuard's choice of raw LZMA2 through liblzma rests on
properties you can see in the code:

- **A preset dictionary.** liblzma lets the caller load bytes into the window before compressing
  (`options.preset_dict`). Without that, the `C(y|x)` trick of this section would not exist, and every
  pair would cost a full `C(xy)` compression.
- **A window you can size.** The dictionary is set explicitly to 64 KiB, large enough for two whole
  chunks and small enough that the encoder stays cache-friendly.
- **Strong modelling.** LZMA's range coder with context-dependent probabilities (including the `lc`
  literal context) turns small differences in predictability into differences in size, so similar and
  dissimilar inputs separate more clearly than with a cruder coder.
- **Raw mode.** `lzma_raw_encoder()` writes no `.xz` container, no header, no checksum. Every byte
  counted is a byte of compressed data, so there is less constant overhead to blur the result.
- **A small, self-contained library.** liblzma is C, links statically into one binary, and is public
  domain / 0BSD licensed (`README.md`, "License").

Whether another compressor (zstd, PPMd, brotli) would separate the classes better is an open question.
The improvement plan's "compressor stages" measure exactly that, on a fixed bench, before anything is
changed (chapter 10, section 10.5).

## 2.5 What the numbers look like in practice

- **A byte-identical copy does not score 0.** In the lab exercise at the end of this
  chapter, an exact copy of a 1.4 KB file scores about 0.036, because a real compressor has
  overhead: headers, the cost of coding the one long match, rounding to whole bytes.
- **Tiny inputs never score low.** v1 found that a 135-byte malware file scored 0.112
  against its own copy, and that the highest-scoring malware were mostly tiny files, such as
  a 27-byte one at 0.706 (`experiments/v1/README.md`, "Size"). With so few bytes the fixed
  overhead dominates. This is why PackGuard leaves chunks under 256 bytes out of the verdict
  (chapter 5, sections 5.5 and 5.11).
- **Unrelated code scores high but not 1.** JavaScript shares keywords and punctuation, so
  two unrelated files still help each other a little. The lab's unrelated target scores
  about 0.86.

## 2.6 Why NCD is not a perfect metric

A true metric has `d(x, x) = 0`, symmetry `d(x, y) = d(y, x)` and the triangle inequality.
NCD with a real compressor only approximates these:

- `NCD(x, x)` is small but not zero (section 2.5).
- `NCD(x, y)` and `NCD(y, x)` can differ, because compression depends on order: the header
  of `compressed_size_pair()` says so directly, "C(ab) and C(ba) can differ".
- The value depends on length: short inputs are noisy.
- The value depends on the compressor's limits (window, block size). Cebrián et al. (2005)
  describe these pitfalls; the improvement plan lists measuring them as "Stage 1" of the
  compressor work, which has not been done (chapter 10, section 10.5).

None of this breaks the method. It means thresholds must be chosen on data, short inputs
need care, and the "is this really 0?" questions should be answered by exact hashing, not by
NCD. PackGuard does both: an exact hash table gives byte-identical normalised chunks a
distance of exactly 0 without running the compressor (chapter 4, section 4.8).

## 2.7 Scoring a package: nearest neighbour

PackGuard does not compare whole packages. It splits each file into chunks (section 2.8),
and for each target chunk it finds the **lowest NCD to any reference chunk**. The package
score is the **lowest chunk score**. In machine-learning terms this is a
**1-nearest-neighbour** detector: a chunk is as suspicious as its single closest match.

**Hardware picture: a fully associative lookup.** Every reference chunk is a line in a
huge associative memory, and each target chunk is compared with all of them to find the
best match. There is no model in between, only the stored lines.

**Software reality.** A literal comparison with every reference would take far too long
(section 2.9), so PackGuard first narrows the search to 256 candidates per chunk and
compares only those. But the idea stays nearest-neighbour, and so does its main
consequence: **detection depends on coverage.** If no relative of a malware family is in
the references, nothing can be close to it. Growing the references from 10% to 100% of the
set raised recall from 86.3% to 98.0% on the same test packages
(`experiments/v8/results/results_seed1.md`), which is what a nearest-neighbour method
predicts. v12 tried the k nearest instead of the single nearest, without a gain (chapter 5, section
5.18).

## 2.8 Why chunks

Two reasons, one about accuracy and one about cost.

- **Dilution.** If a 200 KB benign library carries a 2 KB malicious function, comparing the
  whole file with the malware gives a poor NCD, because most of the file is unrelated. A
  chunk of a few KB around the payload compares much better.
- **Window.** As section 2.4 showed, both strings must fit in the dictionary.

PackGuard's default: a file of 16 KiB or less is one chunk; a larger file is cut into
8 KiB windows that start every 4 KiB, so each window overlaps the previous one by half
(`split_buffer()` in `src/chunker.c`). The overlap means any piece of code up to 4 KiB long
sits whole inside at least one window. Chapter 5 adds content-defined chunking, which places
cuts by content instead of at fixed offsets.

## 2.9 The prefilter: LZJD

The reference set of the current headline run has 8,440 malware package folders
(`dataset_index.md`, "Combined malware reference set"); the v1 set alone has 69,249 distinct chunks
(`dataset_index.md`). Running LZMA against every reference for every target chunk took
about 34 s per small package (`README.md`, "Prefilter"), and the median was 33.6 s per
package in v1's brute-force runs (`experiments/v1/README.md`). That is far too slow.

### Lempel-Ziv Jaccard distance

**LZJD** (Raff and Nicholas, 2017) is "the same idea as NCD without running the
compressor" (README):

1. Parse each chunk into its **LZ78 phrase set** (section 2.2).
2. Compare two chunks by the **Jaccard similarity** of their phrase sets:
   `|A ∩ B| / |A ∪ B|`, the share of phrases they have in common.

Phrase sets can be large, so each is shrunk to a **digest** with **min-hashing**: hash every
phrase and keep only the 1,024 smallest distinct hash values (`LZJD_K` in
`src/prefilter.h`). Two digests that share many values come from sets that share many
phrases.

PackGuard uses LZJD only to **choose candidates**: for each target chunk it ranks all
references by LZJD similarity and runs NCD only on the 256 most similar (`-p 256`, the
default). The final score is still an NCD.

**Hardware picture: a tag check before a data read.** A set-associative cache first
compares short tags and only reads the full line on a tag match. LZJD digests are the tags;
NCD is the expensive full read, done only for the lines whose tags look right.

**Software reality.** `lzjd_digest()` in `src/prefilter.c` builds the phrase set with an
open-addressing hash set, hashing each phrase incrementally as it grows (FNV-1a, finished
with MurmurHash3's `fmix64`), then sorts the hashes and keeps the smallest 1,024. Chapter 4
shows the inverted index that ranks all references without comparing every digest.

### Does the prefilter lose detections?

On 59 packages scanned both ways in v1, all 36 malicious packages got exactly their
brute-force score at 256 candidates; only benign scores changed, and always upward (further
from malware). The run was about 160 times faster: 19.5 s instead of 3,106 s
(`experiments/v1/README.md`, "Speed"). On v2 data, 22 of 24 packages got exactly the
brute-force score and the two others moved by about 0.01, far above any threshold
(`experiments/v2/README.md`).

Why it works: when a real near-copy exists, it shares many LZ phrases, so LZJD ranks it near
the top. When no near-copy exists, the true nearest reference is far away anyway, and
missing it only makes the score slightly higher.

## 2.10 Two classes instead of one

NCD against malware alone has no idea what normal code looks like. Generic code (a config
file, a compiled-TypeScript stub, a copied library) can be close to some malware simply
because malware contains such code too. From v6 on, PackGuard also scores every chunk
against a **benign reference set** and only counts a chunk when it is closer to malware than
to benign code by a margin:

```
flag chunk  ⇔  ncd_malware ≤ threshold  and  ncd_malware + margin < ncd_benign
```

In the v6 ablation this rule took benign false alarms on the test benchmark from 59.1% (no
veto) to 1.3%, while malware recall moved by at most one package per tier
(`experiments/v6/README.md`, "Ablation"). Chapter 5 explains it in full.

## 2.11 Why this is a good fit for the problem

- **No training.** Adding a new malware sample means adding a file to a folder.
- **No parser needed.** The distances work on any bytes, including code that does not parse.
- **Explainable.** Every flag of a distance points at a specific reference file and two distances.
- **Robust to small changes.** A few edits cost a few literals; most of the chunk still
  matches.
- **Weak against unrelated novelty.** By design, a distance cannot recognise something that is like
  nothing it has seen. That is the honest limit to state at the fair.

## 2.12 The second use of compression: which model predicts it better?

### A compressor is a predictor

Section 2.2 said that LZMA codes likely things in few bits. That is a law, not a detail of LZMA: if a model gives
the next symbol the probability `p`, the best possible code spends

```
−log₂ p   bits on it
```

A symbol with probability 1/2 costs 1 bit, one with 1/8 costs 3 bits, one that is certain costs nothing. So **a compressor
and a predictor are the same thing seen from two sides**. The compressed size of a file is the model's total surprise.

### Two models, one file

Now take two models. One has counted what usually follows what in malware, the other has counted the same in harmless code. Let both
predict the same file, and compare the sizes they would reach:

```
evidence = bits under the benign model − bits under the malware model
```

If the file is built like malware, the malware model is less surprised, needs fewer bits, and the evidence is positive. If it is built like
ordinary code, the evidence is negative. Nothing is actually compressed: PackGuard only adds up the bits.

For one symbol the evidence is `log₂(p_malware / p_benign)`. In statistics this is a **log-likelihood ratio**: 10 bits mean that
the malware model finds the symbol about 1,000 times more likely (2¹⁰ = 1,024) than the benign one does.

**Hardware picture: two matched filters.** A receiver that must decide between two known signal shapes runs the input through two filters, one
per shape, and compares the outputs. It does not search a library of recordings.

**Software reality.** That is the count model of chapter 5, section 5.16. Its input is not the text but the syntax tree, written as a stream of 141
different tokens.

### How the two uses differ

| | Distance (NCD) | Count model |
|---|---|---|
| Compares the file with | every reference chunk | two tables of counts |
| Asks | is it a relative of a known sample? | is it built more like malware or like harmless code? |
| Can name what it matched | yes, the reference file | no, only a place in the file and, with `--grammar 1`, code shapes |
| Needs the references during a scan | yes | no, the tables are part of the program |
| Cost with more references | grows | stays the same |
| Known weakness | nothing similar in the references | recognises a tool (the obfuscator) as malware |

The idea is older than PackGuard: Bratko et al. (2006) filtered spam with statistical compression models. The paper is on the improvement plan's reading list; check it before you
cite it.

## Exercises

### 2.1 Copy, renamed copy, unrelated

Score three targets against the lab references, with the prefilter off (`-p 0`) so every
reference is compared:

```powershell
$lab = "docs\stage1-guide\lab"
foreach ($t in "copy@1.0.0", "renamed@1.0.0", "unrelated@1.0.0") {
  $r = build\packguard.exe -p 0 "$lab\refs" "$lab\targets\$t" | Out-String | ConvertFrom-Json
  "{0,-18} score {1}  closest {2}" -f $t, $r.score, $r.chunks[0].match.file
}
```

**What you should see:** `copy` about 0.036 (close to, but not, 0), `renamed` about 0.77
and `unrelated` about 0.86. On raw bytes, renaming every identifier, string and number makes
the copy look almost as foreign as unrelated code: the raw view has no idea that `price`
and `cost` play the same part. Chapter 5's normalised view fixes this.

### 2.2 The load line

Look at the first line the scanner prints to the console in exercise 2.1:

```
packguard: 4 reference files, 4 chunks, 3 distinct (1 boilerplate dropped), 3 packages, ...
```

Four files (two `index.js`, one `install_scripts.txt`, one stub), four chunks (all small, so
one each), three kept: the re-export stub in `groupC` was dropped as boilerplate. It also
says `no prefilter`: with fewer references than the `-p` value, there is nothing to filter,
and the scanner compares everything. Find the condition that decides this in
`load_references_from()` in `src/scanner.c` (`candidates > 0 && candidates < set->count`).

### 2.3 By hand

Using the worked example in section 2.3, compute the NCD for `C(x) = 2,000`, `C(y) = 500`
and `C(xy) = 2,100`. (Answer: (2,100 − 500) / 2,000 = 0.80.) Then explain in one sentence
why a small target next to a big reference tends to get a high NCD even when the target is
fully contained in the reference. (Hint: what is in the denominator?)

### 2.4 Bits, by hand

A file has three symbols. The malware model gives them the probabilities 1/2, 1/4 and 1/2, the benign model 1/4, 1/4 and 1/8.
How many bits does each model need, and what is the evidence? (Answer: 1 + 2 + 1 = 4 bits against 2 + 2 + 3 = 7 bits, so 3 bits towards
malware.) Which symbol carried no evidence at all, and why?
