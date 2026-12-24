# 4. Code walkthrough: `src/` file by file

This chapter opens every source file of Stage 1. Keep the file open next to the guide. For
each file: what it is for, its data structures, its key functions, how it uses threads and
memory, and a short excerpt. The order goes from the bottom of the stack (platform, chunks,
compression) to the top (scanner, report, `main`), so each file only uses things you have
already seen.

| File | Lines of purpose |
|---|---|
| `platform.c` | Threads, the thread pool, the clock, directory listing; one version for Win32, one for POSIX |
| `chunker.c` | Read a file into one buffer; describe it as fixed or content-defined chunks |
| `compresser.c` | Raw LZMA2 compressed sizes through liblzma: `C(x)` and `C(y|x)` |
| `normalise.c` | The normalised JavaScript view, payload decoding, repeat collapsing |
| `jslex.c`, `jsparse.c`, `ast_view.c` | The AST view: tokens, syntax tree, standard form (section 4.14) |
| `clean*.c`, `jsscope.c`, `jsconst.c` | The de-obfuscator: names, constants, string tables, lookup objects (section 4.15) |
| `boilerplate.c` | Recognise compiled module stubs |
| `manifest.c` | Extract install scripts from `package.json` with a small JSON parser |
| `prefilter.c` | LZJD digests, similarity and the inverted index |
| `scanner.c` | Reference sets, file collection, parallel NCD scoring |
| `primitives.c` | Keyword rules for behavioural primitives (new mode) |
| `report.c` | The JSON report |
| `main.c` | Command line, batching, the per-package decision |

## 4.0 Conventions used everywhere

Knowing these makes every file easier to read.

- **C17, strict warnings.** Both builds compile with `-std=c17 -O2 -Wall -Wextra -Wpedantic`
  (`Makefile`, `scripts/build-windows.ps1`). The Windows build uses `zig cc` for the target
  `x86_64-windows-gnu` and links a static liblzma built from the xz 5.8.3 source, whose SHA-256
  the script checks. It also links `src/packguard.manifest`, which asks Windows for the UTF-8
  code page and long paths.
- **Return codes.** Functions that can fail return `0` on success and `-1` on failure (or a
  pointer that is `NULL` on failure). They leave outputs empty when they fail.
- **One exit per function.** Cleanup sits under a `done:` or `fail:` label at the end; every
  error path jumps there. Each resource is freed in exactly one place.
- **Ownership in the comments.** The header comment of each function says who owns what:
  "takes ownership of buf", "borrows from", "release with free_chunks()". The repository's
  `docs/memory-safety.md` describes the model as Rust's ownership and borrowing rules kept by
  convention: one owner per allocation, borrows never outlive the owner, no memory written by
  one thread while another can see it.
- **Free functions reset to empty.** Every `free_*()` ends with `*x = (type){0};`, so a second
  free or a use after free meets an empty value, not a dangling pointer.
- **Determinism.** Directory entries are sorted, ties are broken by the lower index, and the
  output stream is binary on Windows. The result: byte-identical reports on Windows and Linux,
  for any thread count (`docs/memory-safety.md`, "Checks run").

## 4.1 `platform.c`: threads, clock, directories

### Purpose

Everything that differs between Windows and POSIX sits in this file, behind one header. The
rest of the scanner never includes `windows.h` or `pthread.h` directly (only `platform.h`
picks the `thread_handle` layout).

### The small functions

| Function | Windows | POSIX |
|---|---|---|
| `cpu_count()` | `GetActiveProcessorCount(ALL_PROCESSOR_GROUPS)`, so machines with more than 64 logical processors count them all | `sysconf(_SC_NPROCESSORS_ONLN)` |
| `now_seconds()` | `QueryPerformanceCounter` / `QueryPerformanceFrequency` | `clock_gettime(CLOCK_MONOTONIC)` |
| `thread_start()` / `thread_join()` | `CreateThread` through a small trampoline, `WaitForSingleObject` | `pthread_create`, `pthread_join` |
| `path_type()` | `GetFileAttributesA` | `stat` |
| `list_dir()` | `FindFirstFileExA` with `FIND_FIRST_EX_LARGE_FETCH`, then `qsort` by `strcmp` | `opendir` / `readdir`, then `qsort` by `strcmp` |
| `is_path_sep()` | `/` or `\` | `/` |
| `stdout_binary()` | `_setmode(_fileno(stdout), _O_BINARY)` | nothing |

Two of these exist only for identical output:

- `list_dir()` **sorts** names, because the operating systems return directory entries in
  different orders. The walk order decides which copy of a duplicate chunk is kept and which
  reference wins a tie, so it must be the same everywhere.
- `stdout_binary()` stops the Windows C runtime from turning `\n` into `\r\n` in the report.

The Windows `thread_handle` stores `fn` and `arg` so the trampoline can call
`fn(arg)`. That is why the header says the handle must stay at the same address until
`thread_join()`: `CreateThread` is given a pointer to it.

### The thread pool

Starting threads costs time. Early builds started a fresh set of threads for every pass; the
current build starts them once per reference set and reuses them (README, "Threads"). The
pool is the most interesting piece of this file.

```c
struct thread_pool {
    pool_mutex lock;
    pool_cond wake;
    pool_cond idle;
    pool_thread *threads;
    size_t count;
    size_t started;
    unsigned long generation;
    size_t busy;
    int stop;
    void (*fn)(void *, size_t);
    void *arg;
};
```

`pool_run(pool, fn, arg)` runs `fn(arg, i)` on every worker `i` at the same time and returns
when all have finished:

```c
void pool_run(thread_pool *pool, void (*fn)(void *arg, size_t worker), void *arg)
{
    mutex_lock(&pool->lock);
    pool->fn = fn;
    pool->arg = arg;
    pool->busy = pool->count;
    pool->generation++;
    cond_wake_all(&pool->wake);
    while (pool->busy > 0)
        cond_wait(&pool->idle, &pool->lock);
    mutex_unlock(&pool->lock);
}
```

Each worker runs `pool_main()`: it sleeps until `generation` differs from the last one it
saw, copies `fn` and `arg`, unlocks, runs the job, locks again, decrements `busy`, and wakes
`idle` when it is the last one.

**Hardware picture: an issue port and a completion barrier.** Think of a bank of identical
execution units. The controller writes a job descriptor into a register, bumps a sequence
number and raises "go". Each unit runs the job with its own lane number and raises "done";
the controller waits until every lane is done.

**Software reality.** The sequence number is `generation`. Comparing it with the worker's own
`seen` copy, instead of using a plain flag, makes the wake-up robust: a worker that wakes
spuriously sees no new generation and sleeps again, and no worker can run the same job twice.
`busy` is the barrier counter. The mutex orders everything a job writes before `pool_run()`
returns, so the caller can read the results without further synchronisation. Windows uses a
`CRITICAL_SECTION` and two `CONDITION_VARIABLE`s, POSIX a `pthread_mutex_t` and two
`pthread_cond_t`s; the logic is shared.

`pool_free()` sets `stop`, wakes everyone and joins each thread.

Note that **each `reference_set` has its own pool** (`load_references_ex()` calls
`pool_create()`). In known mode with benign references there are four sets, so four pools of
`-j` threads each. Only one pool works at a time; the others sleep on their condition
variable and cost no CPU.

## 4.2 `chunker.c`: files into chunks

### Data structures

```c
typedef struct {
    size_t offset;
    size_t length;
    const unsigned char *data;
} file_chunk;

typedef struct {
    unsigned char *buffer;
    size_t file_size;
    file_chunk *chunks;
    size_t count;
} chunk_list;
```

A `chunk_list` owns one buffer with the whole file and an array of `file_chunk`s. A chunk is
a **view**: an offset, a length and a pointer into the shared buffer. Overlapping chunks cost
no extra memory.

### Reading

`read_file()` opens the file in binary mode and calls `read_all()`, which reads into a buffer
that starts at 64 KiB and doubles when full (with an overflow check before each doubling).
Reading the whole stream, instead of asking the file system for the size first, also works
for pipes and special files.

### Fixed windows

The constants are in `src/chunker.h`:

```c
#define SPLIT_THRESHOLD (16u * 1024u)
#define CHUNK_SIZE      (8u * 1024u)
#define CHUNK_OVERLAP   (4u * 1024u)
#define CHUNK_STEP      (CHUNK_SIZE - CHUNK_OVERLAP)
```

A file of up to 16 KiB is one chunk. A larger file gets 8 KiB windows starting every 4 KiB.
`chunk_count()` computes how many:

```c
return (size - CHUNK_SIZE + CHUNK_STEP - 1) / CHUNK_STEP + 1;
```

That is "the number of 4 KiB steps needed for the last window to reach the end, rounded up,
plus the first window". For a 31,396-byte file this gives 7 chunks, starting at 0, 4096, …,
24576; exercise 4.1 shows it. `split_buffer()` then fills the array: chunk `i` starts at
`i * CHUNK_STEP` and is `CHUNK_SIZE` long, except the last, which is cut at the end of the
file.

`split_buffer()` **takes ownership** of the buffer it is given: on success the buffer belongs
to the `chunk_list`, on failure it is freed. This lets callers hand over a freshly built
buffer (a normalised stream, a decoded payload, an install-script text) without copying.

### Content-defined chunking

With `-c 1` or `-c 2`, `split_buffer_cdc()` places cuts by content. Constants:

```c
#define CDC_MIN_SIZE    (2u * 1024u)
#define CDC_MAX_SIZE    (16u * 1024u)
#define CDC_MASK        (8u * 1024u - 1u)
```

The rolling hash in `cdc_cut()`:

```c
static uint64_t cdc_mix(unsigned char byte)
{
    return ((uint64_t)byte + 1u) * UINT64_C(0x9e3779b97f4a7c15);
}
...
for (size_t i = 0; i < limit; i++) {
    hash = (hash << 1) + cdc_mix(data[i]);
    if (i + 1 >= CDC_MIN_SIZE && (hash & CDC_MASK) == 0) {
        cut = i + 1;
        break;
    }
}
```

**Hardware picture: a shift register.** Each new byte shifts the register left by one and
adds a scrambled value of the byte. A bit's value moves one place up per byte, so an old
byte's influence eventually shifts out of the top. The cut test looks only at the low 13 bits
(`CDC_MASK` is 8,191).

**Software reality.** Because addition only carries upward, the low 13 bits of `hash` depend
only on the last 13 bytes. So "is this a cut point?" is a function of a 13-byte window of
content, wherever it sits in the file. Insert 18 KiB of junk at the top, and the same
13-byte patterns further down still produce the same cuts. With a random-looking hash, the
test `hash & 8191 == 0` succeeds about once in 8,192 bytes, which gives the average chunk size
of 8 KiB. The multiplier is the 64-bit golden-ratio constant often used to spread bits. This
style of hash (shift plus a per-byte value) is called a **gear hash**.

The limits:

- no cut before 2 KiB (`CDC_MIN_SIZE`), to avoid tiny chunks;
- a forced cut at 16 KiB (`CDC_MAX_SIZE`) if no natural one appears;
- when the remaining tail would be shorter than 2 KiB, the cut is moved back so the last chunk
  is at least 2 KiB;
- once 16 KiB or less remain, the rest is one final chunk.

On repetitive text the low bits may never hit zero, so the cut falls at the 16 KiB maximum;
exercise 4.1 shows both behaviours.

## 4.3 `compresser.c`: compressed sizes

### The `compressor` struct

```c
typedef struct {
    lzma_options_lzma options;
    lzma_filter filters[2];
    lzma_stream stream;
    unsigned char sink[COMPRESS_SINK_SIZE];
} compressor;
```

One `compressor` is a reusable **raw LZMA2 encoder** (no `.xz` container, no headers) that
counts compressed bytes and throws the bytes away into a 16 KiB `sink`.

`compressor_init()` starts from preset 6, then sets the dictionary to 64 KiB and `lc = 3`
(the number of high bits of the previous byte used as context for coding the next literal):

```c
if (lzma_lzma_preset(&c->options, preset))
    return -1;
c->options.dict_size = dict_size;
c->options.lc = lc;
c->filters[0].id = LZMA_FILTER_LZMA2;
c->filters[0].options = &c->options;
c->filters[1].id = LZMA_VLI_UNKNOWN;
```

Two details matter:

- `filters[0].options` points **into the struct itself**. If the struct were copied or moved,
  the pointer would point at the old place. The header says so ("never copy or move it"),
  and the workers that hold compressors live in a heap array that is never reallocated.
- The encoder's memory is allocated **once** here. Later calls to `lzma_raw_encoder()` on the
  same stream reuse it. The header estimates about 2 MiB per encoder, small enough to stay in
  the CPU cache.

### Counting without storing

```c
static int feed(compressor *c, const unsigned char *data, size_t len, lzma_action action)
{
    c->stream.next_in = data;
    c->stream.avail_in = len;
    for (;;) {
        c->stream.next_out = c->sink;
        c->stream.avail_out = sizeof c->sink;
        lzma_ret ret = lzma_code(&c->stream, action);
        if (action == LZMA_FINISH && ret == LZMA_STREAM_END)
            return 0;
        if (ret != LZMA_OK)
            return -1;
        if (action == LZMA_RUN && c->stream.avail_in == 0)
            return 0;
    }
}
```

The output buffer is reset to the start of `sink` on every loop, so the compressed bytes are
overwritten as they come. The answer is `stream.total_out`, which liblzma counts for us.

- `compressed_size_pair(c, a, alen, b, blen, &out)` resets the encoder, feeds `a` with
  `LZMA_RUN` and `b` with `LZMA_FINISH`: `C(ab)` without copying `a` and `b` together.
- `compressed_size(c, data, len, &out)` is the pair function with an empty `b`: `C(x)`.
- `compressed_size_given(c, dict, dict_len, data, len, &out)` sets `options.preset_dict` to
  `dict`, compresses `data` alone, and clears the pointer: `C(y|x)`. Only the last
  `dict_size` bytes of the dictionary would be used if it were longer; with 16 KiB chunks and
  a 64 KiB dictionary that never happens.

### A security guard

```c
#if LZMA_VERSION >= UINT32_C(50060000) && LZMA_VERSION < UINT32_C(50060020)
#error "liblzma 5.6.0 and 5.6.1 are backdoored (CVE-2024-3094); build with 5.4.x or 5.8.x"
#endif
```

The build refuses the two xz releases that carried the 2024 backdoor. For a project about
supply-chain attacks, it would be embarrassing to ship one.

## 4.4 `normalise.c`: the normalised view

This file has three jobs: turn JavaScript into a token stream, find and decode encoded
payloads, and remove repeated blocks. Chapter 5 explains why each exists; here is how.

### A growable buffer with a sticky error

```c
typedef struct {
    unsigned char *data;
    size_t len;
    size_t cap;
    int failed;
} out_buffer;
```

`reserve()` doubles the capacity (starting at 256 bytes) and sets `failed` if memory runs out.
Once `failed` is set, every later `push_*` call does nothing. The tokenizer can then push
freely without checking each call, and `normalise_js()` checks `failed` once at the end.
This is the same idea as a sticky overflow flag in a status register: test once after the
sequence instead of after every instruction.

### The tokenizer

`normalise_core()` walks the input byte by byte and emits:

| Input | Output |
|---|---|
| whitespace, `//` and `/* */` comments | nothing |
| `'…'`, `"…"`, `` `…` `` string literals | `S ` |
| numbers (`42`, `0x1f`, `1e-3`) | `N ` |
| identifiers that are keywords or kept built-ins | the word and a space |
| other identifiers | `I ` |
| a regular-expression literal | `R ` |
| `;` | nothing |
| other printable ASCII punctuation | the character itself |

The kept words are in `is_keyword()`: the JavaScript keywords (`function`, `return`, `if`,
`new`, `typeof` and so on) plus a few names that matter for behaviour: `require`, `module`,
`exports`, `process`, `console`, `Buffer`, `global`, `window`, `document`. Keeping
`require` and `process` means `require("child_process")` still says "require" even after the
string becomes `S`.

So this line:

```js
const price = Number(item.price);
```

becomes:

```
const I =I (I .I )
```

**Hardware picture: an instruction decoder with one bit of state.** A decoder looks at the
next bytes and decides what kind of token starts here. JavaScript has one famous ambiguity:
`/` can start a regular expression or be a division. The decoder keeps one state bit,
`regex_ok`, like a mode bit: after `(`, `=`, `,`, `;` or another operator a regex may start;
after an identifier, a number, `)` or `]` it may not.

**Software reality.** `regex_ok` is set and cleared exactly by those rules in
`normalise_core()`. If the scanner guesses wrong, the worst case is that a division and the
bytes after it become one `R` token: the view is a fingerprint, not a compiler, so a rare
mis-tokenised line costs a little similarity, nothing more. Non-ASCII bytes outside strings
are dropped, since only bytes 32 to 126 are pushed.

### Payload decoding

`decode_encoded()` tries base64 first, then hex, and accepts the result only when it is
mostly printable text:

- `looks_base64()`: at least 16 characters, only the base64 alphabet, at most two `=` at the
  end. (The function's comment says 64 bytes; the code checks 16.)
- `looks_hex()`: at least 16 characters, an even count, only hex digits.
- `mostly_printable()`: at least 85% of the decoded bytes are printable ASCII, tab, newline,
  carriage return, or part of a valid multi-byte UTF-8 sequence (`utf8_multibyte()` rejects
  overlong forms, surrogates and code points above U+10FFFF). v6 added UTF-8 so that payloads
  with non-English strings decode too (`experiments/v6/README.md`).

`decode_base64()` uses a bit accumulator:

```c
acc = (acc << 6) | (uint32_t)v;
bits += 6;
if (bits >= 8) {
    bits -= 8;
    buf[o++] = (unsigned char)((acc >> bits) & 0xff);
}
```

This is a 6-bit to 8-bit **gearbox**, the same structure as the width converters in serial
links: shift 6 bits in, and whenever 8 or more are waiting, shift a byte out.

Where decoding happens:

- **Inline**, in the token stream (`-e 1` and `-e 2`): if the whole file, stripped of
  whitespace, is one payload, it is decoded and normalised instead of the file; and every
  string literal of 16 bytes or more that decodes is normalised and its tokens are written just
  before its `S`.
- **As separate files** (`-e 2` only): `find_payloads()` collects payloads into a
  `payload_list` (a fixed array of up to 64 buffers, `PAYLOAD_MAX_COUNT`). It looks at the
  whole file or each string literal, then searches each decoded payload again, up to two
  levels deep (`PAYLOAD_MAX_DEPTH`). The scanner turns each into a file named
  `<file>#payload<n>`.

### Repeat collapsing

`collapse_repeats()` removes blocks that repeat three or more times, in place:

1. Cut the stream into blocks: a block ends after each `}` or just before each `function`
   token (`block_length()`, with `function_token_at()` checking that `function ` is a whole
   token).
2. Count each block of 16 bytes or more in an open-addressing hash table keyed by its FNV-1a
   hash, verifying with `memcmp` on collision.
3. Mark each block to keep or drop: drop if it is 16 bytes or more and occurs 3 or more times.
4. Compact the stream with `memmove`.

If nothing would remain, or nothing would be dropped, the stream is left unchanged. If the
table cannot be allocated, it also returns the stream unchanged: collapsing is an
optimisation of accuracy, never a reason to fail a scan.

## 4.5 `boilerplate.c`: compiled module stubs

`is_boilerplate(data, len)` answers one question: is this chunk **only** a compiled module
stub, the kind of file a TypeScript or Babel build emits to re-export other modules?

How:

1. `normalize()` copies the chunk without whitespace and comments, keeping string literals
   intact. (This is a different, simpler normaliser than the one in `normalise.c`: here the
   strings matter.)
2. `statement_end()` splits it into top-level statements at `;`, tracking bracket depth and
   quotes so a `;` inside `{…}` or a string does not split.
3. Each statement must be one of: `"use strict";`, a TypeScript helper definition such as
   `var __exportStar = …` (names in `helper_name()`), an `__esModule` marker, an
   `exports.x = void 0;` line, `__exportStar(require(…), exports);`,
   `var x = require("…");`, an `Object.defineProperty(exports, …, {enumerable: true, get: …})`
   re-export, or an ES module re-export (`export * from`, `export { … } from`, `export {};`).
4. At least one statement must be a marker (anything but `"use strict"`). A chunk with any
   other statement is not boilerplate.

The function is deliberately strict: a single real statement makes the answer "no". It runs
only on raw malware references (`load_references_ex()` with `drop_boilerplate`), and v3
measured that it dropped 322 of 51,351 distinct chunks (`experiments/v3/README.md`).

## 4.6 `manifest.c`: install scripts from `package.json`

`install_scripts(json, len, &out, &out_len)` returns the `preinstall`, `install` and
`postinstall` commands of the top-level `"scripts"` object, in that order, each followed by a
newline.

Why a full JSON parser instead of a regular expression? Because the answer must match what
npm would run:

- **Invalid JSON gives no scripts**: npm would refuse to install such a package. The parser
  checks the whole document and that nothing follows it.
- **The last duplicate key wins**, as in `JSON.parse`. When `"scripts"` appears twice, each
  occurrence first clears the three hooks, then fills them.
- **Escapes are decoded** (`\n`, `\"`, `\u00e9`, surrogate pairs joined into one code point,
  a lone surrogate kept as its 3-byte form). A command hidden with `\u0063url` becomes
  `curl` in the text the scanner scores.
- **A UTF-8 byte order mark** at the start is skipped.
- **Nesting is limited to 512 levels** (`MAX_DEPTH`), so a hostile file of a million `[`
  cannot overflow the stack through recursion.

The parser is recursive descent: `parse_object()`, `skip_value()`, `parse_string()`,
`parse_number()`, all moving a `cursor` (`p`, `end`, and an `oom` flag). Values that do not
matter are skipped with `skip_value()`, which still validates them.

Only the root `package.json` is read: `collect()` in `scanner.c` skips any deeper one, since
npm runs no scripts from them.

## 4.7 `prefilter.c`: LZJD and the inverted index

### Building a digest

```c
typedef struct {
    uint32_t *slots;
    unsigned char *used;
    size_t cap;
    uint32_t *hashes;
    size_t hashes_cap;
} lzjd_builder;
```

A builder is per-thread scratch space, grown on demand and reused, so building a digest
allocates nothing in the common case.

```c
uint64_t state = FNV_OFFSET;
for (size_t i = 0; i < len; i++) {
    state = (state ^ data[i]) * FNV_PRIME;
    uint32_t h = (uint32_t)fmix64(state);
    if (set_add(b, h)) {
        b->hashes[count++] = h;
        state = FNV_OFFSET;
    }
}
```

This is the LZ78 phrase parse done with hashes. `state` is the FNV-1a hash of the current
phrase, extended one byte at a time. If the phrase's hash is new, it is added to the set and
a new phrase starts. If it is known, the phrase keeps growing. The phrase is never stored as
bytes; its incremental hash stands in for it. `fmix64()` spreads the bits before they are cut
to 32.

`set_add()` is an open-addressing hash set with linear probing, sized so it is at most half
full (`reserve()`). After the parse, the hashes are sorted and the first 1,024 are copied out:
a **bottom-k min-hash** with k = 1,024.

`lzjd_similarity()` computes `|A ∩ B| / |A ∪ B|` over two sorted digests with one merge pass,
the way you merge two sorted lists.

### The inverted index

Comparing a target digest with every reference digest with `lzjd_similarity()` costs a merge
per reference, which for v1's 69,249 chunks "still cost more than the 256 compressions that
follow it" (README). The index avoids looking at references that share nothing.

```c
typedef struct {
    uint32_t *values;
    size_t *first;
    uint32_t *refs;
    size_t value_count;
    const uint32_t *digest_len;
    size_t ref_count;
} lzjd_index;
```

- `values`: every distinct digest value, sorted.
- `first[v] .. first[v+1]`: the slice of `refs` that lists the references holding value `v`.
- `refs`: the posting lists, packed end to end.

This layout (an offsets array plus one packed array) is the compressed sparse row format used
for sparse matrices.

It is built in three steps (`build_digests()` in `scanner.c` drives them):

1. `lzjd_index_values()`: copy all digest values into one array, sort it with a two-pass
   16-bit **radix sort** (`radix_sort()`), and remove duplicates. v1 has 60.4 million digest
   values but only 2.1 million distinct ones (README).
2. Each reference's values are mapped to their position in `values` by binary search
   (`lzjd_index_find()`), in parallel by `slot_worker`.
3. `lzjd_index_fill()`: count how many references hold each value, turn the counts into
   offsets with a prefix sum (`first`), and place each reference into its value's slice. Each
   list ends up in ascending reference order.

### Querying

`lzjd_top(ix, q, d, dlen, n, out)` finds the `n` references most similar to digest `d`:

```c
for (size_t j = 0; j < dlen; j++) {
    uint32_t v = lzjd_index_find(ix, d[j]);
    if (v == ix->value_count || ix->values[v] != d[j])
        continue;
    for (size_t p = ix->first[v]; p < ix->first[v + 1]; p++) {
        uint32_t r = ix->refs[p];
        if (q->hits[r]++ == 0)
            q->touched[t++] = r;
    }
}
```

For each value of the target digest, it walks that value's posting list and counts one hit
per reference. The hit count of a reference is `|A ∩ B|`, and since both digest lengths are
known, `|A ∪ B| = dlen + digest_len[r] − hits`. Similarity follows without any merge.

**Hardware picture: a content-addressable memory.** A CAM takes a value and returns every row
that holds it, in one step. Here, each digest value "lights up" the references that contain
it, and the hit counters add up the matches.

**Software reality.** There is no parallel hardware: the CAM is a sorted array searched by
binary search plus posting lists. Two tricks keep it fast:

- **The touched list.** `hits` has one counter per reference (tens of thousands), but a query
  only touches a few. Instead of clearing the whole array after each query, the code records
  which counters it touched and clears only those, like keeping a list of dirty cache lines
  instead of flushing the whole cache.
- **Selection, not sorting.** `select_best()` is a quickselect: it moves the best `n` to the
  front in linear average time, and only those `n` are sorted with `qsort`. Sorting tens of
  thousands of candidates to keep 256 would waste work.

If fewer than `n` references share any value, the rest of `out` is filled with untouched
references in index order, so the caller always gets exactly `n` candidates. The ordering
rule (more similar first, lower index first on ties) is exactly what a full sort gives, so the
index changes no result, only speed.

The cost of the index: on the v1 detailed test, loading went from 33 s to 43 s and peak memory
from 1.27 GB to 1.74 GB, while scanning went from 61 s to 25 s (README, "Speed on the v1
detailed test").

## 4.8 `scanner.c`: references and parallel scoring

This is the heart of Stage 1. It has three parts: reading files, building a reference set, and
scoring.

### Reading files: `collect()`

```c
static int collect(file_list *list, const char *path, int depth, const view_options *view)
```

- A **file**:
  - `package.json`: only at depth 0 or 1, through `add_manifest()`, and never in the
    normalised view.
  - In the normalised view: only JavaScript, through `add_normalised_file()`.
  - Otherwise: a file deeper than the given path is added only if it is JavaScript or
    `install_scripts.txt`; the path itself (depth 0) is added whatever its name, as
    `FILE_OTHER`.
- A **directory**: `list_dir()`, skip `node_modules`, and recurse into each entry with
  `depth + 1`. Child paths are joined with `/` on every platform.

The helpers:

- `add_file()`: split a file (fixed or CDC) and add it; with `-e 2` also add its payloads.
- `add_normalised_file()`: read, normalise (and collapse), split, add; with `-e 2` also add
  the normalised payloads.
- `add_manifest()`: read `package.json`, keep `install_scripts()`, add as
  `FILE_INSTALL_SCRIPT`.
- `add_payloads()`: one entry per payload, named `<path>#payload<n>`.
- `add_chunks()`: append to the `file_list`, which grows by doubling from 1,024 entries. A
  file with no chunks (an empty file) is freed and not added.

```c
typedef struct {
    char *path;
    chunk_list chunks;
    file_kind kind;
} loaded_file;
```

`kind` is `FILE_JS`, `FILE_INSTALL_SCRIPT` or `FILE_OTHER`; the report writes it as `js`,
`install_script` or `other`.

### Building a reference set: `load_references_ex()`

Chapter 3 listed the steps. Three of them deserve a closer look.

**One entry per distinct chunk.**

```c
typedef struct {
    const file_chunk *chunk;
    size_t file;
    size_t group;
    size_t extra_first;
    size_t extra_count;
    size_t csize;
} ref_chunk;
```

`drop_repeats()` computes a 64-bit FNV-1a hash of each chunk, sorts keys by (hash, length,
bytes, original index) with `qsort`, and walks runs of identical chunks. The first of each run
is kept. Every other group that held a copy is recorded in a shared `extra_groups` array, and
the kept chunk points at its slice with `extra_first` and `extra_count`. That keeps per-group
results exact (`-k`) even though each chunk is compressed once.

**C(x) on all threads.** `run_pass()` posts a pass to the pool. The pass body for caching is:

```c
static void *cache_worker(void *arg)
{
    struct scan_worker *w = arg;
    pass *p = w->work;
    for (;;) {
        size_t begin = atomic_fetch_add(&p->next, WORK_BLOCK);
        if (begin >= p->count || atomic_load(&p->failed))
            break;
        size_t end = begin + WORK_BLOCK < p->count ? begin + WORK_BLOCK : p->count;
        for (size_t i = begin; i < end; i++) {
            const file_chunk *c = p->refs[i].chunk;
            if (compressed_size(&w->comp, c->data, c->length, &p->refs[i].csize) != 0) {
                atomic_store(&p->failed, 1);
                break;
            }
        }
    }
    return NULL;
}
```

**Hardware picture: a shared work counter.** Picture a ticket dispenser at a counter: each
worker takes the next ticket number, serves that block of 64 customers, and comes back for
another ticket. Fast workers take more tickets.

**Software reality.** `atomic_fetch_add(&p->next, WORK_BLOCK)` is the dispenser. This is
**dynamic scheduling**: chunks have different sizes, so a static split would leave some
threads idle at the end. Each thread writes only the `csize` of the references it claimed, so
no two threads write the same memory. The `failed` flag lets every thread stop early if one
fails. The same pattern drives `digest_worker` and `slot_worker`.

**The exact hash table.** `exact_hash_build()` makes an open-addressing table with a
power-of-two capacity at least twice the number of references, keyed by each chunk's 64-bit
FNV-1a hash; `exact_hash_find()` probes linearly and confirms with length and `memcmp`. It is
built for the normalised and the benign sets. In v4 it matched 211 of the 480 malware variants
exactly in the normalised view (`experiments/v4/README.md`).

### Scoring one chunk against one reference set

Each thread has a `scan_worker`:

```c
struct scan_worker {
    compressor comp;
    pass *work;
    chunk_score best;
    double *group_best;
    lzjd_builder builder;
    lzjd_query query;
    size_t *subset;
};
```

Its own encoder, its own LZJD scratch, its own candidate list (`subset`) and its own best
result. Nothing in it is shared, so the scoring loop needs no locks.

The innermost loop is `score_range()`:

```c
for (size_t pos = begin; pos < end; pos++) {
    size_t i = p->subset ? p->subset[pos] : pos;
    const file_chunk *r = p->refs[i].chunk;
    size_t given;
    if (compressed_size_given(comp, r->data, r->length, p->target->data, p->target->length, &given) != 0)
        return -1;
    double d = ncd(p->refs[i].csize, p->target_csize, given);
    if (d < best->ncd || (d == best->ncd && i < best->ref))
        *best = (chunk_score){d, i};
    ...
}
```

Note the tie rule: on equal NCD the lower reference index wins. That makes the result
independent of which thread saw which candidate first.

### Two ways to use the threads

`score_chunks()` chooses between two strategies:

```c
if (count < set->nthreads) {
    for (size_t i = 0; i < count; i++)
        ... score_chunk(set, chunks[i], &out[i], row) ...
    return 0;
}
chunk_batch b = {...};
pool_run(set->pool, batch_worker, &b);
```

- **Many chunks (at least one per thread):** `batch_worker` lets each thread claim whole
  chunks with `atomic_fetch_add(&b->next, 1)` and score each one alone with `score_alone()`:
  exact-hash check, `C(y)`, LZJD candidates, then `score_range()` over all 256. Threads never
  wait for each other inside a chunk.
- **Few chunks (a small package):** each chunk is split across all threads by
  `score_chunk()`. Worker 0 picks the candidates; then `run_pass(set, &p, score_worker)` lets
  every thread claim 16 candidates at a time (`SCORE_BLOCK`) and keep its own best; finally the
  bests are merged with the same tie rule.

**Hardware picture.** The first strategy is like giving each core its own task; the second is
like spreading one big loop across all cores. The first has no synchronisation inside a task;
the second has a barrier per chunk but keeps all cores busy when there is only one task.

**Software reality.** Both give identical results, because both score the same candidates and
break ties the same way. That is what lets the scanner promise byte-identical reports for any
`-j` value. `SCORE_BLOCK` is small (16) because after the prefilter there are only 256
candidates per chunk: with 8 threads, blocks of 64 would leave half of them idle.

### Freeing

`free_references()` stops the pool first (so no thread can touch anything), frees each
worker's encoder and buffers, then the names, the index, the hash table, the reference array
and the files, and resets the struct to empty. Stopping threads before freeing what they use
is the one ordering rule that matters here.

## 4.9 `primitives.c`: behavioural keywords

```c
typedef struct {
    unsigned net, webhook, host, env, exec, encoding, sensitive, obfuscation, eval, decode;
} primitive_hits;
```

(In the header each field is on its own line.) `primitives_scan()` searches a chunk,
case-insensitively, for each needle in a static table and sets the category's flag. Examples
of needles per category:

| Category | Some needles |
|---|---|
| `net` | `http://`, `https://`, `fetch(`, `require('https`, `require("dns`, `nslookup` |
| `webhook` | `webhook`, `telegram`, `discord` |
| `host` | `hostname`, `userinfo`, `whoami`, `homedir` |
| `env` | `process.env`, `userdomain` |
| `exec` | `child_process`, `exec(`, `spawn(`, `powershell`, `curl `, `\| sh` |
| `encoding`, `decode` | `base64`, `atob(`, `buffer.from` |
| `sensitive` | `.ssh`, `.aws`, `.npmrc`, `wallet`, `mnemonic` |
| `obfuscation` | `_0x` |
| `eval` | `eval(`, `new function`, `function(` |

`primitives_flagged(hits, is_script)` applies the rule:

- install scripts: network **and** (host, environment, execution, encoding or sensitive path);
- JavaScript: network and (host or sensitive path), **or** webhook and execution, **or**
  network, environment and execution, **or** evaluation and decoding.

`main.c` takes the union of the hits over all JavaScript chunks and, separately, over all
install-script chunks of a package (`package_primitive_hits()`), then applies the rule to
each. `primitives_score()` counts the categories present; it is reported, not used to decide.

`contains_ci()` is a plain double loop, O(text × needle), run for each of the 68 needles.
That is fine: it runs once per chunk, and a compression call costs far more.

## 4.10 `report.c`: the JSON writer

`write_report(out, r)` prints a `package_report` as JSON with `fputs` and `fprintf`, no
library. Three details:

- **Valid UTF-8 always.** Chunk text is raw file bytes cut at fixed offsets, so a chunk can
  start or end in the middle of a multi-byte character, and malware may hold any bytes.
  `json_escape()` writes each well-formed UTF-8 sequence as is (checked by
  `utf8_sequence()`), escapes `"`, `\`, control characters and DEL, and writes any other byte
  as `\ufffd`, the Unicode replacement character.
- **Numbers.** `json_number()` prints four decimals, or `null` for a non-finite value (an
  infinity would make the JSON invalid).
- **Files.** `write_report_file()` opens the file in binary mode, writes, and reports an error
  from `fclose()` too, since buffered write errors often appear only then.

The report struct borrows everything: it holds pointers into the scanner's memory and is only
valid during the call.

## 4.11 `main.c`: the top level

### Helpers

- `last_component()` and `relative_to()` turn paths into the short names the report shows
  (the reference file relative to the reference directory, the target file relative to the
  package root).
- `package_id()` splits the folder name at its last `@` (not a leading one, so scoped names
  like `@scope__name@1.0.0` work) into package and version.
- `closest_groups()` picks the `k` groups with the lowest NCD for `-k`. It scans all groups
  once per pick, which is O(k × groups); with k at most 256 (`MAX_NEAR`) that is fast enough
  and needs no sort.
- `matched_packages()` builds the `matched_packages` list with a linear search per chunk and
  sorts it with `compare_matches()` (lowest NCD, then most chunks, then name).

### `chunk_flagged()`: the rule in one place

```c
static int chunk_flagged(double ncd, double limit, int has_benign, double benign, double margin)
{
    if (limit < 0.0 || ncd > limit)
        return 0;
    return !has_benign || ncd + margin < benign;
}
```

A negative limit means "no threshold given", so nothing is flagged. With benign references,
the chunk must also beat the closest benign chunk by the margin.

### `write_package()` and `scan_batch()`

Chapter 3 described their logic. Two coding details:

- All arrays a batch needs are allocated up front, with `n ? n : 1` so that `malloc(0)` never
  happens, and checked in one combined `if`. On any failure the function jumps to the report
  loop, which then marks every package of the batch as failed: a batch either works or fails
  cleanly.
- Scores are kept in flat arrays for the whole batch; each package gets pointer offsets
  (`scores + jobs[j].first`). No copying per package.

### `main()`

```c
for (size_t i = 0; i < opt.package_count; i += BATCH_PACKAGES) {
    size_t n = opt.package_count - i < BATCH_PACKAGES ? opt.package_count - i : BATCH_PACKAGES;
    failures += scan_batch(&views, &opt, opt.packages + i, n);
}
```

Load, loop over batches, free in reverse order, return 1 if anything failed.

## 4.12 How it was made fast, step by step

"How did you make it fast?" is a natural question for a systems engineer to be asked. The answer is
a sequence of measured changes, each checked to leave every score unchanged.

| Step | Change | Effect | Source |
|---|---|---|---|
| 1 | Cache `C(x)` of every reference once, and use `C(x) + C(y|x)` with a preset dictionary | One compression per pair instead of a joint compression | `src/compresser.h`, `src/scanner.c` |
| 2 | Score each distinct reference chunk once | v1: 69,249 chunks instead of 190,939, no score changed | `README.md`, `dataset_index.md` |
| 3 | LZJD prefilter, 256 candidates | v1: about 160× faster, every malicious package at its brute-force score | `experiments/v1/README.md` |
| 4 | 64 KiB dictionary instead of 1 MiB; thread pool started once | v1 test: 108 s → 94 s total | `README.md`, speed table |
| 5 | Inverted LZJD index | v1 test: scan 61 s → 25 s (2.7×), load 33 s → 43 s, peak memory 1.27 → 1.74 GB | `README.md`, speed table |
| 6 | Batches of 64 packages; whole chunks per thread when there are enough | No thread waits inside a chunk | `src/main.c`, `src/scanner.c` |
| 7 | Exact hash for normalised and benign sets | A byte-identical chunk scores 0 with no compression | `src/scanner.c` |
| 8 | `-q 64` for the benign prefilter in known mode | v6: 700 s → 469 s for the benchmark | `experiments/v6/README.md` |

Three lessons in this table:

- **Find the real bottleneck first.** In v1 the obvious cost was compression; but once the prefilter cut
  compressions to 256 per chunk, comparing the target digest with every reference digest became the
  bigger cost. The inverted index fixed that. Measure again after each fix.
- **Memory traffic matters as much as arithmetic.** The 1 MiB dictionary made each encoder reset a 2.3 MB
  hash table, so threads fought over memory bandwidth and scaling stopped at 4 threads. A dictionary sized
  to the real need (two chunks) removed the waste without changing any score.
- **Every speed-up was checked for identical output.** v2 compared every score of 7 settings between the
  old and new builds; the README speed table notes "every report identical to the earlier build". A faster
  scanner that changes results is a different scanner, and its results would need re-measuring.

The trade-offs were accepted on purpose: the index costs about 10 s of loading and more peak memory, which
pays off as soon as a run has more than a handful of packages.

## 4.13 How the code was checked

`docs/memory-safety.md` records the checks: AddressSanitizer and UndefinedBehaviorSanitizer,
ThreadSanitizer (0 data races at 4 and 8 threads), Valgrind memcheck (0 errors, 0 bytes
leaked), Helgrind and DRD, GCC `-fanalyzer`, cppcheck, extra warnings, and a byte-for-byte
comparison of reports between Linux at 1 and 4 threads and Windows at 8 threads.

Unit-test inputs live in `tests/<function>_test/`, one folder per C function, for example
`tests/split_buffer_cdc_test/` and `tests/lzjd_top_test/` (the project's `CLAUDE.md` sets this
rule).

## 4.14 `jslex.c`, `jsparse.c`, `ast_view.c`: the AST view

Added in v13, off by default (`-a`, chapter 5, section 5.13). Three files, one direction:

```
bytes → jslex.c → tokens → jsparse.c → tree → ast_view.c → stream
```

**Hardware picture: a decode pipeline.** The lexer is the fetch stage: it cuts bytes into tokens. The
parser is the decoder: it recognises which instruction the tokens form. The view writes out the
micro-operations, so two encodings of the same instruction look the same afterwards.

**Software reality.**

- **`js_lex_next()`** gives one token at a time. It never decides whether a `/` divides or starts a
  regular expression: the parser knows whether a value can stand there and calls `js_lex_regex()`.
  `normalise.c` has to guess this from the previous character.
- **`js_parse()`** is a recursive-descent parser. All nodes sit in one growing array and refer to
  each other by 32-bit index, not by pointer, so the array can move when it grows and the whole tree
  is freed with one `free()`. Node kinds have the names of ESTree, the format of the `acorn` parser,
  so the two can be compared directly.
- **Errors do not stop it.** Code it cannot read becomes a `JS_ERROR` node, the rest of that statement
  is skipped, and parsing goes on. Malware is often broken or cut off.
- **Depth is bounded.** Recursion uses the C stack, and a file of a million `(` would overflow it.
  Beyond `JS_MAX_DEPTH` (500) the code becomes an error node.
- **`ast_js()`** writes the tree without recursion: a chain such as `a + b + c + …` makes a tree as
  deep as the file is long, so the steps still to do are kept in an array of `task`s on the heap. The
  standard form is applied while writing, for example `push_if()` for everything that ends up as an
  `if`.

`outbuf.h` holds the growable buffer with the sticky error of section 4.4, now shared by both token
views.

**A lesson from the review.** The first version of `push_if()` checked again after every `!` it
removed whether the branches were empty. On normal code that is free; on a crafted 400 KB file it took
about 50 seconds. A scanner reads files written by attackers, so "slow on strange input" is a security bug.
The check now runs once, and a test times such inputs.

## 4.15 `clean*.c`, `jsscope.c`, `jsconst.c`: the de-obfuscator

Added in v14, off by default (`--clean`, chapter 5, section 5.14). It takes source text and returns
source text, so everything after it (the three views, chunking, NCD) works as before:

```
source → js_parse → js_names_find → constants → string tables → constants again → drops → clean_write → source
```

**Hardware picture: bypassing a level shifter.** Somebody put a scrambler chip between two blocks of a
board, with a ROM of permuted values. You do not power the board up to see what comes out. You read
the ROM, work out the permutation on paper, solder direct wires where the scrambler's outputs went, and
then lift the chip off, but only once nothing is connected to it any more.

**Software reality.**

| File | Does |
|---|---|
| `jsscope.c` | Finds the declaration every name belongs to (`js_names_find()`), so that a shadowed name is never mixed up with the outer one |
| `jsconst.c` | Constant strings, numbers and lists, and the arithmetic on them. Strings are UTF-16, as in JavaScript, and a join is stored as "left + right" until somebody reads it |
| `clean_value.c` | Walks the tree once and works out which expressions are constant: `'a'+'b'`, `String.fromCharCode(…)`, a variable that is assigned once |
| `clean_table.c` | The tool's string table: finds the array, the decoder and the functions wrapped around it, rotates until the checksum fits, decodes base64 and RC4 |
| `clean_object.c` | Lookup objects that hide operators and calls: `o.add(a, b)` becomes `a + b` |
| `clean_proof.c` | Checks that a function holds nothing but the tool's own code before it may be dropped |
| `clean_write.c` | Decides what is unused now, and writes the new text |
| `clean.c` | `clean_js()`: runs up to 3 passes and checks the result |

- **PackGuard never runs the code.** It recognises what the tool writes and does the same sums in C.
- **A checksum is the proof.** The tool rotates its table until a sum of `parseInt(…)` terms equals a
  constant. `clean_js()` tries the same rotations. When one fits, the table was read correctly; when none
  does, the file stays as it was and counts as unsolved. It is the CRC at the end of a packet: you do not
  guess whether the data arrived well.
- **Bytes that do not change are copied, not printed again.** Every tree node knows its exact first and
  last byte, so the writer copies the source and replaces only the ranges it understood.
- **Dropping code works like a garbage collector.** Mark everything the rest of the program can reach,
  then sweep the tool's own table, decoder and wrappers if nothing marked refers to them.
- **The result is parsed again.** If it does not parse, the original is used. This never replaces a
  test; it stops a fault here from hiding a file from the scanner.
- **Work is budgeted.** `clean_spend()` counts steps. A file built to be slow uses up its budget and is
  scanned unchanged.

**A lesson from the review.** The first version dropped the decoder and the rotation loop as soon as the
checksum fitted. A reviewer put `console.log('payload')` inside the rotation function, and it was gone from the
cleaned code. That is a gift to an attacker: write the malware between the tool's own lines and the scanner
throws it away before looking. The first repair, a list of allowed names, did not hold: the next round hid the
payload in a comment, in a variable's name, and in a string with a broken byte. A list of what is *allowed to
run* cannot prove what a program does. The rule that held is simpler: **nothing readable may be dropped**.
`clean_is_tool_text()` reads the raw bytes, and every word in them must be one the obfuscator writes itself.
What is left over goes to the end of the file as a list. In hardware terms: before you lift a chip off the
board, do not ask what it might do, check that every marking on it is the manufacturer's.

**A lesson from testing.** "Constant" is harder than it looks. `const a = 'x'` is constant, but
`var a = 'x'` read by a function that runs *before* that line is `undefined`; the parameter `p` of
`function f(p) { arguments[0] = 1; }` changes although nobody assigns it; and a name can be used inside
the text of an `eval`. Each of these was found by obfuscating small programs, cleaning them, running both
versions and comparing what they print, not by reading the code.

## Exercises

### 4.1 Fixed and content-defined chunks

Scan a 31,396-byte synthetic test file (from `tests/`, benign) with fixed windows and with
CDC, and print where each chunk starts:

```powershell
$lab = "docs\stage1-guide\lab"
$big = "tests\load_references_test\refs\groupC\big@1.0.0"
$r = build\packguard.exe -p 0 "$lab\refs" $big | Out-String | ConvertFrom-Json
"fixed: " + (($r.chunks | ForEach-Object { $_.start }) -join ", ")
$r = build\packguard.exe -p 0 -c 1 "$lab\refs" $big | Out-String | ConvertFrom-Json
"cdc:   " + (($r.chunks | ForEach-Object { $_.start }) -join ", ")
```

**What you should see:** fixed windows at `0, 4096, 8192, 12288, 16384, 20480, 24576`, as the
`chunk_count()` formula predicts. With CDC only `0, 16384`: this file is one line repeated
with small changes, the gear hash's low 13 bits never hit zero after the 2 KiB minimum, so
the cut falls at the 16 KiB maximum, and the 15,012 bytes left form the last chunk.

Now a file with more varied content:

```powershell
$lab = "docs\stage1-guide\lab"
$f = "tests\score_chunks_test\targets\target04@1.0.0\file1.js"
$r = build\packguard.exe -p 0 -c 1 "$lab\refs" $f | Out-String | ConvertFrom-Json
$r.chunks | ForEach-Object { "start {0,6}  length {1,6}" -f $_.start, $_.text.Length }
```

**What you should see:** three chunks starting at 0, 3006 and 17854. The first cut is a
natural one. The second chunk ends at 17,854 so that the last chunk keeps exactly 2,048 bytes
(`CDC_MIN_SIZE`): that is the "move the cut back" rule in `cdc_cut()`.

### 4.2 Threads

Score 12 synthetic test packages against 300 synthetic references, with brute force, at 1, 2
and 8 threads (use your own processor count for the last one):

```powershell
$out = Join-Path $env:TEMP "pg-reports"
New-Item -ItemType Directory -Force $out | Out-Null
$targets = (Get-ChildItem tests\score_chunks_test\targets -Directory).FullName
foreach ($j in 1, 2, 8) {
  $t = Measure-Command { build\packguard.exe -p 0 -j $j -d $out tests\score_chunks_test\refs @targets 2>$null }
  "-j {0}: {1:N2} s" -f $j, $t.TotalSeconds
}
```

**What you should see:** the time drops as threads are added (on the machine used to write
this guide: about 16 s, 9 s and 3 s). The reports are the same every time; check by keeping
two output folders and comparing them with `Compare-Object (Get-FileHash ...)` if you like.

### 4.3 The prefilter

Same packages, 8 threads, with the default prefilter (256 candidates out of 300 references)
and with only 16 candidates:

```powershell
$out = Join-Path $env:TEMP "pg-reports"
$targets = (Get-ChildItem tests\score_chunks_test\targets -Directory).FullName
foreach ($p in 256, 16) {
  $t = Measure-Command { build\packguard.exe -p $p -j 8 -d $out tests\score_chunks_test\refs @targets 2>$null }
  "-p {0}: {1:N2} s" -f $p, $t.TotalSeconds
}
```

**What you should see:** with 256 of 300 candidates almost no time is saved, while 16
candidates is about ten times faster. On the real reference sets, with tens of thousands of
chunks, 256 candidates is the large saving (160 times in v1). Ask yourself which scores could
change with `-p 16`, and why the v1 experiment found that only benign scores moved.
