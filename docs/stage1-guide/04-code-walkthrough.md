# 4. Code walkthrough: `src/` file by file

This chapter opens every source file of Stage 1. Keep the file open next to the guide. For
each file: what it is for, its data structures, its key functions, how it uses threads and
memory, and a short excerpt. The order goes from the bottom of the stack (platform, chunks,
compression) to the top (scanner, report, `main`), so each file only uses things you have
already seen. Sections 4.1 to 4.13 cover the core scanner. Sections 4.14 to 4.27 cover the parts
added on top of it, in the order they can be read on their own.

| File | Purpose |
|---|---|
| `platform.c` | Threads, the thread pool, the clock, directory listing, the line reader, replacing a file safely; one version for Win32, one for POSIX |
| `keyed_hash.c` | Hashes with a key that is random in every run, for tables whose entries come from a package (section 4.27) |
| `chunker.c` | Read a file into one buffer; describe it as fixed or content-defined chunks |
| `compresser.c` | Raw LZMA2 compressed sizes through liblzma: `C(x)` and `C(y|x)` |
| `normalise.c` | The normalised JavaScript view, payload decoding, repeat collapsing |
| `jslex.c`, `jsparse.c`, `ast_view.c` | The AST view: tokens, syntax tree, standard form (section 4.14) |
| `clean*.c`, `jsscope.c`, `jsconst.c` | The de-obfuscator: names, constants, string tables, lookup objects (section 4.15) |
| `boilerplate.c` | Recognise compiled module stubs |
| `manifest.c` | Extract install scripts from `package.json` with a small JSON parser |
| `prefilter.c` | LZJD digests, similarity and the inverted index |
| `scanner.c` | Reference sets, file collection, parallel NCD scoring |
| `primitives.c` | Keyword rules for behavioural primitives (new mode and the install-script rule) |
| `report.c` | The JSON report |
| `main.c` | Command line, batching, the per-package decision |
| `decide.c` | The arithmetic of a verdict, shared by scan and calibrate (section 4.16) |
| `calibrate.c` | Choose the decision rule from the references alone (section 4.17) |
| `count_model.c`, `model_file.c` | The count models, and the file `packguard.model` with their tables (section 4.18) |
| `grammar.c` | Code shapes: rules and a second set of tables from the same file (section 4.19) |
| `shape_text.c` | Writes a code shape as text a person can read (section 4.20) |
| `archive.c`, `zip.c`, `tgz.c`, `inflate.c` | Read zips and `.tgz` packages in memory (section 4.21) |
| `jobs.c`, `message.c` | The `--jobs` protocol, error messages and progress (section 4.22) |
| `commands.c`, `jsloads.c`, `trace.c` | Follow what install scripts start (section 4.23) |
| `platform_names.c`, `platform_names_data.c`, `word_points.c` | Names that stay visible, and points for telling words (section 4.24) |
| `light.c`, `light_build.c`, `side_file.c`, `package_text.c` | Light mode: judging with two model files, making them (section 4.25) |
| `behaviour.c`, `facts.c` | Behaviour maps and facts about a package (section 4.26) |
| `rules.c`, `pattern.c`, `rule_tool.c` | Written rules (section 4.27) |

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
- **One main thread and a few helpers.** Everything is done by the main thread except two things:
  the pool threads compress and compare (sections 4.1 and 4.8), and with `--jobs` one extra thread
  reads lines from standard input (section 4.22).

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

Note that **each `reference_set` has its own pool** (`load_references_from()` calls
`pool_create()`). In known mode with benign references there are four sets, so four pools of
`-j` threads each, and six with the AST view. Only one pool works at a time; the others sleep on
their condition variable and cost no CPU.

### The line reader

`line_reader_start()`, `line_reader_take()` and `line_reader_free()` are for `--jobs`. A thread of
their own reads standard input line by line into a queue, so that paths can arrive while the scanner
is busy. `line_reader_take()` blocks until at least one line is there and then hands out what is
waiting, up to the number asked for. A mutex and a condition variable guard the queue. A line longer
than 65,536 bytes (`LONGEST_LINE`) is cut, and a zero byte in it is turned into a line break, so that
a broken line never names another file by accident.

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

This struct lives in `src/outbuf.h`, because the AST view and the archive reader use it too.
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

The kept words are in `is_kept_name()`: the JavaScript keywords (`function`, `return`, `if`,
`new`, `typeof`, `async`, `this` and so on, with `true`, `false`, `null` and `undefined`) plus a few
names that matter for behaviour: `require`, `module`, `exports`, `process`, `console`, `Buffer`,
`global`, `window`, `document`. The AST view uses the same function. Keeping
`require` and `process` means `require("child_process")` still says "require" even after the
string becomes `S`.

With `--fixed-names 1` more stays visible: names that Node or the browser fixes, such as `hostname`, and
what kind of text some strings hold. `normalise_js_ex()` and section 4.24 explain that.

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

`decode_payload()` tries base64 first, then hex, and accepts the result only when it is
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

- **Inline**, in the token stream (`-e 1` and `-e 2`): if the whole file, with leading and
  trailing whitespace taken off, is one payload, it is decoded and normalised instead of the file; and every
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
only on raw malware references (`load_references_from()` with `drop_boilerplate`), and v3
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
- **Any depth of nesting is read.** `skip_value()` does not call itself: it keeps the open
  brackets as a list of bytes, so a hostile file of a million `[` costs a megabyte of memory
  and no stack. Until v21 the reader gave up at 512 levels, which was a hole: npm reads such a
  file and runs its scripts, while the scanner saw none.

`parse_object()`, `skip_value()`, `parse_string()` and `parse_number()` all move a `cursor`
(`p`, `end`, and an `oom` flag). Values that do not matter are skipped with `skip_value()`,
which still validates them.

Only the root `package.json` is read: `collect_one()` in `scanner.c` skips any deeper one, since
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

### Reading files: `collect()` and `collect_archive()`

```c
static int collect(file_list *list, const char *path, int depth, const view_options *view)
```

`collect()` walks the file system, and `collect_archive()` walks the list of an archive (section
4.21) in the same order. Both hand each file to `collect_one()`:

- `package.json`: only at depth 0 or 1, through `add_manifest()`, and only in the raw view.
- With cleaning on (`--clean`), JavaScript goes through `add_cleaned_file()`.
- In the normalised and AST views: only JavaScript, through `add_normalised_file()`.
- Otherwise: a file deeper than the given path is added only if it is JavaScript or
  `install_scripts.txt`; the path itself (depth 0) is added whatever its name, as
  `FILE_OTHER`.

For a **directory**, `collect()` calls `list_dir()`, skips `node_modules`, and recurses into each
entry with `depth + 1`. Child paths are joined with `/` on every platform.
`is_scanned_name()` answers the same question for a name inside an archive, so that a package file
only keeps the bytes of files some view will read. `is_bundled_name()` picks out the JavaScript
inside bundled `node_modules` folders, which is counted and announced, not judged.

The helpers that add to the list:

- `add_file()`: split a file (fixed or CDC) and add it; with `-e 2` also add its payloads.
- `add_normalised_file()`: read, turn into the view's token stream (and collapse), split, add; with
  `-e 2` also add the payloads' token streams.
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
    size_t disk_size;
    size_t origin;
} loaded_file;
```

`kind` is `FILE_JS`, `FILE_INSTALL_SCRIPT` or `FILE_OTHER`; the report writes it as `js`,
`install_script` or `other`. `disk_size` is the size before any cleaning, and `origin` is the index
of the file an extra file (cleaned text, payload of cleaned text) was made from. Calibrate's
fingerprint of the references uses both.

### Building a reference set: `load_references_from()`

Chapter 3 listed the steps. Three of them deserve a closer look.

**One entry per distinct chunk.**

```c
typedef struct {
    const file_chunk *chunk;
    size_t file;
    ref_holder holder;
    size_t extra_first;
    size_t extra_count;
    size_t csize;
} ref_chunk;
```

A `ref_holder` is a pair: a group number and a package-name number. `drop_repeats()` computes a
64-bit FNV-1a hash of each chunk, sorts keys by (hash, length, bytes, original index) with `qsort`,
and walks runs of identical chunks. The first of each run is kept. Every other holder of a copy is
recorded in a shared `extra_holders` array, and the kept chunk points at its slice with
`extra_first` and `extra_count`. That keeps per-group results exact (`-k`), and lets calibrate hide a
package without losing a chunk that another package also holds, even though each chunk is
compressed once.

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
        if (w == p->reporter)
            report_progress(p->step, begin, p->count);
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
fails. The same pattern drives `digest_worker` and `slot_worker`. One worker, the `reporter`, also
passes the progress on for `--jobs`.

**The exact hash table.** `exact_hash_build()` makes an open-addressing table with a
power-of-two capacity at least twice the number of references, keyed by each chunk's 64-bit
FNV-1a hash; `exact_hash_find()` probes linearly and confirms with length and `memcmp`. It is
built for the token views (normalised and AST) and the benign sets. In v4 it matched 211 of the 480
malware variants exactly in the normalised view (`experiments/v4/README.md`).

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
    const ref_chunk *ref = &p->refs[i];
    const file_chunk *r = ref->chunk;
    size_t given;
    if (!is_visible(ref, p->extra_holders, p->hidden))
        continue;
    if (compressed_size_given(comp, r->data, r->length, p->target->data, p->target->length, &given) != 0)
        return -1;
    double d = ncd(ref->csize, p->target_csize, given);
    if (d < best->ncd || (d == best->ncd && i < best->ref))
        *best = (chunk_score){d, i};
```

Note the tie rule: on equal NCD the lower reference index wins. That makes the result
independent of which thread saw which candidate first. `is_visible()` is for calibrate, which hides
the package it is testing (section 4.17); a normal scan hides nothing.

### Two ways to use the threads

`score_chunks()` is `score_chunks_without()` with nothing hidden, and that function chooses between
two strategies:

```c
if (count < set->nthreads) {
    for (size_t i = 0; i < count; i++) {
        double t0 = now_seconds();
        double *row = group_best ? group_best + i * set->group_count : NULL;
        if (score_split(set, chunks[i], hidden ? hidden[i] : hide_nothing, &out[i], row) != 0)
            return -1;
```

and otherwise `pool_run(set->pool, batch_worker, &b)`.

- **Many chunks (at least one per thread):** `batch_worker` lets each thread claim whole
  chunks with `atomic_fetch_add(&b->next, 1)` and score each one alone with `score_alone()`:
  exact-hash check, `C(y)`, LZJD candidates, then `score_range()` over all 256. Threads never
  wait for each other inside a chunk.
- **Few chunks (a small package):** each chunk is split across all threads by
  `score_split()`. Worker 0 picks the candidates; then `run_pass(set, &p, score_worker)` lets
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
each. In `--mode new` both are read. In known mode (`--script-rule 1`, on by default, chapter 5,
section 5.15) only the install scripts are read, and the report's primitive fields cover only them.
`primitives_score()` counts the categories present; it is reported, not used to decide.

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
- **Numbers.** `put_number()` prints four decimals, or `null` for a non-finite value (an
  infinity would make the JSON invalid).
- **Files.** `write_report_file()` opens the file in binary mode, writes, and reports an error
  from `fclose()` too, since buffered write errors often appear only then.
- **One line or many.** `write_report_line()` writes the same report without line breaks, for
  `--jobs`. A small `report_out` struct carries the file and a `one_line` flag, and `put()` drops
  the newlines and indentation from the fixed layout text. Package text is never passed through
  `put()`, so a line break inside a file name or a chunk stays escaped as `\n`.

The report struct borrows everything: it holds pointers into the scanner's memory and is only
valid during the call.

## 4.11 `main.c`: the top level

### Helpers

- `last_component()` and `relative_to()` turn paths into the short names the report shows
  (the reference file relative to the reference directory, the target file relative to the
  package root).
- `package_id()` splits the folder name at its last `@` (not a leading one, so scoped names
  like `@scope__name@1.0.0` work) into package and version.
- `closest_groups()` picks the `k` groups with the lowest NCD for `-k` or for a rule that reads
  several, using `nearest_groups()` from `decide.c`. It scans all groups once per pick, which is
  O(k × groups); with k at most 256 (`MAX_NEAR`) that is fast enough and needs no sort.
- `judged_distance()` returns the number a chunk is judged by: its closest NCD for rule R1,
  otherwise what `rule_distance()` makes of the nearest groups.
- `matched_packages()` builds the `matched_packages` list with a linear search per chunk and
  sorts it with `compare_matches()` (lowest NCD, then most chunks, then name).

### The rule for one chunk

`chunk_flagged()` sits in `decide.c` (section 4.16), so that `scan` and `calibrate` use the very same
test:

```c
int chunk_flagged(double distance, double limit, int has_benign, double benign, double margin)
{
    if (limit < 0.0 || distance > limit)
        return 0;
    return !has_benign || distance + margin < benign;
}
```

A negative limit means "no threshold given", so nothing is flagged. With benign references,
the chunk must also beat the closest benign chunk by the margin.

### `load_package()`, `scan_batch()` and `write_package()`

Chapter 3 described their logic. Coding details:

- Three small structs keep a batch in order. A `scan_view` is one view with its reading options and
  its malware and benign sets. A `package_job` is one package: its files per view, where its chunks
  start in the batch, its time, and any problem. A `view_scores` is one view's flat arrays for the
  whole batch.
- A package that cannot be read only fails itself (`loaded` stays 0, and `problem` keeps the message
  for `--jobs`). If scoring itself fails, every package of the batch is marked as failed. The
  function has one `report:` label that does this and one place that frees.
- Scores are kept in flat arrays for the whole batch; each package gets pointer offsets
  (`scored[v].scores + job->first[v]`). No copying per package.
- `judge_view()` applies the same test to the chunks of a token view (normalised or AST).

### Install scripts: `follow_scripts()` and `score_commands()`

Both are called by `load_package()`, on the main thread.

- **`follow_scripts()`** runs with `--trace 1` or `--script-model 1`, right after the raw view is read.
  It glues the package's install-script files into one text and hands it to `trace_install()` (section
  4.23). Without `--trace 1`, or for a lone file, no package source is given, so nothing is followed and
  only the command text is filled. Each view then adds the started files that have other names
  (`collect_started()`).
- **`score_commands()`** runs with `--script-model 1`. It scores the commands of the install scripts and
  the commands found behind them, each on their own, and keeps the best window in `job->commands`
  (section 4.18).

`write_package()` adds the keywords of the commands that were found to those of the install scripts.
With the model on, the keyword verdict on commands no longer flags; the report keeps it as `keywords`, and
`primitive_flagged` goes on saying what the keyword rule thinks, vote or no vote.
Whether the keyword verdict on a started JavaScript file flags the package is one constant,
`STARTED_RULE_VOTES`. It is 0, because that rule failed its test; the report says so as `votes`
(chapter 5, section 5.20).

### `main()`

```c
for (size_t i = 0; i < opt.package_count; i += BATCH_PACKAGES) {
    size_t n = opt.package_count - i < BATCH_PACKAGES ? opt.package_count - i : BATCH_PACKAGES;
    failures += scan_batch(views, &opt, opt.packages + i, n);
}
```

Before the loop: read the calibration file, open the count models, load every view's references, check
the calibration against them (`check_calibration()` warns when the references or limits differ), close
the zips. With `--jobs`, `run_jobs()` replaces the loop. After it: free in reverse order, and return 1
if anything failed.

**The design decision to defend:** one decision function per view and one test per chunk, so that
every report can show exactly why each chunk did or did not count.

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

The sanitizers were run again after each large addition: the thread pool and index, calibrate, the
AST view, the de-obfuscator, the archive readers with `--jobs`, and the grammar. Hostile inputs were
part of those runs: tens of thousands of mutated JavaScript files, damaged archives and damaged count
tables. **Say this honestly if asked:** Valgrind was last run in October 2026, after the v3 changes.
It has not seen calibrate, the parser, the de-obfuscator, the archive readers or the count models
(`docs/memory-safety.md`).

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

`outbuf.h` holds the growable buffer with the sticky error of section 4.4, shared by both token
views and the archive reader.

The count model (section 4.18) reads the same stream that `ast_js()` writes, even when the AST view
itself is off.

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

## 4.16 `decide.c`: the arithmetic of a verdict

### The problem it solves

`scan` judges chunks. `calibrate` predicts how a scan would judge them. If each had its own copy of
the arithmetic, one could be changed without the other, and the prediction would quietly stop meaning
anything. `decide.c` holds that arithmetic once.

### What is in it

All of it is **pure functions**: numbers in, a number out. No memory is allocated, no file is read, no
thread is involved.

| Name | Does |
|---|---|
| `decision_rules` | the seven rules: R1, R2, R3, R5, M2, M3, M5 |
| `find_rule()` | looks a rule up by name |
| `rule_distance()` | the number a rule judges a chunk by |
| `chunk_flagged()` | threshold and benign margin (section 4.11) |
| `nearest_groups()` | the k groups with the lowest distance, closest first |
| `choose_rule()`, `choose_ast_threshold()` | what calibrate picks from its counts |
| `ast_candidate()` | the AST thresholds calibrate tries: 0.10 to 0.65 in steps of 0.05 |
| `wilson_interval()` | the 95% interval of a rate |

A rule is three fields: its name, how many groups it reads (`k`), and whether it averages them
(`mean`). The whole of `rule_distance()`:

```c
if (near_count < rule->k)
    return DBL_MAX;
if (!rule->mean)
    return near[rule->k - 1];
double sum = 0.0;
for (size_t i = 0; i < rule->k; i++)
    sum += near[i];
return sum / (double)rule->k;
```

R3 returns the third-closest distance, M3 the average of the closest three. With fewer than `k`
groups there is no evidence, and `DBL_MAX` is above every threshold.

The callers own the arrays. `rule_counts`, `ast_counts` and `verdict_limits` are small structs passed
in and out.

**The decision worth defending:** the verdict arithmetic is separated from the reading of files, so the
tool that measures and the tool that scans cannot drift apart, and each function can be tested with
made-up numbers.

## 4.17 `calibrate.c`: choosing the rule from the references

### The problem it solves

How many close reference groups should a chunk need before it counts? Picking the answer by looking
at test results would be cheating. `calibrate.c` picks it from the references alone (chapter 5,
section 5.18).

### Leave-one-out, without reloading

The idea: take a reference package, pretend it was never loaded, scan it, and see what the scanner
says. Loading the references again for each of thousands of packages would take far too long. So the
scanner **hides** instead: `score_chunks_without()` takes, for every chunk, a `ref_holder` saying
which package name or group must not be seen. A reference chunk that another, visible package also
holds stays visible.

**Hardware picture:** testing a redundant system by masking one unit. You do not rebuild the board
without the unit; you set its disable bit and watch what the rest reports.

**Software reality.** The disable bit is the `hidden` value, checked by `is_visible()` for every
candidate. The prefilter also picks its 256 candidates among the visible references only.

### The steps

1. `load_side()` loads the malware and the benign references in every view measured, and `map_packages()`
   notes which files belong to which package.
2. `draw_sample()` draws 2,000 packages from each side with a partial Fisher-Yates shuffle. The random
   numbers come from `next_random()`, a splitmix64 generator with a fixed seed (1), so a second run
   draws the same packages.
3. `scan_sample()` takes 64 packages at a time and scores their chunks in slices of 256. For each chunk
   it keeps the distances to the 5 nearest groups (`judged_chunk`).
4. `judge_package()` applies all seven rules to those same five numbers. One scan answers for every
   rule.
5. `choose_rule()` takes, among the rules that lose at most 1 point of recall against R1, the one with
   the fewest false alarms.
6. `write_calibration()` writes `calibration.json`, with each rate, its interval and a **fingerprint**
   of each reference set.

The fingerprint (`fingerprint_references()`) is the number of files and a 64-bit FNV-1a hash over their
paths and sizes. A later `scan -C` compares it, and warns when the references changed. It does not
read the contents, so an edit that keeps a file's size goes unnoticed.

`read_calibration()` reads the file back. It is not a general JSON parser: it looks up the keys in the
order `calibrate()` writes them, and refuses a file it cannot understand.

### Memory and threads

`calibrate()` owns everything: two `reference_side`s (one `reference_set` per view each), the samples,
the per-group rows, one `package_row` per sampled package and the optional CSV (`--packages`). A
`view_batch` only borrows chunks from the sets. It is freed when a sample is done (`free_batch()`), the
sides at the end (`free_side()`). The work runs on the main thread and, for the scoring, on the pools of
the reference sets.

**The decision worth defending:** the choice is made by a rule written down before the numbers exist,
on data that is not the test set, and "change nothing" (R1) is always a possible answer.

## 4.18 `count_model.c` and `packguard.model`: the count model

### The problem it solves

NCD only recognises code that is close to some reference. The count model asks a different question:
does this code follow the **habits** of malware or of harmless code? It keeps statistics, not samples.
Chapter 5, section 5.16, explains the idea and what it measured; here is how the code does it.

### The tables are a file next to the program

Until v20 the tables were generated C source and part of the program. Since v21 they are in one file, `packguard.model`, which the build copies next to `packguard.exe` and which `model_file_read()` loads at the
start. The numbers in it did not change. So counts can be made anew without building the program again, which is what light mode needs (section 4.25). For each model the file holds a list of 141 token words and one
big array of numbers. A `count_model_data` struct ties them to the settings:

| Field | Shipped value |
|---|---|
| `word_count` | 141 |
| `runs` | 119,149 counted runs of 1 to 4 tokens |
| `table_bytes` | 408,301 |
| `order` | 3 (tokens of context) |
| `window` | 1024 |
| `threshold` | 0.1852 |

A **run** is a short sequence of tokens. Each token is one byte (its number plus 1), so a run of up
to four is one 64-bit number, the last token in the lowest byte. For every run the table stores how
often the malware code held it and how often the benign code did.

To save space the runs are sorted by their number, and each entry stores only the **distance** to
the run before it, then the two counts. All three are written as variable-length numbers: 7 bits per
byte, with the high bit set when more follows. `read_number()` decodes one:

```c
for (unsigned shift = 0; shift < 64 && *at < data->table_bytes; shift += 7, (*at)++) {
    uint64_t byte = data->table[*at / 8] >> (*at % 8 * 8) & 0xff;
    *out |= (byte & 0x7f) << shift;
    if (byte < 0x80) {
        (*at)++;
        return 0;
    }
}
return -1;
```

**Hardware picture:** delta encoding on a bus. Instead of sending a full address for every word of a
burst, send the step from the last one; small steps need few bits.

**Software reality.** The saving costs one thing: the table can only be read from the start, entry by
entry. That is fine, because it is read exactly once, into a hash table.

### Unpacking once

`count_model_open()` allocates a hash table of `run_node`s with a capacity of the first power of two
at least twice the number of runs, and `unpack()` fills it. A node holds its two counts and, about
what followed it: how many times anything followed (`followed`) and how many different tokens
(`distinct`). Because a run's context (the run without its last token) is shorter, its number is
smaller and it was already read; if it is missing, the table is damaged and the function fails.
`find_run()` mixes the bits of the number (the SplitMix64 finaliser) and probes linearly.

### The probability of a token

```c
for (int side = 0; side < 2; side++) {
    seen[side] = seen[side] && before->followed[side] > 0;
    if (!seen[side])
        continue;
    double escape = before->distinct[side];
    p[side] = (whole->count[side] + escape * p[side]) / (before->followed[side] + escape);
}
```

This is the loop body of `count_model_probability()`. It starts from a uniform guess, 1 in 141, then
takes context lengths 0, 1, 2, 3 in turn. Each step mixes the counts at that length with the estimate
from the shorter one. `escape`, the number of different tokens seen after this context, is the weight
left for "something else": **PPM with escape method C**. A context that was never seen ends the loop.
Side 0 is malware and side 1 benign; both run in the same pass.

**Hardware picture:** a cache hierarchy read from the outside in. The widest, least specific level
always has an answer; each more specific level refines it when it holds the line.

**Software reality.** A real cache returns the value from one level. Here every level that knows the
context contributes, weighted by how much it has seen.

### The window

`read_symbols()` turns the token stream into numbers, with a binary search of each word
(`find_word()`). `count_model_score()` then computes for each token its **gain**,
`log2(p_malware / p_benign)`, and keeps the sum over the last 1,024 tokens:

```c
sum += gain;
if (token >= window)
    sum -= bits[token % window];
bits[token % window] = gain;
double score = sum / (double)window;
```

A ring buffer of 1,024 gains: add the new one, subtract the one that falls out. The work per token is
constant, whatever the window length. A file shorter than the window is still divided by 1,024, so
little code needs strong evidence. The best window over all files is kept in a `count_window`.

### Where it sits, memory and threads

`main()` opens the model once, before the references load, and `count_model_free()` releases it at the
end. `score_javascript()` in `main.c` calls it while a package is loaded, so it runs on the **main
thread**. It reads each JavaScript file as `ast_js()` writes it, with encoded strings decoded in place
and repeated blocks dropped, which is how the counted code was read. `count_model_score()` allocates
the symbol array and the ring buffer and frees both before returning.

**The decision worth defending:** there is no training in the machine-learning sense, no weights and
no floating-point parameters that nobody can check. The tables are plain counts in one small file,
and the same input always gives the same score. Be just as clear about the
limit: on the test sets it added no catch, and it flags harmless code that went through
`javascript-obfuscator` (chapter 5, section 5.16; `experiments/v17/README.md`).

### The second pair of tables: visible names

A table only fits the text it was counted from. When v20 left names visible (section 4.24), the text changed, so the packages were
counted again. The second pair is in the same file, with the same struct.

| Field | v17, hidden names | v20, visible names (known mode) |
|---|---|---|
| Tokens it knows | 141 | 873 |
| `runs` | 119,149 | 211,681 |
| `table_bytes` | 408,301 | 854,579 |
| `order` | 3 | 3 |
| `window` | 1024 | 256 |
| `threshold` | 0.1852 | 0.6866 |

- **873 tokens do not fit in a byte.** `count_model_open()` gives each token 16 bits, and four of them (three of context and the token
  itself) fill the 64-bit number exactly. So order 3 is the limit here, and the function refuses more.
- **The two scores cannot be compared.** 0.5 in one model is not 0.5 in the other: the shorter window alone makes scores larger. Compare a
  score only with the `count_threshold` next to it.
- **The scanner never mixes them.** `main()` opens the tables that fit `--fixed-names`, and `count_model_has_fixed_names()` tells
  `score_javascript()` which text to feed. The grammar rules exist only for the old text, so `--grammar 1` brings the old tables back.

**Hardware picture:** firmware calibrated for one sensor. Swap the sensor and you calibrate again; the old constants would still give a
number, just not a meaningful one.

### Models that read bytes

The same code runs a second kind of model, for install commands (`--script-model`;
chapter 5, section 5.21). Its tables were made by `experiments/v19/src/write_script_model.c` and are in
`packguard.model` too. Only the symbols differ:

- **`words` is `NULL`.** There is no word list and no tokenizer: each byte of the text is one symbol.
- **129 symbols** (`COUNT_MODEL_BYTES`). `count_model_byte()` gives every ASCII byte its own number, and
  all bytes from 128 up share the last one.
- **`read_symbols()`** takes the short path: one loop over the bytes, no `find_word()`, no grammar.
  `count_model_open()` refuses a model of bytes that has grammar rules.

**Hardware picture:** an 8-bit character bus with one extra line for "not ASCII". **Software reality.**
The tables, `unpack()`, the mixing of contexts and the ring buffer are those above. A "token" in
`count_model_score()` is now one character, so the window and the score count characters.

`score_commands()` in `main.c` calls it twice per package: on the commands of the install scripts
(the first `own_len` bytes of `install_trace.commands`) and on those found behind them. The better
window wins, and the report prints its text, so you can see which characters were judged.

## 4.19 `grammar.c`: code shapes

### The problem it solves

Three tokens of context are very little code. `grammar.c` joins tokens that often stand together into
one **symbol**, so that the model reads larger pieces and can name them (chapter 5, section 5.17). It
is off by default (`--grammar 0`).

### The data

`packguard.model` holds another model for this: the same 141 words, 256 rules, 45,845
runs in 148,164 bytes, 1 symbol of context, windows of 1,024 tokens, threshold 0.1208. A rule is two
symbols:

```c
typedef struct {
    uint16_t left;
    uint16_t right;
} grammar_rule;
```

Rule number `k` creates symbol `141 + k`, and may only join symbols that exist before it, so a rule can
contain earlier rules. Symbols no longer fit in one byte, so a run in this model uses two bytes per
symbol.

`grammar_open()` checks the rules (none may use itself or a later one, no pair twice), works out how
many tokens each stands for, and builds a small hash table from a pair to its rule number (`pair_slot`).

### Joining a file

`grammar_join()` must give the same result as applying rule 0 to the whole file, then rule 1, and so
on. Doing that literally would cost 256 passes. Instead:

1. Keep the symbols as a doubly linked list (`neighbours`).
2. For every neighbour pair that some rule joins, put an entry in a **binary heap**, keyed by the rule
   number first and the position second.
3. Pop the smallest entry. If the pair is still there, join it, and add the two new pairs around the
   new symbol.

```c
symbols[at] = (uint16_t)(g->words + (size_t)(item >> 48));
near[at].after = near[next].after;
if (near[next].after != NOWHERE)
    near[near[next].after].before = at;
near[next].after = NOWHERE;
note_place(g, symbols, near, near[at].before, &heap);
note_place(g, symbols, near, at, &heap);
```

The key is `rule << 48 | position`, so "lowest rule first, then leftmost" is one integer comparison.
An entry that went stale because a neighbour was already joined is checked and skipped. The heap needs
at most 3 entries per symbol, so it is allocated once. The work grows with the length of the file, not
with the number of rules.

**Hardware picture:** a priority encoder. Many requests are pending; the one with the highest priority
(here the lowest rule number) is always served first, and serving it can raise new requests.

**Software reality.** A hardware priority encoder answers in one step. The heap needs a number of steps
that grows with the logarithm of the pending entries, which is still far cheaper than 256 passes.

`grammar_expand()` goes the other way: it unfolds a symbol into its words by following `left` and
`right`, at most as far as the room allows. `grammar_tokens()` says how many tokens a symbol stands for,
which the score needs: the bits of a symbol are spread evenly over its tokens, so windows are still
measured in tokens.

### Shapes, memory and threads

When a window of this model scores above the threshold, `find_shapes()` adds up the bits of each symbol
in it and keeps the 5 heaviest (`count_shape`, `COUNT_MODEL_SHAPES`). They explain the score and have no
vote. `grammar_free()` releases the grammar as part of `count_model_free()`; the rules themselves are
constant data of the program. Everything runs on the main thread.

**The decision worth defending:** the test and its pass rule were written before the first run. Rules
caught 37 of the 278 deciding packages and tokens 16, but the 95% interval of the difference reached
from −8 to +39, so the option stayed off (`experiments/v18/README.md`).

## 4.20 `shape_text.c`: a shape as readable code

### The problem it solves

A rule's symbols are token words in the order the AST view writes them: a form where the operator comes
first. `( . I I )` is hard to read; `I.I()` is not. `shape_text()` writes the tokens back as something
close to JavaScript.

### How

It is a small recursive **prefix-to-infix** printer. A table, one `word_shape` per word, says how the
word is spelt, what kind of construct it starts (binary operator, call, `if`, `try`, and so on) and how
tightly it binds, which decides where brackets go. A `shape_writer` walks the tokens; `operand()`
writes the next one and whatever belongs to it.

A shape often starts or ends in the middle of a construct, because a rule joins neighbours, not whole
statements. Missing parts are written as `…`.

### Limits and memory

- The text goes into a **fixed buffer** inside the writer, at most 120 bytes (`TEXT_MAX`) plus the
  ellipsis, and nesting stops at 48 (`DEPTH_MAX`). The function returns one `malloc`'d copy, which
  `write_package()` frees at its `done:` label.
- It runs on the main thread, only for flagged packages of the grammar model.

**The decision worth defending:** the text is built from the model's own words only, never from the
package's bytes. A report can show what kind of code weighed most without repeating anything the
attacker wrote.

## 4.21 `archive.c`, `zip.c`, `tgz.c`, `inflate.c`: reading archives in memory

### The problem they solve

The datasets are encrypted zips, and unpacked malware must not lie on the disk, where antivirus
removes it and a careless double click runs it. npm packages arrive as `.tgz` files. These four files
read both without unpacking anything to disk, and without a third-party library.

### One list, whatever the source

`archive.c` holds a flat list of `archive_file`s: a name, a size, and either the bytes (from a tar) or
where the zip holds them. `archive_add()` cleans each name (refusing any part that is `..`), and
`archive_sort()` sorts the list **in the order a folder walk would meet the files**, keeping the last
of two equal names. That order is why a report from zips is byte-identical to one from a folder.

| File | Does | Key functions |
|---|---|---|
| `archive.c` | the list, its order, freeing | `archive_add()`, `archive_sort()`, `archive_free()` |
| `zip.c` | the zip list of files, the classic zip encryption, one file at a time | `archive_open_zips()`, `archive_read()` |
| `tgz.c` | gzip and tar, read as npm reads them | `archive_open_tgz()` |
| `inflate.c` | DEFLATE decompression and CRC-32 | `inflate_bytes()`, `crc32_bytes()` |

A **zip** is only listed when it is opened; `archive_read()` unpacks one file when it is asked for, and
checks its size and CRC-32. Only stored and deflated files are supported, plain or with the classic
encryption (not zip64 or AES).

**Hardware picture:** the decryption is a stream cipher built like a shift-register scrambler: three
32-bit registers, updated by each plain byte, give the next key byte.

**Software reality.** `decrypt()` is a few lines of C around `update_keys()`. This old zip encryption
is weak, and it is not used here to keep a secret: it keeps antivirus and accidental clicks away from
the samples, with the password `infected` written in the repository.

A **`.tgz`** is read whole: `read_gzip()` inflates it and feeds the bytes to `read_tar()`, a small state
machine over 512-byte blocks. Like npm, it takes the first folder off every name and skips links, and it
keeps only the bytes of files that `is_scanned_name()` wants.

`inflate.c` decodes Huffman codes with a 10-bit lookup table and keeps a 64 KiB window in the stack
frame of `inflate_bytes()`. It allocates nothing: it hands the output to a **sink** function in pieces.

### Hostile input

Everything has a limit (`src/archive.h`): a package file unpacks to at most 4 GiB, of which at most
512 MiB of JavaScript is kept, at most 500,000 entries, names of at most 4,096 bytes; a file in a zip
has at most 256 MiB.

`tgz.c` is deliberately strict. It refuses anything that npm would skip silently or place differently:
odd headers, backslashes and drive letters in names, a `package.json` spelt with capitals. The first
version followed the tar format but not every habit of npm's reader, and an independent review found
29 crafted archives that could hide a file from the scanner (`docs/memory-safety.md`). A package that
cannot be read in full is rejected, never judged on a part.

### Memory and threads

The `archive` owns every name and, from a tar, the bytes. `archive_read()` always returns a fresh
copy, so no reference keeps pointing into an archive that is closed. `archive_free()` closes the zips
and frees the rest: the reference zips after loading, a package file as soon as its package is read.
All of it runs on the main thread, including the first filling of the CRC table.

**The decision worth defending:** a scanner's reader must agree with the installer. Where the two could
disagree, refuse.

## 4.22 `jobs.c` and `message.c`: talking to another program

### The problem they solve

A graphical program wants to load the references once, send packages one after another, show a
progress bar and show errors. Reading human-oriented text from stderr is fragile. `--jobs` gives it a
small protocol: one JSON object per line.

### `jobs.c`

One function per event: `job_loading()`, `job_warning()`, `job_ready()`, `job_unscanned()`,
`job_report()`, `job_failed()`, `job_fatal()`. Each writes a line and flushes it, so the other program
sees it at once. `write_progress()` limits progress lines to every new step and otherwise one every
0.1 s. Text goes through `write_json_string()`, so a path cannot break the line.

### `message.c`

`complain()` prints an error to stderr and also keeps its text (1,023 bytes) so that a later
`job_failed` can repeat it. `last_complaint()` returns it, `forget_complaint()` clears it before each
package. `listen_to_progress()` registers one function, and `report_progress()` calls it: the loading
code only says how far it is, and knows nothing about JSON.

These two files keep a few `static` variables. They are only safe because one thread uses them at a
time: the main thread, or during a pass over the references the one reporting worker while the main
thread waits in `pool_run()`.

**Hardware picture:** an interrupt line with a single registered handler. The unit doing the work
raises "I am at step 3"; whoever registered decides what that means.

**Software reality.** It is an ordinary function pointer, called directly. Nothing is interrupted, and
with no listener registered the call does nothing.

**The decision worth defending:** every path gets exactly one `report` or one `failed`. The caller
never has to guess from silence whether a package is safe.

## 4.23 `commands.c`, `jsloads.c`, `trace.c`: what install scripts start

### The problem they solve

npm runs `preinstall`, `install` and `postinstall` by itself. A rule that reads only those lines sees
`node build.dat` or `sh setup.sh` and nothing of what happens next. With `--trace 1` the scanner follows
the line into the package: it reads what is started, whatever the file is called. Reasons and results
are in chapter 5, section 5.20, and `experiments/v19/README.md`.

| File | Question it answers | Entry point |
|---|---|---|
| `commands.c` | What does each command in this shell text start? | `sort_commands()`, `judged_commands()` |
| `jsloads.c` | Which files of its own package does this JavaScript load? | `find_loads()` |
| `trace.c` | Walk from the install scripts through those answers | `trace_install()` |

Nothing is ever run. All three only read text.

### `commands.c`: sorting commands

`sort_commands()` splits shell text at `;`, `|`, `&`, line breaks and brackets, takes quotes off each
word, and looks at the program's name. Words such as `sudo -u x`, `env`, `npx -p y`, `start /wait`,
`timeout 10`, `if exist x` or `NAME=value` in front are passed over (`first_word()`).

| Kind | Example | What happens |
|---|---|---|
| `COMMAND_JS` | `node build.dat`, `bun x.ts`, `./a.mjs` | the file is followed as JavaScript |
| `COMMAND_SHELL` | `sh setup.sh`, `powershell -File a.ps1` | the file's text is read as more commands |
| `COMMAND_FILE` | `./tools/run` | the file's `#!` line says what it is (`own_kind()`) |
| `COMMAND_SCRIPT` | `npm run setup`, `yarn test` | that script of the `package.json` is followed |
| `COMMAND_FAR_SCRIPT` | `npm run setup -w tools` | noted as a script of another `package.json` |
| `COMMAND_CODE` | `node -e "require('./hook')"` | the code on the line is searched for loads |
| `COMMAND_UNREAD` | `python setup.py`, `make`, `setup.exe` | noted as something the scanner cannot read |
| `COMMAND_OTHER` | `curl …`, `echo done` | nothing to follow |

Text inside `sh -c`, `cmd /c`, `powershell -Command`, `$(…)` and backquotes is sorted too. `cd` moves the
folder that later paths start from, and a closing bracket or `popd` moves it back. A `command_list` holds
one `command` per command that starts something, with its `start` and `end` in the text and two owned
strings, `target` and `folder`. Commands that start nothing are listed as one when they stand next to each
other: a file with ten million times `a;` would otherwise cost 80 bytes for every two.

**The same characters mean different things to different shells**, so the caller cuts the text into parts
(`text_part`) and says what each one is:

| `shell_text` | For | What is special |
|---|---|---|
| `TEXT_SCRIPT` | one script of a `package.json` | read twice, see below; `#` starts a comment only when no `&` or `\|` follows on its line |
| `TEXT_LINES` | an `install_scripts.txt`, where only the joined text is known | the same, and every line starts in the package's folder |
| `TEXT_SHELL` | shell and PowerShell files | `#` starts a comment |
| `TEXT_BATCH` | `.bat` and `.cmd` files | no comments, `'` is a plain character, `^` takes the meaning of the next one or joins the next line (`joins_line()`), a quote ends with its line, `)` leaves the folder as it is |

**Every script is a part of its own**, because npm starts a new shell for each one. `install_scripts()` says
where each ends (`string_ends`). Otherwise an apostrophe in `preinstall` could swallow the `postinstall`.

**Every script is read twice.** npm runs the same line with `sh` on Linux and with `cmd.exe` on Windows, and
an attacker can write one that says different things to the two:

| Script | `sh` on Linux | `cmd.exe` on Windows |
|---|---|---|
| `# & node build.dat` | a comment | runs `build.dat` |
| `echo it's & node build.dat & echo that's` | prints one text | runs `build.dat` |
| `(cd lib && node a.dat) & node b.dat` | runs `b.dat` | runs `lib/b.dat` |

So `sort_commands()` reads it as a shell file first and then once more as a batch file. What only the second
reading finds is a **guess** (`command.guess`): it is followed when the file exists, and when not, nothing is
said, because most such guesses are plain text. The commands of the script itself are judged as one reading
gives them; a guess only adds what stands in the files it leads to. `yarn check` gives a guess as well: some
versions of yarn have a command of that name, others run the script.

A quote without a partner is a plain character for the same reason: in `echo Don't` of a batch file, or in
the body of `cat <<EOF`, an apostrophe opens nothing. A reader that takes it for a quote would swallow every
command after it.

`judged_commands()` then returns the text **without** the commands that only start a JavaScript file, a
shell file or a script, and without comments. Those are judged by what they start, so the count model of
section 4.18 does not read them a second time. A command with another one inside, such as
`node a.js $(curl …)`, stays.

**Hardware picture:** an instruction decoder: the first field, the opcode, picks the unit that gets the
rest. **Software reality.** It is a chain of `strcmp`-like tests in `finish_command()` against fixed
word lists. It is not a shell: it expands no variables, so `node $FILE` ends as "only running the
command shows which file it is".

### `jsloads.c`: what code loads

`find_loads()` parses the file with `js_parse()` (section 4.14) and looks at every node for
`require("./x")`, `import` and `export … from "./x"`, `import("./x")`, `fork("x")` and `new Worker("x")`.
`build_name()` also joins names put together from `__dirname`, strings, `+`, templates, `path.join()`
and `path.resolve()`, so `require(path.join(__dirname, "lib", "x"))` gives `./lib/x`, and it reads
`new URL("./x", import.meta.url)`, the same thing in newer modules.

For `require` and `import` only a name that starts with `.` (or `__dirname`) counts: other names are
other packages. For `fork` and `Worker` any name is a file, counted from where the program runs, which
`js_load.from_cwd` records. Using the tree means that a `require` in a comment or a string gives
nothing.

`find_loads()` knows the usual ways to load a file, and an attacker can pick another one:
`const n = "./f.dat"; require(n)`, `(0, require)("./f.dat")`, `createRequire(…)("./f.dat")` or
`execSync("node f.dat")`. In all of them the name of the file still stands in a string. So light mode also
asks `find_mentions()`, which shows two things through a callback (`mention_sink`):

- **every word** of the strings and templates in the file, with escapes decoded, and every text of more than
  one word or put together with `+` or `path.join()` as a whole, because `"./my file.dat"` is a name too;
- **every command** of a call named `exec`, `spawn`, `execFile` and the like, put together as text. In
  `spawn("node", ["f.dat"])` that is `node f.dat`, `process.execPath` counts as `node`, and `$x` stands for
  a part that only running the code would show.

### `trace.c`: the walk

The result is one `install_trace`:

| Field | Holds |
|---|---|
| `items`, `count` | one `trace_item` per thing started: `kind` (`js`, `shell`, `script`, `unread`), `name`, `from`, `reason`, `hits`, `is_started`, `is_flagged` |
| `commands` | the command text that is judged: `own_len` bytes from the install scripts, then what was found behind them |
| `started` | an `archive` with the started JavaScript files whose names no view would read as JavaScript |
| `is_flagged` | the keyword rule flags a JavaScript file that a command starts |

The walk goes **breadth first**, in known mode at most 3 steps (`TRACE_MAX_STEPS`), in light mode (`package_source.is_whole`) until nothing new is found:

1. `study_commands()` sorts the install scripts and puts a `target` in the list `next` for each thing
   they start.
2. `follow_step()` takes the whole list and leaves an empty one, and `drop_repeats()` keeps one of each
   target. For a script, `start_script()` reads it from the `package.json` (`manifest_strings()`, with its
   `pre` and `post` scripts), unless the command runs in a folder with a `package.json` of its own
   (`is_own_manifest()`). For a file it finds the name, trying endings as node does (`find_code()`), or the
   `"main"` or `index` of a folder (`find_mains()`).
3. `start_files()` reads the files of the step, then `start_file()` decides what each one is. JavaScript
   goes to `study_code()`: keywords of the file and of the payloads in it, then its loads. A shell file
   goes back to `study_commands()`. Both fill `next` again.
4. After the last step, `judge_items()` passes the keywords of loaded files up to the files that load
   them, then applies the keyword rule with its JavaScript setting to the files that commands start.

So an attack split into "open a connection" in one file and "read the host name" in another still adds up
in the file that loads both.

**In light mode `study_code()` also calls `push_mentions()`**, for what `find_mentions()` shows:

- A word is followed when the package has a file of that name (`follow_word()`), seen from the folder of the
  file or from where the program runs. Only a word that starts with `./` or `../` may leave out the ending or
  name a folder, as in `require`. A file whose name does not say that it is JavaScript must also read as
  JavaScript (`is_javascript()`), because a text such as `"README"` names a file too and runs nothing.
- A command goes through `study_commands()` with `is_sure` 0. What it starts is followed. Its text is not
  added to the judged commands, because the JavaScript around it is judged already, and nothing is reported
  about what cannot be read.
- `require("#f")` and `require("own-name/f")` can load a file that only the `"imports"` or `"exports"` of the
  `package.json` name. When such a word turns up, the texts of the `package.json` are followed as well.
- `import("./f%2Edat?x")` means `./f.dat`, because import reads a name as an address, so a name with `%`, `?` or
  `#` is looked up that way too (`follow_name()`). And `$`, `%` and `*` in a name are letters, not variables as
  in a command.

This costs little for ordinary packages, and three limits keep a made one from costing more: 4 million words
(a path counts as 16, and both count more the longer the folder is), code inside `node -e` inside code at most 8 times, and unpacking the `.tgz` again for
at most 2 GiB in total (`may_open()`), counted in bytes that were really unpacked. Reaching one flags the
package, because something in it was not looked at.

**Hardware picture:** enumerating a bus at boot: scan the root, then what sits behind each bridge found,
and stop at a fixed depth. **Software reality.** `next` is a growable array used as a queue, one batch
per step. A file is found again through a small hash table over `items` (`find_item()`), so it becomes one
item for each way it is run, and two files that load each other end the walk.

### What is never followed

- anything outside the package: a `..` that climbs out, and links in a folder;
- a path in a command that holds a variable or a `*`, apart from the current folder and the shell file's own
  folder (`$PWD`, `$(dirname "$0")`, `%~dp0`). Light mode follows it when the package has a file of exactly
  that name, as in `node 'a$1.js'`;
- programs in other languages and compiled programs: a `.node` file, or a file started by its own path that
  has no `#!` line and a zero byte in its first line, which is how bash tells them apart. Zero bytes further
  down prove nothing: shells pass over them, so an attacker could use one to hide the rest of a shell file;
- a script of another `package.json`, for example that of a workspace;
- a `.json` file that node is given, addresses, paths from a root, and names of other packages;
- a load whose file name is worked out while the code runs. Outside light mode that is every name in a
  variable, as in `const n = "./f.dat"; require(n)`. Light mode finds that one, because the name stands in a
  string, also in `"./f" + ".dat"`, but not one that only running the code would show, as in
  `require("./f" + e)` or `require(["./f", "dat"].join("."))` (the full list is in `specs/light-rules.md`);
- outside light mode, anything more than 3 steps away. A command or script that far is listed with that
  reason; a load from a file at the last step is not listed. Light mode follows all of it, up to 2,000
  things, and flags the package when there is more (section 4.27);
- anything at all for a lone file, which has no package around it.

Each thing that cannot be read becomes an `unread` item with its reason. It is a line in the report and
never flags.

Some starts are neither followed nor reported: outside light mode a command that JavaScript runs, as in
`exec("node x")`, and in every mode `powershell -EncodedCommand`, and text that is sent to a shell, as in `echo "node x" | sh`. The reader is no
full shell either: a rare form that it reads in another way than the shell does can hide a command.
`experiments/v19/README.md` lists the forms that are known.

### Names, folders and `.tgz` packages

For a folder, the names come from the disk when they are first needed (`list_folder()`), and
`node_modules` is listed only when a path goes into it, also one that a `"main"` names
(`find_places()`). For a `.tgz`, the first reading keeps only the
bytes of files that `is_scanned_name()` wants, but `scan_or_count()` notes **every** name and size
(`list_name()`). When tracing needs a file that was not kept, `read_files()` reads the package file once
more and keeps just the wanted names, at most once per step for files and once for folder manifests.

**`node build` can start another file on Linux than on Windows.** With `BUILD` and `build.js` in the package,
Linux knows no file `build` and takes `build.js`; Windows does not care about capital letters and takes
`BUILD`. So `find_target()` looks twice, for the exact spelling and without regard to the case of ASCII
letters, and a `place` keeps both results. An attacker who puts something harmless in one of them gains
nothing. The same goes for a folder's `package.json` and for the file its `"main"` names.

### Memory and threads

Everything runs on the **main thread**, inside `load_package()`. `package_job.trace` owns the item names,
`commands` and `started`; `free_trace()` releases them at the end of `scan_batch()`, and the report only
borrows. The `tracer` struct holds the working state (targets, links, the `package.json`, a folder's
names), all freed before `trace_install()` returns. The name list of a `.tgz` belongs to
`load_package()` (`free_name_list()`).

### Hostile input

The package is written by the attacker, so every part of the walk has a limit.

| What could grow | Limit |
|---|---|
| steps | 3 |
| items in the trace | 2,000 (`TRACE_MAX_ITEMS`), at most 500 of them unread (`TRACE_MAX_UNREAD`) |
| scripts of the `package.json` followed | 100 (`TRACE_MAX_SCRIPTS`) |
| commands and loads looked at, and files found for them | 20,000 each (`TRACE_MAX_TARGETS`) |
| spellings of one file name | 16 (`TRACE_MAX_SPELLINGS`), the exact one always among them |
| list of file names | 64 MiB (`TRACE_MAX_NAMES`) |
| bytes of started files read | 512 MiB (`ARCHIVE_MAX_TAR_KEPT`) |
| code of started files parsed, light mode only | 32 MiB (`MOST_CODE`) |
| commands that start something, per text | 4,096 (`COMMANDS_MAX_STARTS`) |
| commands inside commands | 8 levels, and 16 times the length of the text in all (`COMMANDS_MAX_INNER`) |
| lines that `^` joins to one command | 32 words or 1,024 bytes (`MAX_JOINED`, `MAX_JOINED_TEXT`) |
| folder built up by `cd` | 1,024 bytes (`COMMANDS_MAX_FOLDER`) |
| loads per file | 4,096 (`LOADS_MAX_COUNT`) |
| parts of a put-together name | 32 levels |

When a limit on the walk is hit, one last item says "the install scripts start more than a scan follows".
A file too large for what is left of the 512 MiB is listed as too large to read.

**Limits on sizes are not enough; the work per step has to be limited too.** The first version had all the
limits above, and a package of 10 KB still kept it busy for a minute: 2,000 files whose names differ only in
capital letters, and one command that names them, 4,096 times. Every command matched every file, and every
match searched all items. Neither number is large, their product is. `drop_repeats()`, the hash table and
the count of matches took it to 0.2 s. Memory had the same hole: each `npm exec $(…)` inside another was read
twice, so eight of them made 256 copies, and a package of 582 bytes took 1.4 GB. The limit on inner text
closes that. It also pays for the search for the end of a here-document, which was the third hole: 200,000
lines of `cat <<A` without an end each searched the whole rest of the file.
`tests/trace_install_test/hostile.py` holds 19 such packages, with a limit on time and memory.

**The decision worth defending:** the scanner says what it could not follow. An unread target is visible
in the report, not silently treated as clean.

## 4.24 `platform_names.c` and `word_points.c`: names that stay visible, and their points

### The problem they solve

The token views hide **every** name and every string. An author can change those for free, so hiding them is right. But it hides too much: `os.hostname()` and `list.length()` both become
`I .I ()`. Nobody can rename `hostname`, because Node fixed that name. `platform_names.c` decides which names and strings may stay visible, and `word_points.c` counts how telling each of them is.

### Which names: a generated table

`platform_names_data.c` is generated C source, like the tables of the count models. `experiments/v20/scripts/choose_names.js` writes it from what Node and a browser say about themselves; no malware is involved. It holds four sorted arrays:

| Array | Entries | Meaning |
|---|---|---|
| `platform_names` | 929 | names that tell what a program does: network, files, processes, the computer, running code, encoding |
| `platform_globals` | 66 of them | the ones that also exist as a global variable, such as `fetch` |
| `platform_modules` | 59 | built-in modules, such as `child_process` |
| `platform_programs` | 1,634 | programs that Debian, Windows or Node bring, such as `curl` |

`find_word()` is a binary search, about 10 comparisons for 929 names.

**Hardware picture: address decoding.** The same 32 bits are an instruction on one bus and data on another. Only the place tells you which.

**Software reality.** The same word can be a platform's name or a variable, and the place in the code decides:

| Code | Written as | Why |
|---|---|---|
| `cp.exec(x)`, `{exec: 1}`, `cp['exec']`, `import {exec}` | `exec` | after a dot, as a key or as an imported name, the author cannot choose it |
| `let exec = 1; exec++` | `I` | a variable, which can be renamed for free |
| `fetch(x)` | `fetch` | one of the 66 globals |

So `normalise_js_ex()` and `ast_js_ex()` ask `is_platform_name()` only in the first kind of place and `is_platform_global()` everywhere else.

### Which strings: `string_token()`

It decodes the escapes first, at most 4,096 bytes (`TEXT_MAX`), so `'\x63hild_process'` is read as `child_process`. Then the first rule that fits decides: a module's own name, `"WEB"`, `"SECRET"`, `"IP"`, `"CMD"`, or `S`
for everything else. The rules are plain loops over bytes. Nothing backtracks, so a long hostile string costs time in proportion to its length and no more.

The kinds are written in double quotes, and no token stream has a double quote anywhere else. That one rule makes the streams easy to read back: a quote always starts a label.

### Length: `plain_length()`

`hostname` is 8 bytes and `I` is 1. The views have limits in bytes: chunks under 256 bytes are ignored, and a repeated block under 16 bytes is kept. With visible names, a file that was too short to be judged would suddenly be long
enough, without one more line of code. So `plain_length()` measures a piece as if its names were hidden, and the limits use that.

`hide_fixed_names()` does the same walk but changes the text. On a stream of the syntax tree, the result is byte for byte what `ast_js()` writes. That is tested on real files, and it saves work: the scanner parses each file once, takes the
words from the full text, then hides them if the count model wants the older text (`read_words()` in `main.c`).

### Points: `word_points.c`

A `word_points_data` holds words, their points and one threshold, read from `packguard.model` like the tables of the count models. A word's points are

```
points = log2( share of malware packages that use it / share of harmless packages that use it )
```

- **`word_points_find()`** cuts a stream at its spaces and marks every word that has points in `found[]`, one byte per word. The array belongs to the package, so a word counts **once per package**, however often and in however many files it stands.
- **`word_points_sum()`** adds the points of the marked words.
- **`word_points_list()`** sorts them for the report, most points first, and writes `web address` for `"WEB"`, so that a person can read it.

**Hardware picture: sticky status bits.** An event sets its bit; a second event finds it set already. At the end a weighted sum over the register is compared with a limit.

**Software reality.** Repeated blocks are dropped from the text *after* the words were marked. Dropping them first would lose a word that stands only in a repeated block.

`score_javascript()` in `main.c` does all of this on the main thread, next to the count model. `write_package()` adds one more "or" to the verdict: `word_score > word_limit`, which comes from `model_points_limit()`.

**The decision worth defending:** no weight was set by hand and none was learned by an optimiser. Each is one division of two counts, and anybody can check it.

## 4.25 `light.c`, `light_build.c`, `side_file.c`: light mode

### The problem it solves

Known mode needs the malware itself on the user's disk and over a minute of loading. Light mode (`--mode light`) reads two files of counts instead: a **malware file** and a **harmless file**. Chapter 10, section 10.3, explains the idea
and what it measured; here is how the code does it.

### Two files that know nothing of each other

`packguard.model` stores malware and harmless counts side by side in one table. For light mode the owner wanted to be able to make either side anew alone, so `side_file.c` has a format with one side per file. `side_files_join()` puts two of them together
when a scan starts: it walks through both sorted tables at once, like merging two sorted lists, and gives every run its two counts. What comes out is an ordinary `count_model_data`, and `count_model.c` scores with it as in section 4.18. It
does not know where the numbers came from.

**Hardware picture:** a differential amplifier with two separate inputs. Either probe can be replaced alone; the output is always the difference.

**Software reality.** The harmless file is the veto in exactly this sense. A piece of code that harmless packages use too gets a high probability from both sides, and its gain is about 0.

The malware file also holds the **limits**, one set per share of false alarms, and the checksum of the harmless file they were measured with. With another harmless file a scan still runs, but it warns.

### Making and measuring

`build_light()` reads packages in batches on the thread pool and adds them to the counts on the main thread, in the order of the packages, so the number of threads never changes a file. `measure_light()` scores packages that neither file has
counted and looks for the limits: every check gets the same share of the false alarms, and all together stay within what was asked. Harmless packages that a rule flags use up some of that share.

### One package

`light_read()` reads a package once, and `light_judge()` asks every check. Any of them can flag it:

| Check | Asks |
|---|---|
| Code | the best window of 128 tokens, against a limit that may rise with the size of the package |
| Telling words | the sum of their points (section 4.24) |
| Install commands | the count model of bytes |
| Started code | the same as "code", only for files that an install script starts, with a limit of its own |
| Behaviour map | how much more it is like malware maps than like harmless ones (section 4.26) |
| Rules | one strong rule, or 10 points of weak ones (section 4.27) |

`scan_light()` gives each thread whole packages: reading, judging and, for a flagged package, listing its code for Stage 2. The model is read-only, so the threads share it without a lock.

**The decision worth defending:** a limit for each check, not one limit for the sum of all evidence. Adding the evidence up was tried and caught less.

## 4.26 `behaviour.c` and `facts.c`: connecting the dots

### The problem it solves

A window of 128 tokens is like one scene of a film. Reading a file is harmless and sending a request is harmless. Sending away *what was read* is not, and that connection can lie a thousand lines apart.

### The map

```c
typedef struct {
    uint64_t actions;
    uint64_t at_load;
    uint64_t facts;
    uint64_t flows[BEHAVIOUR_ACTIONS];
} behaviour_map;
```

There are 64 actions, one bit each: `env.all`, `file.read`, `web.send`, `program.start`, and kinds of text such as `text.wallet_files`. `actions` says what the package does, `at_load` what runs as soon as a file is loaded, and bit `b` of
`flows[a]` that the result of `a` goes into `b`. `facts` holds what `package_facts()` says about `package.json`, the file names and the sizes.

**Hardware picture:** a routing matrix. Row `a`, column `b` says whether output `a` is wired to input `b`.

### How a file becomes a map

1. `js_parse()` makes the syntax tree and `js_names_find()` says which declaration each name belongs to.
2. Every node gets 64 bits: which actions have a result that arrives here. `flow_of()` works them out from the children, so the bits rise from the leaves to the root. A variable keeps the bits of whatever was assigned to it, a function the
   bits of what it returns.
3. When a call stands for an action, `act()` sets its bit and one flow for every bit that arrives in its arguments.
4. Variables can be used before the line that fills them. So `follow_data()` repeats the walk until nothing changes, at most 32 times. If something still moves then, `behaviour_add()` returns 1 and the package is
   flagged. None of 3,000 ordinary packages gets there: data has to be handed through that many functions, each placed before the one that calls it. All files of a package share one budget, 2^28 looks at a node (`MOST_LOOKS`). Otherwise
   many files that each stay below 32 would add up to minutes.

What runs as soon as a file is loaded follows from the calls: a function that code at the top calls runs at load, and so does what it calls. That holds for `f.call()`, for `f` under another name, for the constructor behind `new A()` and those of
the classes above it, and for methods. Which object a method belongs to is not worked out: when `x.run()` runs at load, every method called `run` in the file counts. What a getter or a tagged template runs does
not count as running at load.

A file of more than 8 MiB is cut into parts of that size first, because its tree would need over 500 MiB. Data that goes from one part to another is then not seen. 11 of 3,000 ordinary packages have such a file, so this is only said in the
report (`in_parts`).

Nothing is run, and where a name can mean two things both count. That makes some maps say too much, on both sides alike.

### Comparing

`behaviour_likeness()` compares a map with all maps of both files: the bits two maps share, divided by the bits they have together (the **Jaccard index**, which LZJD uses too). The mean of the 5 nearest on each side counts, and the score is
malware minus harmless. A comparison is a few dozen `AND`s and bit counts, so tens of thousands of maps take milliseconds.

**The decision worth defending:** whole maps are compared, no weights are learned. `behaviour_steps()` only explains a verdict afterwards.

## 4.27 `rules.c` and `pattern.c`: written rules

### The problem it solves

Counts know what was common. People know what is wrong: "sends all environment variables to a chat". Rules let them say it. The language is that of YARA, plus actions and flows of the map ([`docs/writing-rules.md`](../writing-rules.md)).

### Reading and searching

`rules_parse()` turns the text into rules, texts and **steps**. A condition becomes a list of steps with each operator behind its operands (`env.all -> web.send`, `$hook`, `and`), which `rule_matches()` works off with a small stack. That is
how a pocket calculator with reverse Polish notation works. Mistakes are reported with line and column.

`rules_search()` looks for the plain texts of all rules in one pass: a table of 65,536 bits says for each pair of letters whether any text begins with it, so most places are passed over at once. Each pattern then gets a pass of its own, with a
table of the same kind.

`pattern.c` turns a pattern into an automaton in which every letter of the pattern is one place, at most 255. The set of places that are reached so far is 256 bits, and each letter of the data moves all of them at once. So the time grows evenly with the data,
whatever the pattern is. Engines that try one way after another, as JavaScript's own does, can take minutes on patterns such as `(a+)+$`.

**Hardware picture:** a shift register with feedback taps: one clock per input letter, whatever is stored in it.

**The decision worth defending:** a rule file can come from a stranger and a package always does. Neither may be able to hang the scanner.

### What strangers may not decide

Growing evenly is not enough when 2,048 patterns are allowed. So `rule_finds.work` is a budget for each package: 2^29 steps, and 1,000 more for each byte that is searched, up to 2^34, which is about a minute. When it is used up, the search ends, the report says
`"unfinished": true`, and the package is flagged.

That last part was missing at first, and the second review found the hole: 400 KB of `;curlirm;curlirm…`, which packs to 1 KB, used up the budget, and the wallet extensions listed in the next file, which a strong rule knows, were never looked for. **A limit is a place to
hide in unless reaching it is suspicious by itself.** Two more changes make it hard to reach: install commands, names and `package.json` are searched before the code, and a pattern that several rules share is searched once. The 3,934
packages of the check and the newest malware never reach it.

The budget was not the only limit. `clean_js()` gives up on a file that is too large, nested too deeply or grows too much, and then leaves the text as it was, so a wallet's name that is split with `+` stays split. Of the encoded code in one file 64
pieces are decoded, the list of file names ends at 64 MiB, and the walk behind the install scripts after 2,000 things. A package with more than 64 MiB of JavaScript is not searched at all (`has_too_much_code()`): the largest of 3,000 ordinary ones has 56 MB. Each of these now sets a flag on its way (`clean_stats.is_partial`, `payload_list.is_partial`, `name_list.is_full`,
`install_trace.is_partial`, and the 1 that `behaviour_add()` returns), `rules_miss()` keeps the first reason, and `rules_unfinished()` gives one answer for all of them. A file that is no JavaScript the parser knows, such as one with JSX, sets none: that is common in harmless packages, and nobody hides anything by it, since the text is searched as it is.

The same thought is behind `keyed_hash.c`. A hash table is fast as long as its entries spread. With a fixed hash anybody can work out 300 variable names that all fall into one slot. Up to v20 the scanner gave up on such a file, which cost
nothing but its cleaning. In light mode it would have switched off the behaviour map, so an attacker could have bought silence with a line of odd names. SipHash with a key that is drawn at every start makes those names impossible to work out.
The hash only decides **where** something is stored, never what a report says, so reports stay the same from run to run.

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

**What you should see:** with 256 of 300 candidates no time is saved (on the machine used to
write this guide it takes about as long as `-p 0`, some 3 to 5 s), while 16
candidates takes about 0.4 s, around ten times faster. On the real reference sets, with tens of thousands of
chunks, 256 candidates is the large saving (160 times in v1). Ask yourself which scores could
change with `-p 16`, and why the v1 experiment found that only benign scores moved.

### 4.4 Following install scripts

The packages under `tests\trace_install_test\folders` are harmless examples; nothing in them is run.
Scan five of them with tracing on. The count model of install commands is switched off here, so that the
keyword rule has the vote and you see tracing alone:

```powershell
$t = "tests\trace_install_test"
foreach ($case in "copy_renamed", "sends_host_name", "only_loads_the_real_one", "command_in_npm_run", "cannot_be_read") {
  $r = build\packguard.exe --mode known --trace 1 --script-model 0 -B "$t\benign" "$t\refs" "$t\folders\$case@1.0.0" | Out-String | ConvertFrom-Json
  "== $case   flagged: $($r.flagged)   primitive_flagged: $($r.primitive_flagged)"
  $r.install_trace.items | Format-Table name, kind, from, hits, flagged, reason
}
```

Then run it again with `--trace 0` and without the `Format-Table` line.

**What you should see,** with tracing on:

- `copy_renamed`: `build.dat` listed as `js`, although its name does not say so. It is a copy of the
  reference, so the package is flagged by distance. With `--trace 0` the file is not read at all.
- `sends_host_name`: `setup.js` with the hits `net host`, and `flagged` true for that item. The package itself is
  not flagged by it, because this rule has no vote.
- `only_loads_the_real_one`: two items. `lib/real.js` comes `from` `setup.js`, and `setup.js` carries the
  keywords of the file it loads.
- `command_in_npm_run`: one item of kind `script`. The `curl` line now counts as an install script, so
  `primitive_flagged` is true; with `--trace 0` it is false.
- `cannot_be_read`: only `unread` items, each with its reason.
