#include "light_build.h"

#include "count_model.h"
#include "message.h"
#include "model_file.h"
#include "normalise.h"
#include "package_text.h"
#include "platform.h"
#include "word_points.h"

#include <errno.h>
#include <inttypes.h>
#include <math.h>
#include <stdarg.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BATCH_PACKAGES  64u
#define PROGRESS_EVERY  2048u
#define HOLD_ONE_IN     5u
#define HOLD_MOST       3000u
#define FEW_HELD        50u
#define BLOCK           512u
#define COMMAND_ORDER   3
#define COMMAND_WINDOW  64u
#define WORDS_MOST      (UINT16_MAX - 2u)
#define WORD_PACKAGES   5u
#define GROWTH_STEPS    16
#define POINT_CHOICES   3
#define CHECKS          (2 + POINT_CHOICES)
#define ODD_WORD        "?odd"
#define UNFINISHED      ".part"

typedef enum {
    MALWARE,
    HARMLESS,
    SIDES
} side_kind;

typedef enum {
    CODE,
    COMMANDS,
    KINDS
} text_kind;

static const double least_points[POINT_CHOICES] = {0.0, 2.0, 4.0};

/* Keys with a number each, in slots found by hashing; key 0 marks an empty slot. values is NULL when only keys matter. */
typedef struct {
    uint64_t *keys;
    size_t *values;
    size_t cap;
    size_t used;
} hash_index;

/* Different words in the order they were met, and where each is. */
typedef struct {
    char **items;
    size_t count;
    size_t cap;
    hash_index places;
} word_list;

/* One run of symbols and how often each side holds it. */
typedef struct {
    uint64_t run;
    uint32_t count[SIDES];
} run_count;

/* Every run counted, in slots found by hashing, how many may be kept, up to which count runs were dropped, and symbol bits. */
typedef struct {
    run_count *slots;
    size_t cap;
    size_t used;
    size_t most;
    uint64_t dropped;
    unsigned bits;
    int order;
} run_table;

/* One package of a reference set: its path, the files of a zip that are its own, a hash of its name, and if it is held back. */
typedef struct {
    char *path;
    size_t first;
    size_t count;
    uint64_t name;
    int held;
} source_package;

/* The packages of one side in walk order. */
typedef struct {
    source_package *items;
    size_t count;
    size_t cap;
    const archive *files;
} package_set;

/* One text of a package that stays in memory: its hash, its symbols and how many. */
typedef struct {
    uint64_t hash;
    uint16_t *symbols;
    size_t count;
} kept_text;

/* The texts of one kind that a package holds. */
typedef struct {
    kept_text *items;
    size_t count;
} text_list;

/* A package that stays in memory: its texts of both kinds, its telling words, and whether it is held back. */
typedef struct {
    text_list texts[KINDS];
    uint32_t *words;
    size_t word_count;
    int held;
} kept_package;

/* Packages that stay in memory. */
typedef struct {
    kept_package *items;
    size_t count;
    size_t cap;
} kept_list;

/* What one thread makes of a package: its texts, a hash of each, and the telling words in it. */
typedef struct {
    const view_options *view;
    const char *path;
    archive files;
    int in_memory;
    package_text text;
    uint64_t *hashes;
    word_list words;
    int failed;
} read_job;

/* A batch that the threads work through, one package after another. */
typedef struct {
    read_job *jobs;
    size_t count;
    atomic_size_t next;
} read_batch;

/* How much of one kind of text one side gave: packages, texts and symbols counted, and texts that both sides hold. */
typedef struct {
    size_t packages;
    size_t texts;
    uint64_t symbols;
    size_t shared;
} side_total;

/* How many packages of one side use each telling word, and how many packages were looked at. */
typedef struct {
    size_t *users;
    size_t cap;
    size_t packages;
} word_users;

/* Everything a run counts, and the settings it does it with. */
typedef struct {
    const light_build_options *opt;
    thread_pool *pool;
    package_set sets[SIDES];
    word_list words;
    word_list telling;
    kept_list malware;
    kept_list held;
    run_table runs[KINDS];
    hash_index malware_texts[KINDS];
    hash_index shared[KINDS];
    hash_index seen[KINDS];
    word_users users[SIDES];
    side_total totals[KINDS][SIDES];
    size_t unreadable;
} builder;

/* One held-back package under one check: its score, and the size that its limit may rise with. */
typedef struct {
    double score;
    size_t size;
} held_score;

/* The held-back packages of both sides under every check, and the window that a size is compared with. */
typedef struct {
    held_score *scores[CHECKS][SIDES];
    size_t count[SIDES];
    size_t window[CHECKS];
    int exists[CHECKS];
} held_table;

/* A limit: the score above which a package is flagged, and by how much it rises per doubling of the size. */
typedef struct {
    double threshold;
    double growth;
} size_limit;

/* The limits chosen, which choice of points goes with them, and what they flag among the held-back packages. */
typedef struct {
    size_limit limits[CHECKS];
    int points;
    size_t flagged[SIDES];
} limit_choice;

/* Text being put together. */
typedef struct {
    char *text;
    size_t len;
    size_t cap;
    int failed;
} text_writer;

/* Mixes the bits of x so that near keys land far apart (the finaliser of SplitMix64). */
static uint64_t mix(uint64_t x)
{
    x ^= x >> 30;
    x *= UINT64_C(0xbf58476d1ce4e5b9);
    x ^= x >> 27;
    x *= UINT64_C(0x94d049bb133111eb);
    return x ^ (x >> 31);
}

/* Returns the 64-bit FNV-1a hash of n bytes, never 0. */
static uint64_t hash_of(const void *data, size_t n)
{
    const unsigned char *s = data;
    uint64_t h = UINT64_C(0xcbf29ce484222325);
    for (size_t i = 0; i < n; i++)
        h = (h ^ s[i]) * UINT64_C(0x100000001b3);
    return h != 0 ? h : 1;
}

/* Returns the slot of key in x: the one that holds it, or the empty one where it belongs. */
static size_t index_slot(const hash_index *x, uint64_t key)
{
    size_t i = (size_t)mix(key) & (x->cap - 1);
    while (x->keys[i] != 0 && x->keys[i] != key)
        i = (i + 1) & (x->cap - 1);
    return i;
}

/* Returns 1 when x holds key, otherwise 0. */
static int index_has(const hash_index *x, uint64_t key)
{
    return x->cap > 0 && x->keys[index_slot(x, key)] == key;
}

/*
 * Adds key with value to x unless it is there; value is dropped when x keeps
 * only keys. Returns 1 when it was new, 0 when it was there, -1 when memory
 * runs out.
 */
static int index_add(hash_index *x, uint64_t key, size_t value, int with_values)
{
    if ((x->used + 1) * 4 > x->cap * 3) {
        hash_index next = {.cap = x->cap ? x->cap * 2 : 1024, .used = x->used};
        next.keys = calloc(next.cap, sizeof *next.keys);
        next.values = with_values ? malloc(next.cap * sizeof *next.values) : NULL;
        if (next.keys == NULL || (with_values && next.values == NULL)) {
            free(next.keys);
            free(next.values);
            return -1;
        }
        for (size_t i = 0; i < x->cap; i++) {
            if (x->keys[i] == 0)
                continue;
            size_t to = index_slot(&next, x->keys[i]);
            next.keys[to] = x->keys[i];
            if (with_values)
                next.values[to] = x->values[i];
        }
        free(x->keys);
        free(x->values);
        *x = next;
    }
    size_t at = index_slot(x, key);
    if (x->keys[at] == key)
        return 0;
    x->keys[at] = key;
    if (with_values)
        x->values[at] = value;
    x->used++;
    return 1;
}

/* Frees what x holds and leaves it empty. */
static void index_free(hash_index *x)
{
    free(x->keys);
    free(x->values);
    *x = (hash_index){0};
}

/* Returns the number of the word s (n bytes, with this hash) in list, adding it when it is new, or SIZE_MAX without memory. */
static size_t word_number(word_list *list, const char *s, size_t n, uint64_t hash)
{
    if (list->places.cap > 0) {
        size_t at = index_slot(&list->places, hash);
        if (list->places.keys[at] == hash)
            return list->places.values[at];
    }
    if (list->count == list->cap) {
        size_t cap = list->cap ? list->cap * 2 : 256;
        char **more = realloc(list->items, cap * sizeof *more);
        if (more == NULL)
            return SIZE_MAX;
        list->items = more;
        list->cap = cap;
    }
    char *copy = malloc(n + 1);
    if (copy == NULL || index_add(&list->places, hash, list->count, 1) < 0) {
        free(copy);
        return SIZE_MAX;
    }
    memcpy(copy, s, n);
    copy[n] = '\0';
    list->items[list->count] = copy;
    return list->count++;
}

/* Frees what list holds and leaves it empty. */
static void words_free(word_list *list)
{
    for (size_t i = 0; i < list->count; i++)
        free(list->items[i]);
    free(list->items);
    index_free(&list->places);
    *list = (word_list){0};
}

/* Returns the slot of run in t: the one that holds it, or the empty one where it belongs. */
static run_count *run_slot(const run_table *t, uint64_t run)
{
    size_t i = (size_t)mix(run) & (t->cap - 1);
    while (t->slots[i].run != 0 && t->slots[i].run != run)
        i = (i + 1) & (t->cap - 1);
    return &t->slots[i];
}

/* Returns how often both sides together hold the run in slot. */
static uint64_t both_counts(const run_count *slot)
{
    return (uint64_t)slot->count[MALWARE] + slot->count[HARMLESS];
}

/* Moves the runs of t that were counted at least least times into cap new slots. Returns 0, or -1 when memory runs out. */
static int move_runs(run_table *t, size_t cap, uint64_t least)
{
    run_table next = *t;
    next.cap = cap;
    next.used = 0;
    next.slots = calloc(cap, sizeof *next.slots);
    if (next.slots == NULL)
        return -1;
    for (size_t i = 0; i < t->cap; i++)
        if (t->slots[i].run != 0 && both_counts(&t->slots[i]) >= least) {
            *run_slot(&next, t->slots[i].run) = t->slots[i];
            next.used++;
        }
    free(t->slots);
    *t = next;
    return 0;
}

/*
 * Drops the runs of t that were counted least until at most half of t->most are
 * left. Returns 0, or -1 when memory runs out.
 */
static int drop_rare(run_table *t)
{
    uint64_t least = 1;
    size_t kept = t->used;
    while (kept > t->most / 2) {
        least += 1 + least / 8;
        kept = 0;
        for (size_t i = 0; i < t->cap; i++)
            kept += t->slots[i].run != 0 && both_counts(&t->slots[i]) >= least;
    }
    t->dropped = least - 1 > t->dropped ? least - 1 : t->dropped;
    return move_runs(t, t->cap, least);
}

/*
 * Counts for side every run of 1 to t->order + 1 symbols in s[0..n). When
 * t->most runs are reached the rarest are dropped, and no run is counted across
 * that place in the text. So a run is never counted more often than its shorter
 * beginnings, and none is left without them, which a model needs.
 * Returns 0, or -1 when memory runs out.
 */
static int count_symbols(run_table *t, const uint16_t *s, size_t n, side_kind side)
{
    size_t start = 0, most_new = (size_t)t->order + 1;
    for (size_t at = 0; at < n; at++) {
        uint64_t run = 0;
        if (t->used + most_new > t->most) {
            if (drop_rare(t) != 0)
                return -1;
            start = at;
        }
        if ((t->used + most_new) * 4 > t->cap * 3 && move_runs(t, t->cap ? t->cap * 2 : (size_t)1 << 16, 0) != 0)
            return -1;
        for (size_t k = 0; k < most_new && k <= at - start; k++) {
            run |= ((uint64_t)s[at - k] + 1) << (t->bits * k);
            run_count *slot = run_slot(t, run);
            t->used += slot->run == 0;
            slot->run = run;
            slot->count[side] += slot->count[side] != UINT32_MAX;
        }
    }
    return 0;
}

/* Returns the name part of the folder or file name s of n bytes, up to its last '@' that is not the first character. */
static size_t name_length(const char *s, size_t n)
{
    for (size_t i = n; i > 1; i--)
        if (s[i - 1] == '@')
            return i - 1;
    return n;
}

/*
 * Returns a hash of the name of the package whose folder or file is called s
 * (n bytes): without the version, in lower case, with every run of '/', '@'
 * and '_' as one '/', so that all spellings of a name and all its versions
 * share one fate.
 */
static uint64_t hash_name(const char *s, size_t n)
{
    uint64_t h = UINT64_C(0xcbf29ce484222325);
    unsigned char last = '/';
    n = name_length(s, n);
    for (size_t i = 0; i < n; i++) {
        unsigned char c = (unsigned char)s[i];
        c = c == '@' || c == '_' ? '/' : c >= 'A' && c <= 'Z' ? (unsigned char)(c - 'A' + 'a') : c;
        if (c != '/' || last != '/')
            h = (h ^ c) * UINT64_C(0x100000001b3);
        last = c;
    }
    return mix(h);
}

/* Adds the package at path, whose own name is name (n bytes), to set and takes over path. Returns 0 or -1. */
static int add_package(package_set *set, char *path, const char *name, size_t n, size_t first, size_t count)
{
    if (path != NULL && set->count == set->cap) {
        size_t cap = set->cap ? set->cap * 2 : 256;
        source_package *more = realloc(set->items, cap * sizeof *more);
        if (more != NULL) {
            set->items = more;
            set->cap = cap;
        }
    }
    if (path == NULL || set->count == set->cap) {
        free(path);
        complain("out of memory");
        return -1;
    }
    set->items[set->count++] = (source_package){path, first, count, hash_name(name, n), 0};
    return 0;
}

/* Returns folder, '/' and name as one malloc'd path, or NULL when memory runs out. */
static char *path_in(const char *folder, const char *name, size_t n)
{
    size_t len = strlen(folder);
    char *path = malloc(len + n + 2);
    if (path != NULL)
        snprintf(path, len + n + 2, "%s/%.*s", folder, (int)n, name);
    return path;
}

/*
 * Adds the packages in the folder at path to set. A folder in it that has no
 * version in its name only groups packages when it holds folders or package
 * files itself, and depth says how many such groups may still be opened. A name
 * that ends in UNFINISHED is a download that still runs and is left out.
 * Returns how many packages were added, or -1 (with a message) on failure.
 */
static long list_folder(package_set *set, const char *path, int depth)
{
    char **names;
    size_t n;
    if (list_dir(path, &names, &n) != 0) {
        complain("%s: %s", path, strerror(errno));
        return -1;
    }
    long added = 0;
    for (size_t i = 0; i < n && added >= 0; i++) {
        size_t len = strlen(names[i]), ending = package_file_ending(names[i]);
        if (ends_with(names[i], UNFINISHED))
            continue;
        char *child = path_in(path, names[i], len);
        path_kind kind = child != NULL ? path_type(child) : PATH_MISSING;
        long inside = 0;
        if (kind == PATH_DIR && depth > 0 && name_length(names[i], len) == len)
            inside = list_folder(set, child, depth - 1);
        int is_package = inside == 0 && (kind == PATH_DIR ? depth > 0 || name_length(names[i], len) < len : ending > 0);
        if (depth > 0 && kind == PATH_FILE && is_scanned_js(names[i]))
            is_package = 1;
        if (child == NULL || inside < 0 || (is_package && add_package(set, child, names[i], len - ending, 0, 0) != 0)) {
            if (child == NULL)
                complain("out of memory");
            else if (!is_package)
                free(child);
            added = -1;
            break;
        }
        added += inside + is_package;
        if (!is_package)
            free(child);
    }
    free_names(names, n);
    return added;
}

/* Returns the length of the first part of the file name s, up to its '/', or 0 when s has none. */
static size_t first_part(const char *s)
{
    size_t n = strcspn(s, "/");
    return s[n] == '/' ? n : 0;
}

/*
 * Adds the packages in the zip files of set to it, below root: the first
 * folder of a name when that has a version, otherwise the second.
 * Returns 0 on success, -1 (with a message) on failure.
 */
static int list_zips(package_set *set, const char *root)
{
    const archive *a = set->files;
    for (size_t i = 0, end; i < a->count; i = end) {
        const char *path = a->files[i].path;
        size_t len = first_part(path), start = 0;
        if (len > 0 && name_length(path, len) == len && first_part(path + len + 1) > 0) {
            start = len + 1;
            len = start + first_part(path + start);
        }
        for (end = i + 1; end < a->count && len > 0 && strncmp(a->files[end].path, path, len + 1) == 0;)
            end++;
        if (len > 0 && add_package(set, path_in(root, path, len), path + start, len - start, i, end - i) != 0)
            return -1;
    }
    return 0;
}

/* Copies the files of package, which are in the zips of set, into out, named from the package's folder on. Returns 0 or -1. */
static int load_from_zip(const package_set *set, const source_package *package, const char *root, archive *out)
{
    size_t skip = strlen(package->path) - strlen(root);
    for (size_t i = package->first; i < package->first + package->count; i++) {
        archive_file file = {0};
        file.data = archive_read(set->files, i, &file.size);
        if (file.data == NULL || archive_add(out, set->files->files[i].path + skip, 0, file) != 0) {
            free(file.data);
            return -1;
        }
    }
    archive_sort(out);
    return 0;
}

/* Adds the words of the token stream of len bytes that can have points to the words of job. Returns 0 or -1. */
static int find_telling_words(read_job *job, hash_index *looked_at, const unsigned char *stream, size_t len)
{
    for (size_t i = 0, n; i < len; i += n + 1) {
        const unsigned char *space = memchr(stream + i, ' ', len - i);
        n = space != NULL ? (size_t)(space - stream) - i : len - i;
        if (n == 0)
            continue;
        uint64_t hash = hash_of(stream + i, n);
        int is_new = index_add(looked_at, hash, 0, 0);
        if (is_new < 0 || (is_new && is_point_word(stream + i, n) && is_model_word(stream + i, n)
                           && word_number(&job->words, (const char *)stream + i, n, hash) == SIZE_MAX))
            return -1;
    }
    return 0;
}

/* Reads one package, looks for its telling words, drops repeated blocks and hashes every text. Returns 0 or -1. */
static int read_job_text(read_job *job)
{
    view_options view = *job->view;
    if (view.normalise)
        view.collapse = 0;
    if (read_package_text(&job->text, job->path, job->in_memory ? &job->files : NULL, &view) != 0)
        return -1;
    hash_index looked_at = {0};
    size_t n = job->text.code.count;
    int rc = 0;
    job->hashes = malloc((n + 1) * sizeof *job->hashes);
    if (job->hashes == NULL)
        rc = -1;
    for (size_t i = 0; i < n && rc == 0; i++) {
        chunk_list *file = &job->text.code.items[i].chunks;
        if (view.fixed_names && file->file_size > 0)
            rc = find_telling_words(job, &looked_at, file->buffer, file->file_size);
        if (job->view->normalise && job->view->collapse && file->file_size > 0)
            file->file_size = collapse_repeats_ex(file->buffer, file->file_size, view.fixed_names);
        job->hashes[i] = hash_of(file->buffer, file->file_size);
    }
    index_free(&looked_at);
    if (rc != 0)
        complain("%s: out of memory", job->path);
    return rc;
}

/* Pool body: reads one package of the batch after another. */
static void read_worker(void *arg, size_t worker)
{
    read_batch *batch = arg;
    (void)worker;
    for (size_t i; (i = atomic_fetch_add(&batch->next, 1)) < batch->count;)
        if (!batch->jobs[i].failed)
            batch->jobs[i].failed = read_job_text(&batch->jobs[i]) != 0;
}

/* Frees everything job holds. */
static void free_job(read_job *job)
{
    archive_free(&job->files);
    free_package_text(&job->text);
    free(job->hashes);
    words_free(&job->words);
}

/* Turns len bytes of text of one kind into symbols in out, which has room for all of them. Returns how many, or SIZE_MAX. */
static size_t to_symbols(builder *b, text_kind kind, const unsigned char *text, size_t len, uint16_t *out)
{
    size_t count = 0;
    if (kind == COMMANDS || !b->opt->view.normalise) {
        for (; count < len; count++)
            out[count] = count_model_byte(text[count]);
        return count;
    }
    for (size_t i = 0, n; i < len; i += n + 1) {
        const unsigned char *space = memchr(text + i, ' ', len - i);
        n = space != NULL ? (size_t)(space - text) - i : len - i;
        if (n == 0)
            continue;
        const char *word = (const char *)text + i;
        size_t size = n;
        if (!is_model_word(text + i, n)) {
            word = ODD_WORD;
            size = strlen(ODD_WORD);
        }
        size_t number = word_number(&b->words, word, size, hash_of(word, size));
        if (number >= WORDS_MOST)
            return SIZE_MAX;
        out[count++] = (uint16_t)number;
    }
    return count;
}

/* Returns the symbols of one text with its hash, in memory of their own; symbols is NULL when memory runs out. */
static kept_text make_text(builder *b, text_kind kind, const unsigned char *text, size_t len, uint64_t hash)
{
    kept_text out = {.hash = hash};
    int is_bytes = kind == COMMANDS || !b->opt->view.normalise;
    out.symbols = malloc(((is_bytes ? len : len / 2 + 1) + 1) * sizeof *out.symbols);
    if (out.symbols == NULL)
        return out;
    out.count = to_symbols(b, kind, text, len, out.symbols);
    uint16_t *smaller = out.count != SIZE_MAX ? realloc(out.symbols, (out.count + 1) * sizeof *out.symbols) : NULL;
    if (out.count == SIZE_MAX) {
        free(out.symbols);
        out.symbols = NULL;
    } else if (smaller != NULL) {
        out.symbols = smaller;
    }
    return out;
}

/* Frees what package holds. */
static void free_kept(kept_package *package)
{
    for (int kind = 0; kind < KINDS; kind++) {
        for (size_t i = 0; i < package->texts[kind].count; i++)
            free(package->texts[kind].items[i].symbols);
        free(package->texts[kind].items);
    }
    free(package->words);
}

/* Turns what a thread read into a package with numbered symbols and words. Returns 0, or -1 when memory runs out. */
static int keep_package(builder *b, const read_job *job, int held, kept_package *out)
{
    const install_trace *trace = &job->text.trace;
    const size_t starts[] = {0, trace->own_len, trace->commands_len};
    *out = (kept_package){.held = held};
    text_list *code = &out->texts[CODE], *commands = &out->texts[COMMANDS];
    code->items = malloc((job->text.code.count + 1) * sizeof *code->items);
    commands->items = malloc(2 * sizeof *commands->items);
    out->words = malloc((job->words.count + 1) * sizeof *out->words);
    int rc = code->items == NULL || commands->items == NULL || out->words == NULL ? -1 : 0;
    for (size_t i = 0; i < job->text.code.count && rc == 0; i++) {
        const chunk_list *file = &job->text.code.items[i].chunks;
        if (file->file_size == 0)
            continue;
        kept_text text = make_text(b, CODE, file->buffer, file->file_size, job->hashes[i]);
        if (text.symbols == NULL)
            rc = -1;
        else
            code->items[code->count++] = text;
    }
    for (size_t i = 0; i < 2 && rc == 0; i++) {
        size_t len = starts[i + 1] - starts[i];
        if (len == 0)
            continue;
        kept_text text = make_text(b, COMMANDS, trace->commands + starts[i], len, hash_of(trace->commands + starts[i], len));
        if (text.symbols == NULL)
            rc = -1;
        else
            commands->items[commands->count++] = text;
    }
    for (size_t i = 0; i < job->words.count && rc == 0; i++) {
        const char *word = job->words.items[i];
        size_t number = word_number(&b->telling, word, strlen(word), hash_of(word, strlen(word)));
        if (number >= UINT32_MAX)
            rc = -1;
        else
            out->words[out->word_count++] = (uint32_t)number;
    }
    if (rc != 0)
        free_kept(out);
    return rc;
}

/* Moves package to the end of list. Returns 0, or -1 when memory runs out. */
static int push_kept(kept_list *list, const kept_package *package)
{
    if (list->count == list->cap) {
        size_t cap = list->cap ? list->cap * 2 : 256;
        kept_package *more = realloc(list->items, cap * sizeof *more);
        if (more == NULL)
            return -1;
        list->items = more;
        list->cap = cap;
    }
    list->items[list->count++] = *package;
    return 0;
}

/* Adds one package that uses these words to the users of a side. Returns 0, or -1 when memory runs out. */
static int count_words(word_users *users, const kept_package *package)
{
    for (size_t i = 0; i < package->word_count; i++) {
        size_t word = package->words[i];
        if (word >= users->cap) {
            size_t cap = users->cap ? users->cap : 1024;
            while (cap <= word)
                cap *= 2;
            size_t *more = realloc(users->users, cap * sizeof *more);
            if (more == NULL)
                return -1;
            memset(more + users->cap, 0, (cap - users->cap) * sizeof *more);
            users->users = more;
            users->cap = cap;
        }
        users->users[word]++;
    }
    users->packages++;
    return 0;
}

/* Counts the texts of a harmless package that are new and that no malware holds, and its words. Returns 0 or -1. */
static int count_harmless(builder *b, const kept_package *package)
{
    int has_new_code = 0;
    for (int kind = 0; kind < KINDS; kind++) {
        side_total *total = &b->totals[kind][HARMLESS];
        size_t before = total->texts;
        for (size_t i = 0; i < package->texts[kind].count; i++) {
            const kept_text *text = &package->texts[kind].items[i];
            if (index_has(&b->malware_texts[kind], text->hash)) {
                total->shared++;
                continue;
            }
            int is_new = index_add(&b->seen[kind], text->hash, 0, 0);
            if (is_new < 0 || (is_new && count_symbols(&b->runs[kind], text->symbols, text->count, HARMLESS) != 0))
                return -1;
            total->texts += (size_t)is_new;
            total->symbols += is_new ? text->count : 0;
        }
        total->packages += total->texts > before;
        has_new_code |= kind == CODE && total->texts > before;
    }
    return has_new_code ? count_words(&b->users[HARMLESS], package) : 0;
}

/* Notes which texts of malware a harmless package holds too. Returns 0, or -1 when memory runs out. */
static int note_shared(builder *b, const kept_package *package)
{
    for (int kind = 0; kind < KINDS; kind++)
        for (size_t i = 0; i < package->texts[kind].count; i++) {
            uint64_t hash = package->texts[kind].items[i].hash;
            if (index_has(&b->malware_texts[kind], hash) && index_add(&b->shared[kind], hash, 0, 0) < 0)
                return -1;
        }
    return 0;
}

/*
 * Takes in a package that a thread has read. Malware stays in memory, because
 * only after all harmless packages it is known which of its files count.
 * Harmless packages are counted at once, unless they are held back.
 * Returns 0, or -1 when memory runs out.
 */
static int take_package(builder *b, side_kind side, const read_job *job, int held)
{
    kept_package package;
    if (keep_package(b, job, held, &package) != 0)
        return -1;
    int rc = 0;
    if (side == MALWARE) {
        for (int kind = 0; kind < KINDS && rc == 0; kind++)
            for (size_t i = 0; i < package.texts[kind].count && rc == 0; i++)
                rc = index_add(&b->malware_texts[kind], package.texts[kind].items[i].hash, 0, 0) < 0 ? -1 : 0;
    } else {
        rc = note_shared(b, &package);
        if (rc == 0 && !held)
            rc = count_harmless(b, &package);
    }
    if (rc == 0 && (side == MALWARE || held))
        rc = push_kept(side == MALWARE ? &b->malware : &b->held, &package);
    else
        free_kept(&package);
    return rc;
}

/* Reads all packages of one side, BATCH_PACKAGES at a time, and takes them in, in order. Returns 0 or -1. */
static int read_side(builder *b, side_kind side)
{
    static const char *const names[SIDES] = {"malware", "harmless"};
    const package_set *set = &b->sets[side];
    const char *root = side == MALWARE ? b->opt->ref_dir : b->opt->benign_dir;
    double start = now_seconds();
    for (size_t at = 0; at < set->count; at += BATCH_PACKAGES) {
        size_t n = set->count - at < BATCH_PACKAGES ? set->count - at : BATCH_PACKAGES;
        read_batch batch = {.jobs = calloc(n, sizeof *batch.jobs), .count = n};
        if (batch.jobs == NULL) {
            complain("out of memory");
            return -1;
        }
        for (size_t i = 0; i < n; i++) {
            read_job *job = &batch.jobs[i];
            *job = (read_job){.view = &b->opt->view, .path = set->items[at + i].path, .in_memory = set->files != NULL};
            if (job->in_memory)
                job->failed = load_from_zip(set, &set->items[at + i], root, &job->files) != 0;
        }
        atomic_init(&batch.next, 0);
        pool_run(b->pool, read_worker, &batch);
        int rc = 0;
        for (size_t i = 0; i < n; i++) {
            if (batch.jobs[i].failed) {
                fprintf(stderr, "packguard: warning: %s cannot be read and is left out\n", batch.jobs[i].path);
                b->unreadable++;
            } else if (rc == 0) {
                rc = take_package(b, side, &batch.jobs[i], set->items[at + i].held);
            }
            free_job(&batch.jobs[i]);
        }
        free(batch.jobs);
        if (rc != 0) {
            complain("out of memory, or more than %u different words", (unsigned)WORDS_MOST);
            return -1;
        }
        if ((at / BATCH_PACKAGES) % (PROGRESS_EVERY / BATCH_PACKAGES) == 0 || at + n == set->count)
            fprintf(stderr, "packguard: %s: %zu of %zu packages, %zu different runs, %.0f s\n", names[side], at + n,
                    set->count, b->runs[CODE].used, now_seconds() - start);
    }
    return 0;
}

/* Returns how many symbols are counted when no package gives more than cap of its totals[0..count). */
static uint64_t capped_total(const uint64_t *totals, size_t count, uint64_t cap)
{
    uint64_t sum = 0;
    for (size_t i = 0; i < count; i++)
        sum += totals[i] < cap ? totals[i] : cap;
    return sum;
}

/* Returns the highest cap per package at which the totals add up to at most target. */
static uint64_t find_cap(const uint64_t *totals, size_t count, uint64_t target)
{
    uint64_t low = 0, high = capped_total(totals, count, UINT64_MAX);
    if (high <= target)
        return UINT64_MAX;
    while (low < high) {
        uint64_t middle = low + (high - low + 1) / 2;
        if (capped_total(totals, count, middle) <= target)
            low = middle;
        else
            high = middle - 1;
    }
    return low;
}

/*
 * Counts one text of a package that holds total symbols and may give cap. A
 * package above the cap gives the start of each of its blocks of BLOCK
 * symbols, the same share of every block. *done is how many symbols of the
 * package came before. Returns how many were counted, or UINT64_MAX when
 * memory runs out.
 */
static uint64_t count_share(run_table *t, const kept_text *text, uint64_t total, uint64_t cap, uint64_t *done)
{
    if (total <= cap)
        return count_symbols(t, text->symbols, text->count, MALWARE) == 0 ? text->count : UINT64_MAX;
    double share = (double)cap / (double)total;
    uint64_t counted = 0;
    for (size_t at = 0; at < text->count; at += BLOCK) {
        size_t n = text->count - at < BLOCK ? text->count - at : BLOCK;
        size_t take = (size_t)(floor((double)(*done + n) * share) - floor((double)*done * share));
        *done += n;
        if (count_symbols(t, text->symbols + at, take, MALWARE) != 0)
            return UINT64_MAX;
        counted += take;
    }
    return counted;
}

/*
 * Counts the malware in memory anew, without the packages held back unless
 * with_held is set: the first copy of every text that no harmless package
 * holds. When that is more than the harmless side has, the largest packages
 * are cut. Returns 0, or -1 when memory runs out.
 */
static int count_malware(builder *b, int with_held)
{
    size_t count = b->malware.count;
    uint64_t *totals = malloc((count + 1) * sizeof *totals);
    unsigned char *used = calloc(count + 1, 1);
    int rc = totals == NULL || used == NULL ? -1 : 0;
    free(b->users[MALWARE].users);
    b->users[MALWARE] = (word_users){0};
    for (int kind = 0; kind < KINDS && rc == 0; kind++) {
        run_table *t = &b->runs[kind];
        side_total *sum = &b->totals[kind][MALWARE];
        *sum = (side_total){0};
        for (size_t i = 0; i < t->cap; i++)
            t->slots[i].count[MALWARE] = 0;
        uint64_t cap = UINT64_MAX;
        for (int pass = 0; pass < 2 && rc == 0; pass++) {
            hash_index seen = {0};
            for (size_t p = 0; p < count && rc == 0; p++) {
                const kept_package *package = &b->malware.items[p];
                uint64_t total = 0, done = 0;
                size_t texts = 0;
                for (size_t i = 0; i < package->texts[kind].count && (with_held || !package->held) && rc == 0; i++) {
                    const kept_text *text = &package->texts[kind].items[i];
                    if (index_has(&b->shared[kind], text->hash)) {
                        sum->shared += (size_t)pass;
                        continue;
                    }
                    int is_new = index_add(&seen, text->hash, 0, 0);
                    rc = is_new < 0 ? -1 : 0;
                    if (is_new <= 0)
                        continue;
                    texts++;
                    total += text->count;
                    uint64_t counted = pass == 1 ? count_share(t, text, totals[p], cap, &done) : 0;
                    rc = counted == UINT64_MAX ? -1 : 0;
                    sum->symbols += counted;
                }
                if (pass == 0) {
                    totals[p] = total;
                    used[p] |= kind == CODE && texts > 0;
                } else {
                    sum->texts += texts;
                    sum->packages += texts > 0;
                }
            }
            index_free(&seen);
            if (pass == 0 && b->totals[kind][HARMLESS].symbols > 0)
                cap = find_cap(totals, count, b->totals[kind][HARMLESS].symbols);
        }
    }
    for (size_t p = 0; p < count && rc == 0; p++)
        if (used[p])
            rc = count_words(&b->users[MALWARE], &b->malware.items[p]);
    free(totals);
    free(used);
    return rc;
}

/* qsort() comparator for pointers to words, by strcmp(). */
static int compare_words(const void *a, const void *b)
{
    return strcmp(**(char **const *)a, **(char **const *)b);
}

/* qsort() comparator for run_counts, by the number of the run, which puts shorter runs first. */
static int compare_runs(const void *a, const void *b)
{
    uint64_t x = ((const run_count *)a)->run, y = ((const run_count *)b)->run;
    return x < y ? -1 : x > y;
}

/*
 * Returns copies of the words of list in strcmp() order in one allocation, the
 * pointers and behind them the text, and stores in to[i] the place of word i.
 * Returns NULL when memory runs out.
 */
static const char **sort_words(const word_list *list, uint16_t *to)
{
    char ***order = malloc((list->count + 1) * sizeof *order);
    size_t text = 0;
    for (size_t i = 0; i < list->count; i++)
        text += strlen(list->items[i]) + 1;
    const char **words = malloc(list->count * sizeof *words + text + 1);
    if (order == NULL || words == NULL) {
        free(order);
        free(words);
        return NULL;
    }
    for (size_t i = 0; i < list->count; i++)
        order[i] = &list->items[i];
    qsort(order, list->count, sizeof *order, compare_words);
    char *at = (char *)(words + list->count);
    for (size_t i = 0; i < list->count; i++) {
        size_t n = strlen(*order[i]) + 1;
        memcpy(at, *order[i], n);
        words[i] = at;
        at += n;
        to[order[i] - list->items] = (uint16_t)i;
    }
    free(order);
    return words;
}

/* Returns the number of a run whose symbols have been moved by to, unless that is NULL, and now take bits bits each. */
static uint64_t renumber(uint64_t run, unsigned old_bits, const uint16_t *to, unsigned bits)
{
    uint64_t out = 0, mask = ((uint64_t)1 << old_bits) - 1;
    for (unsigned shift = 0; run != 0; run >>= old_bits, shift += bits) {
        uint64_t part = run & mask;
        out |= (to != NULL ? (uint64_t)to[part - 1] + 1 : part) << shift;
    }
    return out;
}

/* Writes x to out in groups of 7 bits, low ones first, the high bit set on all but the last. Returns how many bytes. */
static size_t pack_number(unsigned char *out, uint64_t x)
{
    size_t n = 0;
    for (; x >= 0x80; x >>= 7)
        out[n++] = (unsigned char)(x | 0x80);
    out[n++] = (unsigned char)x;
    return n;
}

/*
 * Returns the counts of t as a model of kind, with limit, or NULL when memory
 * runs out. to receives for each word of b its place among the words of the
 * model, when it has words. Runs counted fewer than least times are left out;
 * a run is counted at least as often as every longer one that starts with it,
 * so no run is left without its context.
 */
static count_model_data *make_model(const builder *b, text_kind kind, size_limit limit, uint16_t *to)
{
    const run_table *t = &b->runs[kind];
    int has_words = kind == CODE && b->opt->view.normalise;
    uint64_t least = kind == CODE && b->opt->least_count > 1 ? b->opt->least_count : 1;
    count_model_data *data = calloc(1, sizeof *data);
    run_count *runs = malloc((t->used + 1) * sizeof *runs);
    unsigned char *bytes = NULL;
    uint64_t *table = NULL;
    size_t n = 0, len = 0;
    if (data == NULL || runs == NULL || (has_words && (data->words = sort_words(&b->words, to)) == NULL))
        goto fail;
    data->word_count = has_words ? b->words.count : COUNT_MODEL_BYTES;
    data->order = t->order;
    data->window = kind == CODE ? b->opt->window : COMMAND_WINDOW;
    data->threshold = limit.threshold;
    data->growth = limit.growth;
    data->fixed_names = has_words && b->opt->view.fixed_names;
    unsigned bits = data->word_count > COUNT_MODEL_BYTE_WORDS ? 16 : 8;
    for (size_t i = 0; i < t->cap; i++) {
        const run_count *slot = &t->slots[i];
        if (slot->run == 0 || both_counts(slot) < least)
            continue;
        runs[n] = *slot;
        runs[n++].run = renumber(slot->run, t->bits, has_words ? to : NULL, bits);
    }
    qsort(runs, n, sizeof *runs, compare_runs);
    bytes = malloc(n * 20 + 1);
    if (bytes == NULL)
        goto fail;
    for (size_t i = 0; i < n; i++) {
        len += pack_number(bytes + len, runs[i].run - (i > 0 ? runs[i - 1].run : 0));
        len += pack_number(bytes + len, runs[i].count[MALWARE]);
        len += pack_number(bytes + len, runs[i].count[HARMLESS]);
    }
    table = calloc(len / 8 + 1, sizeof *table);
    if (table == NULL)
        goto fail;
    for (size_t i = 0; i < len; i++)
        table[i / 8] |= (uint64_t)bytes[i] << (i % 8 * 8);
    data->table = table;
    data->table_bytes = len;
    data->runs = n;
    free(bytes);
    free(runs);
    return data;

fail:
    free(bytes);
    free(runs);
    free_count_data(data);
    return NULL;
}

/* Returns the points of telling word i of b: how many times as common it is in malware, as log2, or 0 when too few use it. */
static double points_of(const builder *b, size_t i)
{
    const word_users *bad = &b->users[MALWARE], *good = &b->users[HARMLESS];
    size_t in_bad = i < bad->cap ? bad->users[i] : 0, in_good = i < good->cap ? good->users[i] : 0;
    if (in_bad + in_good < WORD_PACKAGES)
        return 0.0;
    return log2(((double)in_bad + 0.5) / ((double)bad->packages + 1.0))
           - log2(((double)in_good + 0.5) / ((double)good->packages + 1.0));
}

/* Returns the points of all telling words that have more than 0 and at least least, or NULL when memory runs out. */
static word_points_data *make_points(const builder *b, double least, size_limit limit)
{
    word_list chosen = {0};
    word_points_data *data = calloc(1, sizeof *data);
    size_t *from = malloc((b->telling.count + 1) * sizeof *from);
    double *points = NULL;
    uint16_t *to = NULL;
    int ok = data != NULL && from != NULL;
    for (size_t i = 0; i < b->telling.count && ok; i++) {
        double x = points_of(b, i);
        const char *word = b->telling.items[i];
        if (x <= 0.0 || x < least || chosen.count >= WORDS_MOST)
            continue;
        from[chosen.count] = i;
        ok = word_number(&chosen, word, strlen(word), hash_of(word, strlen(word))) != SIZE_MAX;
    }
    if (ok) {
        points = malloc((chosen.count + 1) * sizeof *points);
        to = malloc((chosen.count + 1) * sizeof *to);
        ok = points != NULL && to != NULL && (data->words = sort_words(&chosen, to)) != NULL;
    }
    for (size_t i = 0; ok && i < chosen.count; i++)
        points[to[i]] = points_of(b, from[i]);
    if (ok) {
        data->count = chosen.count;
        data->points = points;
        data->threshold = limit.threshold;
        data->growth = limit.growth;
    } else {
        free(points);
        free_point_data(data);
        data = NULL;
    }
    free(to);
    free(from);
    words_free(&chosen);
    return data;
}

/* Returns 1 when both sides have text of this kind, so that a model of it can be made, otherwise 0. */
static int has_both(const builder *b, text_kind kind)
{
    return b->totals[kind][MALWARE].symbols > 0 && b->totals[kind][HARMLESS].symbols > 0;
}

/* Returns 1 when the view shows names and both sides have packages with code, so that words can have points, otherwise 0. */
static int has_points(const builder *b)
{
    return b->opt->view.fixed_names && b->users[MALWARE].packages > 0 && b->users[HARMLESS].packages > 0;
}

/* Scores the texts of package with model into best; to moves the symbols, unless it is NULL. Returns 0 or -1. */
static int score_texts(const count_model *model, const text_list *texts, const uint16_t *to, count_window *best)
{
    for (size_t i = 0; i < texts->count; i++) {
        const kept_text *text = &texts->items[i];
        uint16_t *moved = to != NULL ? malloc((text->count + 1) * sizeof *moved) : NULL;
        if (to != NULL && moved == NULL)
            return -1;
        for (size_t k = 0; to != NULL && k < text->count; k++)
            moved[k] = to[text->symbols[k]];
        int rc = count_model_score_symbols(model, to != NULL ? moved : text->symbols, text->count, best);
        free(moved);
        if (rc < 0)
            return -1;
    }
    return 0;
}

/* Scores every held-back package of both sides with every check, counted without them, into out. Returns 0 or -1. */
static int score_held(const builder *b, held_table *out)
{
    const size_limit none = {0.0, 0.0};
    count_model_data *data[KINDS] = {NULL};
    count_model *models[KINDS] = {NULL};
    uint16_t *to = malloc((b->words.count + 1) * sizeof *to);
    int rc = to == NULL ? -1 : 0;
    for (int kind = 0; kind < KINDS && rc == 0; kind++) {
        out->exists[kind] = has_both(b, kind);
        out->window[kind] = kind == CODE ? b->opt->window : COMMAND_WINDOW;
        if (!out->exists[kind])
            continue;
        data[kind] = make_model(b, kind, none, to);
        models[kind] = data[kind] != NULL ? count_model_open(data[kind]) : NULL;
        rc = models[kind] == NULL ? -1 : 0;
    }
    for (int c = KINDS; c < CHECKS; c++) {
        out->exists[c] = has_points(b);
        out->window[c] = b->opt->window;
    }
    for (int side = 0; side < SIDES && rc == 0; side++) {
        const kept_list *list = side == MALWARE ? &b->malware : &b->held;
        for (int c = 0; c < CHECKS && rc == 0; c++) {
            out->scores[c][side] = malloc((list->count + 1) * sizeof **out->scores[c]);
            rc = out->scores[c][side] == NULL ? -1 : 0;
        }
        for (size_t p = 0; p < list->count && rc == 0; p++) {
            const kept_package *package = &list->items[p];
            if (!package->held)
                continue;
            size_t at = out->count[side]++;
            count_window best[KINDS] = {{.score = -INFINITY}, {.score = -INFINITY}};
            for (int kind = 0; kind < KINDS && rc == 0; kind++) {
                const uint16_t *move = kind == CODE && b->opt->view.normalise ? to : NULL;
                if (models[kind] != NULL)
                    rc = score_texts(models[kind], &package->texts[kind], move, &best[kind]);
                out->scores[kind][side][at] = (held_score){best[kind].score, best[kind].total};
            }
            for (int c = 0; c < POINT_CHOICES; c++) {
                double sum = package->texts[CODE].count > 0 ? 0.0 : -INFINITY;
                for (size_t i = 0; i < package->word_count; i++) {
                    double x = points_of(b, package->words[i]);
                    sum += x > 0.0 && x >= least_points[c] ? x : 0.0;
                }
                out->scores[KINDS + c][side][at] = (held_score){sum, best[CODE].total};
            }
        }
    }
    for (int kind = 0; kind < KINDS; kind++) {
        count_model_free(models[kind]);
        free_count_data(data[kind]);
    }
    free(to);
    return rc;
}

/* Returns 1 when limit flags a package with this score, otherwise 0. */
static int is_above(held_score s, size_limit limit, size_t window)
{
    return s.score > limit.threshold + limit_rise(limit.growth, s.size, window);
}

/* qsort() comparator for doubles, highest first. */
static int compare_down(const void *a, const void *b)
{
    double x = *(const double *)a, y = *(const double *)b;
    return x > y ? -1 : x < y;
}

/*
 * Returns the middle between score and the next higher one that check c gives
 * to a held-back package of either side at this growth. A limit there flags the
 * same packages as one at score itself, but does not tip over when the scores
 * move a little once the held-back packages are counted too.
 */
static double above_score(const held_table *held, int c, double growth, double score)
{
    double next = INFINITY;
    for (int side = 0; side < SIDES; side++)
        for (size_t i = 0; i < held->count[side]; i++) {
            held_score s = held->scores[c][side][i];
            double x = s.score - limit_rise(growth, s.size, held->window[c]);
            if (x > score && x < next)
                next = x;
        }
    return next < INFINITY ? score + (next - score) / 2 : score;
}

/*
 * Returns the limit for check c that flags at most most of the held-back
 * harmless packages and catches the most malware, a smaller rise when equal,
 * and stores how many it catches. The threshold is never below 0, where a
 * score begins to speak for malware. room has space for all harmless packages.
 */
static size_limit find_limit(const held_table *held, int c, size_t most, double *room, size_t *caught)
{
    double step = c < KINDS ? 0.02 : 0.1;
    size_limit best = {0.0, 0.0};
    size_t most_caught = 0;
    for (int g = 0; g < GROWTH_STEPS; g++) {
        size_limit limit = {0.0, step * g};
        for (size_t i = 0; i < held->count[HARMLESS]; i++) {
            held_score s = held->scores[c][HARMLESS][i];
            room[i] = s.score - limit_rise(limit.growth, s.size, held->window[c]);
        }
        qsort(room, held->count[HARMLESS], sizeof *room, compare_down);
        if (most < held->count[HARMLESS] && room[most] >= 0.0)
            limit.threshold = above_score(held, c, limit.growth, room[most]);
        size_t n = 0;
        for (size_t i = 0; i < held->count[MALWARE]; i++)
            n += (size_t)is_above(held->scores[c][MALWARE][i], limit, held->window[c]);
        if (g == 0 || n > most_caught) {
            best = limit;
            most_caught = n;
        }
    }
    *caught = most_caught;
    return best;
}

/* Returns how many held-back packages of side the checks of choice flag together. */
static size_t count_flagged(const held_table *held, const limit_choice *choice, side_kind side)
{
    size_t n = 0;
    for (size_t i = 0; i < held->count[side]; i++) {
        int flagged = 0;
        for (int c = 0; c < CHECKS; c++)
            if (held->exists[c] && (c < KINDS || c == KINDS + choice->points))
                flagged |= is_above(held->scores[c][side][i], choice->limits[c], held->window[c]);
        n += (size_t)flagged;
    }
    return n;
}

/*
 * Returns the limits at which every check by itself flags at most most of the
 * held-back harmless packages, and how many of them all flag together. Of the
 * choices of points the one that catches the most malware counts, and of equal
 * ones the one with the fewest words. room has space for all harmless packages.
 */
static limit_choice limits_at(const held_table *held, size_t most, double *room)
{
    limit_choice out = {0};
    size_t best_points = 0;
    for (int c = 0; c < CHECKS; c++) {
        size_t caught = 0;
        if (!held->exists[c])
            continue;
        out.limits[c] = find_limit(held, c, most, room, &caught);
        if (c >= KINDS && caught >= best_points) {
            best_points = caught;
            out.points = c - KINDS;
        }
    }
    out.flagged[HARMLESS] = count_flagged(held, &out, HARMLESS);
    return out;
}

/*
 * Chooses the limits of all checks: every check may flag the same number of
 * held-back harmless packages, the highest one at which all together flag at
 * most alarms percent of them. Returns 0, or -1 when memory runs out.
 */
static int choose_limits(const held_table *held, double alarms, limit_choice *out)
{
    size_t allowed = (size_t)floor((double)held->count[HARMLESS] * alarms / 100.0 + 1e-9);
    double *room = malloc((held->count[HARMLESS] + 1) * sizeof *room);
    if (room == NULL)
        return -1;
    size_t low = 0, high = allowed;
    *out = limits_at(held, 0, room);
    while (low < high) {
        size_t middle = low + (high - low + 1) / 2;
        limit_choice next = limits_at(held, middle, room);
        if (next.flagged[HARMLESS] <= allowed) {
            low = middle;
            *out = next;
        } else {
            high = middle - 1;
        }
    }
    out->flagged[MALWARE] = count_flagged(held, out, MALWARE);
    free(room);
    return 0;
}

/* Appends formatted text to w. */
static void add_text(text_writer *w, const char *format, ...)
{
    char text[512];
    va_list args;
    va_start(args, format);
    int n = vsnprintf(text, sizeof text, format, args);
    va_end(args);
    if (n < 0 || (size_t)n >= sizeof text || w->failed) {
        w->failed = 1;
        return;
    }
    if (w->len + (size_t)n + 1 > w->cap) {
        size_t cap = (w->cap ? w->cap * 2 : 1024) + (size_t)n;
        char *more = realloc(w->text, cap);
        if (more == NULL) {
            w->failed = 1;
            return;
        }
        w->text = more;
        w->cap = cap;
    }
    memcpy(w->text + w->len, text, (size_t)n + 1);
    w->len += (size_t)n;
}

/* Returns what the model file says about itself as a malloc'd JSON object, or NULL when memory runs out. */
static char *describe(const builder *b, const held_table *held, const limit_choice *choice)
{
    static const char *const views[] = {"raw", "normalised", "ast"}, *const cleans[] = {"off", "only", "both"};
    static const char *const sides[SIDES] = {"malware", "harmless"}, *const kinds[KINDS] = {"code", "commands"};
    const light_build_options *opt = b->opt;
    text_writer w = {0};
    add_text(&w, "{\"view\": \"%s\", \"fixed_names\": %d, \"clean\": \"%s\", \"order\": %d, \"window\": %zu, "
             "\"least_count\": %zu, \"most_runs\": %zu, \"dropped_up_to\": %" PRIu64, views[opt->view.normalise],
             opt->view.fixed_names, cleans[opt->view.clean], opt->order, opt->window, opt->least_count, opt->most_runs,
             b->runs[CODE].dropped);
    for (int side = 0; side < SIDES; side++) {
        add_text(&w, ", \"%s\": {\"packages\": %zu", sides[side], b->sets[side].count);
        for (int kind = 0; kind < KINDS; kind++) {
            const side_total *t = &b->totals[kind][side];
            add_text(&w, ", \"%s\": {\"packages\": %zu, \"texts\": %zu, \"symbols\": %" PRIu64 ", \"on_both_sides\": %zu}",
                     kinds[kind], t->packages, t->texts, t->symbols, t->shared);
        }
        add_text(&w, "}");
    }
    add_text(&w, ", \"unreadable\": %zu, \"held_back\": {\"alarms_allowed\": %.4f, \"malware\": %zu, \"caught\": %zu, "
             "\"harmless\": %zu, \"flagged\": %zu}}", b->unreadable, opt->alarms, held->count[MALWARE],
             choice->flagged[MALWARE], held->count[HARMLESS], choice->flagged[HARMLESS]);
    if (w.failed) {
        free(w.text);
        return NULL;
    }
    return w.text;
}

/* Prints what was counted, the limits and what they do among the held-back packages to stderr. */
static void print_summary(const builder *b, const held_table *held, const limit_choice *choice, const model_file *file)
{
    static const char *const kinds[KINDS] = {"code", "commands"};
    for (int kind = 0; kind < KINDS; kind++) {
        const side_total *t = b->totals[kind];
        const count_model_data *data = kind == CODE ? file->code : file->commands;
        fprintf(stderr, "packguard: %s: malware %" PRIu64 " pieces of %zu packages, harmless %" PRIu64 " of %zu, "
                "%zu files on both sides left out\n", kinds[kind], t[MALWARE].symbols, t[MALWARE].packages,
                t[HARMLESS].symbols, t[HARMLESS].packages, t[MALWARE].shared);
        if (b->runs[kind].dropped > 0)
            fprintf(stderr, "packguard: %s: more than %zu different runs, so rare ones, seen up to %" PRIu64
                    " times, were dropped on the way\n", kinds[kind], b->runs[kind].most, b->runs[kind].dropped);
        if (data != NULL)
            fprintf(stderr, "packguard: %s: %zu runs in %zu bytes, limit %.4f, rising by %.2f per doubling\n", kinds[kind],
                    data->runs, data->table_bytes, data->threshold, data->growth);
        else
            fprintf(stderr, "packguard: warning: %s: not on both sides, so the model has no check for it\n", kinds[kind]);
    }
    if (file->points != NULL)
        fprintf(stderr, "packguard: telling words: %zu, limit %.4f points, rising by %.2f per doubling\n", file->points->count,
                file->points->threshold, file->points->growth);
    fprintf(stderr, "packguard: held back: %zu of %zu malware packages caught, %zu of %zu harmless ones flagged\n",
            choice->flagged[MALWARE], held->count[MALWARE], choice->flagged[HARMLESS], held->count[HARMLESS]);
    if (held->count[MALWARE] < FEW_HELD || held->count[HARMLESS] < FEW_HELD)
        fprintf(stderr, "packguard: warning: fewer than %u packages of a side were held back, so the limits are a guess\n",
                FEW_HELD);
}

/* Lists the packages of both sides. Returns 0, or -1 (with a message) when a side cannot be read or is empty. */
static int list_sides(builder *b)
{
    const char *const roots[SIDES] = {b->opt->ref_dir, b->opt->benign_dir};
    const archive *const files[SIDES] = {b->opt->ref_files, b->opt->benign_files};
    for (int side = 0; side < SIDES; side++) {
        package_set *set = &b->sets[side];
        set->files = files[side];
        if (set->files != NULL ? list_zips(set, roots[side]) != 0 : list_folder(set, roots[side], 1) < 0)
            return -1;
        if (set->count == 0) {
            complain("%s: no packages found", roots[side]);
            return -1;
        }
        size_t one_in = set->count / HOLD_MOST > HOLD_ONE_IN ? set->count / HOLD_MOST : HOLD_ONE_IN;
        for (size_t i = 0; i < set->count; i++)
            set->items[i].held = set->items[i].name % one_in == 0;
    }
    return 0;
}

/* Counts both sides without the held-back packages, chooses the limits on those, and counts them too. Returns 0 or -1. */
static int count_and_choose(builder *b, held_table *held, limit_choice *choice)
{
    if (read_side(b, MALWARE) != 0 || read_side(b, HARMLESS) != 0)
        return -1;
    int rc = count_malware(b, 0);
    if (rc == 0)
        rc = score_held(b, held);
    if (rc == 0)
        rc = choose_limits(held, b->opt->alarms, choice);
    for (size_t p = 0; p < b->held.count && rc == 0; p++)
        rc = count_harmless(b, &b->held.items[p]);
    if (rc == 0)
        rc = count_malware(b, 1);
    if (rc != 0)
        complain("out of memory");
    return rc;
}

/* Writes the counts of b with the limits of choice to the output file. Returns 0, or -1 (with a message) on failure. */
static int write_model(const builder *b, const held_table *held, const limit_choice *choice)
{
    model_file file = {.view = b->opt->view, .about = describe(b, held, choice)};
    uint16_t *to = malloc((b->words.count + 1) * sizeof *to);
    int ok = to != NULL && file.about != NULL;
    if (ok && has_both(b, CODE))
        ok = (file.code = make_model(b, CODE, choice->limits[CODE], to)) != NULL;
    if (ok && has_both(b, COMMANDS))
        ok = (file.commands = make_model(b, COMMANDS, choice->limits[COMMANDS], NULL)) != NULL;
    if (ok && has_points(b))
        ok = (file.points = make_points(b, least_points[choice->points], choice->limits[KINDS + choice->points])) != NULL;
    int rc = -1;
    if (!ok)
        complain("out of memory");
    else if (file.code == NULL && file.commands == NULL && file.points == NULL)
        complain("the two sides have nothing to compare: no JavaScript and no install scripts on both");
    else
        rc = model_file_write(b->opt->out_file, &file);
    if (rc == 0)
        print_summary(b, held, choice, &file);
    free(to);
    model_file_free(&file);
    return rc;
}

/* Frees everything b holds. */
static void free_builder(builder *b)
{
    kept_list *const lists[] = {&b->malware, &b->held};
    for (size_t k = 0; k < 2; k++) {
        for (size_t i = 0; i < lists[k]->count; i++)
            free_kept(&lists[k]->items[i]);
        free(lists[k]->items);
    }
    for (int side = 0; side < SIDES; side++) {
        for (size_t i = 0; i < b->sets[side].count; i++)
            free(b->sets[side].items[i].path);
        free(b->sets[side].items);
        free(b->users[side].users);
    }
    for (int kind = 0; kind < KINDS; kind++) {
        free(b->runs[kind].slots);
        index_free(&b->malware_texts[kind]);
        index_free(&b->shared[kind]);
        index_free(&b->seen[kind]);
    }
    words_free(&b->words);
    words_free(&b->telling);
    pool_free(b->pool);
}

int build_light(const light_build_options *opt)
{
    double start = now_seconds();
    builder b = {.opt = opt, .pool = pool_create(opt->nthreads)};
    held_table held = {0};
    limit_choice choice = {0};
    int is_text = opt->view.normalise != 0;
    b.runs[CODE] = (run_table){.bits = is_text ? 16 : 8, .order = opt->order, .most = opt->most_runs};
    b.runs[COMMANDS] = (run_table){.bits = 8, .order = COMMAND_ORDER, .most = opt->most_runs};
    int rc = -1;
    if (b.pool == NULL)
        complain("the threads cannot be started");
    else if (list_sides(&b) == 0 && count_and_choose(&b, &held, &choice) == 0)
        rc = write_model(&b, &held, &choice);
    if (rc == 0)
        fprintf(stderr, "packguard: %s written in %.1f s\n", opt->out_file, now_seconds() - start);
    for (int c = 0; c < CHECKS; c++)
        for (int side = 0; side < SIDES; side++)
            free(held.scores[c][side]);
    free_builder(&b);
    return rc;
}
