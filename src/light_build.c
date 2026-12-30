#include "light_build.h"

#include "count_model.h"
#include "light.h"
#include "message.h"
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
#define GROWTH_STEPS    16
#define POINT_CHOICES   3
#define STARTED_CHECK   (KINDS + POINT_CHOICES)
#define MAP_CHECK       (STARTED_CHECK + 1)
#define CHECKS          (MAP_CHECK + 1)
#define POINTS_SHARE    KINDS
#define STARTED_SHARE   (KINDS + 1)
#define MAP_SHARE       (KINDS + 2)
#define SHARES          (KINDS + 3)
#define ALARM_LEVELS    7
#define ODD_WORD        "?odd"
#define UNFINISHED      ".part"

static const char *const side_names[SIDES] = {"malware", "harmless"};
static const char *const kind_names[KINDS] = {"code", "commands"};
static const double least_points[POINT_CHOICES] = {0.0, 2.0, 4.0};
static const double alarm_levels[ALARM_LEVELS] = {0.1, 0.5, 1.0, 2.0, 3.0, 5.0, 10.0};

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

/* One text of a package that stays in memory: its hash, its symbols and how many, and whether install scripts start it. */
typedef struct {
    uint64_t hash;
    uint16_t *symbols;
    size_t count;
    int is_started;
} kept_text;

/* The texts of one kind that a package holds. */
typedef struct {
    kept_text *items;
    size_t count;
} text_list;

/* A package that stays in memory: its texts of both kinds, its telling words, what it does, and whether it is held back. */
typedef struct {
    text_list texts[KINDS];
    uint32_t *words;
    size_t word_count;
    behaviour_map map;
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
    behaviour_list maps[SIDES];
    side_total totals[KINDS][SIDES];
    size_t unreadable;
} builder;

/* One held-back package under one check: its score, and the size that its limit may rise with. */
typedef struct {
    double score;
    size_t size;
} held_score;

/* The held-back packages of both sides under every check, how many rules flag anyway, and the window a size is compared with. */
typedef struct {
    held_score *scores[CHECKS][SIDES];
    size_t count[SIDES];
    size_t by_rules[SIDES];
    size_t window[CHECKS];
    int exists[CHECKS];
} held_table;

/* The limit a check gets when it may flag some number of harmless packages, which check that is, and whether it is known yet. */
typedef struct {
    size_limit limit;
    int check;
    int is_known;
} share_limit;

/* The search for limits: the packages, the limits found so far for every share and number, and room for harmless scores. */
typedef struct {
    const held_table *held;
    share_limit *found;
    double *room;
} limit_search;

/* How many harmless packages each check may flag, the limits for that, the choice of points, and what they flag together. */
typedef struct {
    size_t shares[SHARES];
    size_limit limits[SHARES];
    int points;
    size_t flagged[SIDES];
} limit_choice;

/* The limits for every share of false alarms, in rising order, and which of them is the usual one. */
typedef struct {
    light_limits items[ALARM_LEVELS + 1];
    size_t count;
    size_t usual;
} limit_levels;

/* One package to measure limits with: where it is, what every check and the rules say, and whether it could be read. */
typedef struct {
    const char *path;
    archive files;
    int in_memory;
    held_score scores[CHECKS];
    int by_rules;
    int failed;
} measure_job;

/* A batch of those that the threads work through, one package after another. */
typedef struct {
    const light_model *model;
    measure_job *jobs;
    size_t count;
    atomic_size_t next;
} measure_batch;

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
static int count_symbols(run_table *t, const uint16_t *s, size_t n, model_side side)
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
    if (read_package_text(&job->text, job->path, job->in_memory ? &job->files : NULL, &view, 1, NULL) != 0)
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
        if (number >= SIDE_WORDS_MOST)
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
    *out = (kept_package){.map = job->text.map, .held = held};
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
        text.is_started = held && is_started_js(trace, relative_to(job->text.code.items[i].path, job->path));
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

/* Adds the map of package to those of a side, unless nothing is in it. Returns 0, or -1 when memory runs out. */
static int count_map(behaviour_list *maps, const kept_package *package)
{
    return package->map.actions != 0 || package->map.facts != 0 ? behaviour_push(maps, &package->map) : 0;
}

/* Counts the texts of a harmless package that are new and that no malware holds, its words and its map. Returns 0 or -1. */
static int count_harmless(builder *b, const kept_package *package)
{
    int has_new_code = 0;
    if (count_map(&b->maps[HARMLESS], package) != 0)
        return -1;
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
static int take_package(builder *b, model_side side, const read_job *job, int held)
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
static int read_side(builder *b, model_side side)
{
    const package_set *set = &b->sets[side];
    const char *root = b->opt->dirs[side];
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
            complain("out of memory, or more than %u different words", (unsigned)SIDE_WORDS_MOST);
            return -1;
        }
        if ((at / BATCH_PACKAGES) % (PROGRESS_EVERY / BATCH_PACKAGES) == 0 || at + n == set->count)
            fprintf(stderr, "packguard: %s: %zu of %zu packages, %zu different runs, %.0f s\n", side_names[side], at + n,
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
 * are cut. The maps of the same packages are listed anew too. Returns 0, or -1
 * when memory runs out.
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
    behaviour_free(&b->maps[MALWARE]);
    for (size_t p = 0; p < count && rc == 0; p++)
        if (with_held || !b->malware.items[p].held)
            rc = count_map(&b->maps[MALWARE], &b->malware.items[p]);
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

/*
 * Returns what side counted of kind as the counts of a file, or NULL when
 * memory runs out. to receives for each word of b its place among the words of
 * the file, when it has words. Runs that both sides together counted fewer
 * than least_count times are left out; a run is counted at least as often as
 * every longer one that starts with it, so no run is left without its context.
 */
static side_counts *make_side(const builder *b, text_kind kind, model_side side, uint16_t *to)
{
    const run_table *t = &b->runs[kind];
    int has_words = kind == CODE && b->opt->view.normalise;
    uint64_t least = kind == CODE && b->opt->least_count > 1 ? b->opt->least_count : 1;
    size_t kept = 0, n = 0;
    for (size_t i = 0; i < t->cap; i++)
        kept += t->slots[i].count[side] > 0 && both_counts(&t->slots[i]) >= least;
    side_counts *out = calloc(1, sizeof *out);
    run_count *runs = malloc((kept + 1) * sizeof *runs);
    byte_writer w = {0};
    int ok = out != NULL && runs != NULL && (!has_words || (out->words = sort_words(&b->words, to)) != NULL);
    if (ok) {
        out->word_count = has_words ? b->words.count : COUNT_MODEL_BYTES;
        out->order = t->order;
        out->window = kind == CODE ? b->opt->window : COMMAND_WINDOW;
        out->runs = kept;
        unsigned bits = out->word_count > COUNT_MODEL_BYTE_WORDS ? 16 : 8;
        for (size_t i = 0; i < t->cap; i++) {
            if (t->slots[i].count[side] == 0 || both_counts(&t->slots[i]) < least)
                continue;
            runs[n] = t->slots[i];
            runs[n++].run = renumber(t->slots[i].run, t->bits, has_words ? to : NULL, bits);
        }
        qsort(runs, n, sizeof *runs, compare_runs);
        for (size_t i = 0; i < n; i++) {
            put_number(&w, runs[i].run - (i > 0 ? runs[i - 1].run : 0));
            put_number(&w, runs[i].count[side]);
        }
        if (w.data == NULL)
            w.data = malloc(1);
        ok = !w.failed && w.data != NULL;
    }
    free(runs);
    if (!ok) {
        free(w.data);
        free_side_counts(out);
        return NULL;
    }
    out->table = w.data;
    out->table_bytes = w.len;
    return out;
}

/* Returns how many packages of side use telling word i of b. */
static size_t users_of(const builder *b, model_side side, size_t i)
{
    return i < b->users[side].cap ? b->users[side].users[i] : 0;
}

/* Returns the points of telling word i of b, as points_between() gives them. */
static double points_of(const builder *b, size_t i)
{
    return points_between(users_of(b, MALWARE, i), b->users[MALWARE].packages, users_of(b, HARMLESS, i),
                          b->users[HARMLESS].packages);
}

/* Returns the telling words that packages of side use as the words of a file, or NULL when memory runs out. */
static side_words *make_words(const builder *b, model_side side)
{
    word_list used = {0};
    side_words *out = calloc(1, sizeof *out);
    uint16_t *to = malloc((b->telling.count + 1) * sizeof *to);
    int ok = out != NULL && to != NULL && b->telling.count <= SIDE_WORDS_MOST;
    for (size_t i = 0; i < b->telling.count && ok; i++) {
        const char *word = b->telling.items[i];
        if (users_of(b, side, i) > 0)
            ok = word_number(&used, word, strlen(word), hash_of(word, strlen(word))) != SIZE_MAX;
    }
    if (ok) {
        out->users = malloc((used.count + 1) * sizeof *out->users);
        out->words = sort_words(&used, to);
        ok = out->users != NULL && out->words != NULL;
    }
    for (size_t i = 0, n = 0; i < b->telling.count && ok; i++)
        if (users_of(b, side, i) > 0)
            out->users[to[n++]] = (uint32_t)users_of(b, side, i);
    if (ok) {
        out->count = used.count;
        out->packages = b->users[side].packages;
    } else if (out != NULL) {
        free(out->words);
        free(out->users);
        free(out);
        out = NULL;
    }
    free(to);
    words_free(&used);
    return out;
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

/*
 * Scores the texts of a package with model, whose windows have window tokens:
 * all of them into best, and into started the highest started_score() of those
 * that install scripts start. to moves the symbols, unless it is NULL.
 * Returns 0, or -1 when memory runs out.
 */
static int score_texts(const count_model *model, const text_list *texts, const uint16_t *to, size_t window,
                       count_window *best, double *started)
{
    for (size_t i = 0; i < texts->count; i++) {
        const kept_text *text = &texts->items[i];
        uint16_t *moved = to != NULL ? malloc((text->count + 1) * sizeof *moved) : NULL;
        if (to != NULL && moved == NULL)
            return -1;
        for (size_t k = 0; to != NULL && k < text->count; k++)
            moved[k] = to[text->symbols[k]];
        count_window own = {.score = -INFINITY};
        int rc = count_model_score_symbols(model, to != NULL ? moved : text->symbols, text->count, &own);
        free(moved);
        if (rc < 0)
            return -1;
        keep_window(best, &own);
        if (text->is_started)
            *started = fmax(*started, started_score(&own, window));
    }
    return 0;
}

/*
 * Fills file with what side counted: its counts, its telling words, its maps
 * and how code was read. to receives the places of the words of b, when code has
 * words. Returns 0, or -1 when memory runs out; free file in both cases.
 */
static int make_file(const builder *b, model_side side, uint16_t *to, side_file *file)
{
    *file = (side_file){.side = side, .view = b->opt->view};
    for (int kind = 0; kind < KINDS; kind++)
        if (b->totals[kind][side].symbols > 0 && (file->counts[kind] = make_side(b, kind, side, to)) == NULL)
            return -1;
    if (b->opt->view.fixed_names && b->users[side].packages > 0 && (file->words = make_words(b, side)) == NULL)
        return -1;
    for (size_t i = 0; i < b->maps[side].count; i++)
        if (behaviour_push(&file->maps, &b->maps[side].items[i]) != 0)
            return -1;
    return 0;
}

/* Scores every held-back package of both sides with every check, counted without them, into out. Returns 0 or -1. */
static int score_held(const builder *b, held_table *out)
{
    const light_limits none = {0};
    side_file files[SIDES] = {{0}, {0}};
    light_model joined = {0};
    uint16_t *to = malloc((b->words.count + 1) * sizeof *to);
    int rc = to == NULL ? -1 : 0;
    for (int side = 0; side < SIDES && rc == 0; side++)
        rc = make_file(b, side, to, &files[side]);
    if (rc == 0 && (has_both(b, CODE) || has_both(b, COMMANDS) || has_points(b)))
        rc = light_open_sides(&joined, &files[MALWARE], &files[HARMLESS], &none);
    for (int side = 0; side < SIDES; side++)
        side_file_free(&files[side]);
    const count_model *const models[KINDS] = {joined.code, joined.commands};
    for (int kind = 0; kind < KINDS; kind++) {
        out->exists[kind] = models[kind] != NULL;
        out->window[kind] = kind == CODE ? b->opt->window : COMMAND_WINDOW;
    }
    for (int c = KINDS; c < CHECKS; c++) {
        out->exists[c] = c == STARTED_CHECK ? joined.code != NULL : c == MAP_CHECK ? joined.has_maps : has_points(b);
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
            double started = -INFINITY;
            for (int kind = 0; kind < KINDS && rc == 0; kind++) {
                const uint16_t *move = kind == CODE && b->opt->view.normalise ? to : NULL;
                if (models[kind] != NULL)
                    rc = score_texts(models[kind], &package->texts[kind], move, out->window[kind], &best[kind], &started);
                out->scores[kind][side][at] = (held_score){best[kind].score, best[kind].total};
            }
            out->scores[STARTED_CHECK][side][at] = (held_score){started, 0};
            double like = joined.has_maps && package->texts[CODE].count > 0
                              ? behaviour_likeness(&package->map, &joined.maps[MALWARE], &joined.maps[HARMLESS]) : -INFINITY;
            out->scores[MAP_CHECK][side][at] = (held_score){like, best[CODE].total};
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
    light_close(&joined);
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
    double step = c == MAP_CHECK ? 0.004 : c < KINDS ? 0.02 : 0.1;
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

/*
 * Returns the limit that a share gets when it may flag most of the held-back
 * harmless packages. The share of the points has several checks: of these the
 * one that catches the most malware counts, and of equal ones the one with the
 * fewest words.
 */
static const share_limit *limit_for(const limit_search *search, int share, size_t most)
{
    const held_table *held = search->held;
    share_limit *out = &search->found[(size_t)share * (held->count[HARMLESS] + 1) + most];
    int first = share < POINTS_SHARE ? share : share == POINTS_SHARE ? KINDS : share == STARTED_SHARE ? STARTED_CHECK : MAP_CHECK;
    int end = share == POINTS_SHARE ? STARTED_CHECK : first + 1;
    size_t most_caught = 0;
    if (out->is_known)
        return out;
    *out = (share_limit){.check = first, .is_known = 1};
    for (int c = first; c < end; c++) {
        size_t caught = 0;
        size_limit limit = held->exists[c] ? find_limit(held, c, most, search->room, &caught) : (size_limit){0.0, 0.0};
        if (caught >= most_caught) {
            out->limit = limit;
            out->check = c;
            most_caught = caught;
        }
    }
    return out;
}

/* Fills the rest of choice, whose shares are set: their limits, and how many held-back packages of each side those flag. */
static void fill_choice(const limit_search *search, limit_choice *choice)
{
    const held_table *held = search->held;
    int checks[SHARES];
    for (int s = 0; s < SHARES; s++) {
        const share_limit *found = limit_for(search, s, choice->shares[s]);
        choice->limits[s] = found->limit;
        checks[s] = found->check;
    }
    choice->points = checks[POINTS_SHARE] - KINDS;
    for (int side = 0; side < SIDES; side++) {
        choice->flagged[side] = held->by_rules[side];
        for (size_t i = 0; i < held->count[side]; i++) {
            int flagged = 0;
            for (int s = 0; s < SHARES; s++)
                if (held->exists[checks[s]])
                    flagged |= is_above(held->scores[checks[s]][side][i], choice->limits[s], held->window[checks[s]]);
            choice->flagged[side] += (size_t)flagged;
        }
    }
}

/* Returns 1 when a flags at most allowed harmless packages and catches more malware than b, otherwise 0. */
static int is_better(const limit_choice *a, const limit_choice *b, size_t allowed)
{
    return a->flagged[HARMLESS] <= allowed && a->flagged[MALWARE] > b->flagged[MALWARE];
}

/* Returns the best choice that is one step away from now: one share gets step more, and another one step less or none does. */
static limit_choice best_step(const limit_search *search, const limit_choice *now, size_t step, size_t allowed)
{
    limit_choice best = *now;
    for (int up = 0; up < SHARES; up++)
        for (int down = 0; down <= SHARES; down++) {
            limit_choice next = *now;
            size_t left = search->held->count[HARMLESS] - next.shares[up];
            if (down == up)
                continue;
            next.shares[up] += step < left ? step : left;
            if (down < SHARES)
                next.shares[down] -= step < next.shares[down] ? step : next.shares[down];
            fill_choice(search, &next);
            if (is_better(&next, &best, allowed))
                best = next;
        }
    return best;
}

/*
 * Chooses the limits of all checks for alarms percent of false alarms. It
 * begins with the same number of harmless packages for every check, the
 * highest one at which all together flag no more than alarms percent, or with
 * the choice in out, that of a stricter level, when it catches more. Then it
 * moves numbers from one check to another, in ever smaller steps, as long as
 * more malware is caught.
 */
static void choose_limits(const limit_search *search, double alarms, limit_choice *out)
{
    size_t allowed = (size_t)floor((double)search->held->count[HARMLESS] * alarms / 100.0 + 1e-9);
    for (size_t low = 0, high = allowed; low <= high;) {
        limit_choice next = {0};
        size_t middle = low + (high - low) / 2;
        for (int s = 0; s < SHARES; s++)
            next.shares[s] = middle;
        fill_choice(search, &next);
        if (is_better(&next, out, allowed))
            *out = next;
        if (next.flagged[HARMLESS] <= allowed)
            low = middle + 1;
        else if (middle == 0)
            break;
        else
            high = middle - 1;
    }
    for (size_t step = allowed / 4 > 0 ? allowed / 4 : 1; step > 0;) {
        limit_choice next = best_step(search, out, step, allowed);
        if (is_better(&next, out, allowed))
            *out = next;
        else
            step /= 2;
    }
}

/*
 * Chooses the limits for each of alarm_levels and for alarms percent, which
 * is the usual one. Returns 0, or -1 when memory runs out.
 */
static int choose_levels(const held_table *held, double alarms, limit_levels *out)
{
    limit_search search = {.held = held};
    limit_choice choice = {0};
    *out = (limit_levels){0};
    search.found = calloc(SHARES * (held->count[HARMLESS] + 1), sizeof *search.found);
    search.room = malloc((held->count[HARMLESS] + 1) * sizeof *search.room);
    int rc = search.found == NULL || search.room == NULL ? -1 : 0;
    if (rc == 0)
        fill_choice(&search, &choice);
    for (int i = 0, is_in = 0; rc == 0 && (i < ALARM_LEVELS || !is_in);) {
        int is_next = !is_in && (i == ALARM_LEVELS || alarms <= alarm_levels[i]);
        double level = is_next ? alarms : alarm_levels[i];
        choose_limits(&search, level, &choice);
        i += !is_next || (i < ALARM_LEVELS && alarms == alarm_levels[i]);
        is_in |= is_next;
        out->usual = is_next ? out->count : out->usual;
        out->items[out->count++] = (light_limits){
            .alarms = level,
            .checks = {choice.limits[CODE], choice.limits[COMMANDS]},
            .points = choice.limits[POINTS_SHARE],
            .least_points = least_points[choice.points],
            .started = choice.limits[STARTED_SHARE],
            .map = choice.limits[MAP_SHARE],
            .malware = (uint32_t)held->count[MALWARE],
            .caught = (uint32_t)choice.flagged[MALWARE],
            .harmless = (uint32_t)held->count[HARMLESS],
            .flagged = (uint32_t)choice.flagged[HARMLESS],
        };
    }
    free(search.found);
    free(search.room);
    return rc;
}

/* Prints the limits and what they do among the packages they were measured on to stderr. */
static void print_levels(const held_table *held, const limit_levels *levels)
{
    for (size_t i = 0; i < levels->count; i++) {
        const light_limits *at = &levels->items[i];
        fprintf(stderr, "packguard: limits for %.4g%%%s: %" PRIu32 " of %" PRIu32 " malware packages caught, %" PRIu32 " of %"
                PRIu32 " harmless ones flagged\n", at->alarms, i == levels->usual ? " (usual)" : "", at->caught, at->malware,
                at->flagged, at->harmless);
    }
    if (held->by_rules[MALWARE] + held->by_rules[HARMLESS] > 0)
        fprintf(stderr, "packguard: of these, the rules alone flag %zu malware and %zu harmless packages\n",
                held->by_rules[MALWARE], held->by_rules[HARMLESS]);
    for (int kind = 0; kind < KINDS; kind++)
        if (held->exists[kind])
            fprintf(stderr, "packguard: %s: usual limit %.4f, rising by %.2f per doubling\n", kind_names[kind],
                    levels->items[levels->usual].checks[kind].threshold, levels->items[levels->usual].checks[kind].growth);
        else
            fprintf(stderr, "packguard: warning: %s: not on both sides, so there is no check for it\n", kind_names[kind]);
    if (held->exists[STARTED_CHECK])
        fprintf(stderr, "packguard: code started by install scripts: usual limit %.4f\n",
                levels->items[levels->usual].started.threshold);
    if (held->exists[MAP_CHECK])
        fprintf(stderr, "packguard: behaviour: usual limit %.4f, rising by %.3f per doubling\n",
                levels->items[levels->usual].map.threshold, levels->items[levels->usual].map.growth);
    if (held->count[MALWARE] < FEW_HELD || held->count[HARMLESS] < FEW_HELD)
        fprintf(stderr, "packguard: warning: the limits were measured on fewer than %u packages of a side, so they are a guess\n",
                FEW_HELD);
}

/* Appends formatted text to w. */
static void add_text(text_writer *w, const char *format, ...)
{
    va_list args, again;
    va_start(args, format);
    va_copy(again, args);
    int n = vsnprintf(NULL, 0, format, args);
    va_end(args);
    if (n >= 0 && !w->failed && w->len + (size_t)n + 1 > w->cap) {
        size_t cap = (w->cap ? w->cap * 2 : 1024) + (size_t)n;
        char *more = realloc(w->text, cap);
        if (more != NULL) {
            w->text = more;
            w->cap = cap;
        } else {
            w->failed = 1;
        }
    }
    if (n < 0 || w->failed)
        w->failed = 1;
    else
        w->len += (size_t)vsnprintf(w->text + w->len, w->cap - w->len, format, again);
    va_end(again);
}

/* Returns what the file of side says about itself as a malloc'd JSON object, or NULL when memory runs out. */
static char *describe(const builder *b, model_side side)
{
    static const char *const views[] = {"raw", "normalised", "ast"}, *const cleans[] = {"off", "only", "both"};
    const light_build_options *opt = b->opt;
    text_writer w = {0};
    add_text(&w, "{\"side\": \"%s\", \"together\": %d, \"view\": \"%s\", \"fixed_names\": %d, \"clean\": \"%s\", \"order\": %d, "
             "\"window\": %zu, \"least_count\": %zu, \"most_runs\": %zu, \"dropped_up_to\": %" PRIu64 ", \"packages\": %zu",
             side_names[side], opt->dirs[MALWARE] != NULL && opt->dirs[HARMLESS] != NULL, views[opt->view.normalise],
             opt->view.fixed_names, cleans[opt->view.clean], opt->order, opt->window, opt->least_count, opt->most_runs,
             b->runs[CODE].dropped, b->sets[side].count);
    for (int kind = 0; kind < KINDS; kind++) {
        const side_total *t = &b->totals[kind][side];
        add_text(&w, ", \"%s\": {\"packages\": %zu, \"texts\": %zu, \"symbols\": %" PRIu64 ", \"on_both_sides\": %zu}",
                 kind_names[kind], t->packages, t->texts, t->symbols, t->shared);
    }
    add_text(&w, ", \"maps\": %zu, \"unreadable\": %zu}", b->maps[side].count, b->unreadable);
    if (w.failed) {
        free(w.text);
        return NULL;
    }
    return w.text;
}

/* Prints what was counted for file to stderr. */
static void print_counts(const builder *b, const side_file *file)
{
    for (int kind = 0; kind < KINDS; kind++) {
        const side_total *t = &b->totals[kind][file->side];
        const side_counts *counts = file->counts[kind];
        fprintf(stderr, "packguard: %s: %s: %" PRIu64 " pieces of %zu packages, %zu runs in %zu bytes, %zu files on both "
                "sides left out\n", side_names[file->side], kind_names[kind], t->symbols, t->packages,
                counts != NULL ? counts->runs : 0, counts != NULL ? counts->table_bytes : 0, t->shared);
        if (b->runs[kind].dropped > 0)
            fprintf(stderr, "packguard: %s: more than %zu different runs, so rare ones, seen up to %" PRIu64
                    " times, were dropped on the way\n", kind_names[kind], b->runs[kind].most, b->runs[kind].dropped);
    }
    fprintf(stderr, "packguard: %s: maps of what %zu packages do\n", side_names[file->side], file->maps.count);
}

/* Lists the packages in dir, or in files below that name. Returns 0, or -1 (with a message) when there are none. */
static int list_packages(package_set *set, const char *dir, const archive *files)
{
    set->files = files;
    if (files != NULL ? list_zips(set, dir) != 0 : list_folder(set, dir, 1) < 0)
        return -1;
    if (set->count > 0)
        return 0;
    complain("%s: no packages found", dir);
    return -1;
}

/* Lists the packages of the sides to count and, when that is both, holds some back. Returns 0, or -1 (with a message). */
static int list_sides(builder *b)
{
    int is_pair = b->opt->dirs[MALWARE] != NULL && b->opt->dirs[HARMLESS] != NULL;
    for (int side = 0; side < SIDES; side++) {
        package_set *set = &b->sets[side];
        if (b->opt->dirs[side] == NULL)
            continue;
        if (list_packages(set, b->opt->dirs[side], b->opt->files[side]) != 0)
            return -1;
        size_t one_in = set->count / HOLD_MOST > HOLD_ONE_IN ? set->count / HOLD_MOST : HOLD_ONE_IN;
        for (size_t i = 0; i < set->count; i++)
            set->items[i].held = is_pair && set->items[i].name % one_in == 0;
    }
    return 0;
}

/* Counts both sides without the held-back packages, chooses the limits on those, and counts them too. Returns 0 or -1. */
static int count_and_choose(builder *b, held_table *held, limit_levels *levels)
{
    if (read_side(b, MALWARE) != 0 || read_side(b, HARMLESS) != 0)
        return -1;
    int rc = count_malware(b, 0);
    if (rc == 0)
        rc = score_held(b, held);
    if (rc == 0)
        rc = choose_levels(held, b->opt->alarms, levels);
    for (size_t p = 0; p < b->held.count && rc == 0; p++)
        rc = count_harmless(b, &b->held.items[p]);
    if (rc == 0)
        rc = count_malware(b, 1);
    if (rc != 0)
        complain("out of memory");
    return rc;
}

/* Counts the only side that b was given, all packages of it. Returns 0 or -1. */
static int count_alone(builder *b)
{
    if (b->opt->dirs[HARMLESS] != NULL)
        return read_side(b, HARMLESS);
    if (read_side(b, MALWARE) != 0)
        return -1;
    if (count_malware(b, 1) == 0)
        return 0;
    complain("out of memory");
    return -1;
}

/* Puts copies of levels, measured with the harmless file of this checksum, into file. Returns 0, or -1 without memory. */
static int set_limits(side_file *file, const limit_levels *levels, uint64_t harmless)
{
    light_limits *copy = malloc((levels->count + 1) * sizeof *copy);
    if (copy == NULL) {
        complain("out of memory");
        return -1;
    }
    memcpy(copy, levels->items, levels->count * sizeof *copy);
    free(file->limits);
    file->limits = copy;
    file->limit_count = levels->count;
    file->usual = levels->usual;
    file->partner = harmless;
    return 0;
}

/*
 * Writes the file of every side that was counted, the harmless one first,
 * because the malware file names it next to its limits.
 * Returns 0, or -1 (with a message) on failure.
 */
static int write_sides(const builder *b, const held_table *held, const limit_levels *levels)
{
    int is_pair = b->opt->dirs[MALWARE] != NULL && b->opt->dirs[HARMLESS] != NULL;
    uint16_t *to = malloc((b->words.count + 1) * sizeof *to);
    uint64_t harmless = 0;
    int rc = 0;
    if (is_pair && !has_both(b, CODE) && !has_both(b, COMMANDS) && !has_points(b)) {
        complain("the two sides have nothing to compare: no JavaScript and no install scripts on both");
        rc = -1;
    }
    for (int side = SIDES; side-- > 0 && rc == 0;) {
        if (b->opt->dirs[side] == NULL)
            continue;
        side_file file = {0};
        if (to == NULL || make_file(b, side, to, &file) != 0 || (file.about = describe(b, side)) == NULL) {
            complain("out of memory");
            rc = -1;
        } else if (file.counts[CODE] == NULL && file.counts[COMMANDS] == NULL) {
            complain("%s: no JavaScript and no install scripts in these packages", b->opt->dirs[side]);
            rc = -1;
        }
        if (rc == 0 && is_pair && side == MALWARE)
            rc = set_limits(&file, levels, harmless);
        if (rc == 0)
            rc = side_file_write(b->opt->out_files[side], &file);
        if (rc == 0) {
            print_counts(b, &file);
            fprintf(stderr, "packguard: %s written\n", b->opt->out_files[side]);
        }
        harmless = file.checksum;
        side_file_free(&file);
    }
    if (rc == 0 && is_pair)
        print_levels(held, levels);
    free(to);
    return rc;
}

/* Frees the packages of set. */
static void free_set(package_set *set)
{
    for (size_t i = 0; i < set->count; i++)
        free(set->items[i].path);
    free(set->items);
    *set = (package_set){0};
}

/* Frees the scores in held. */
static void free_held(held_table *held)
{
    for (int c = 0; c < CHECKS; c++)
        for (int side = 0; side < SIDES; side++)
            free(held->scores[c][side]);
    *held = (held_table){0};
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
        free_set(&b->sets[side]);
        free(b->users[side].users);
        behaviour_free(&b->maps[side]);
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
    limit_levels levels = {0};
    int is_text = opt->view.normalise != 0, is_pair = opt->dirs[MALWARE] != NULL && opt->dirs[HARMLESS] != NULL;
    b.runs[CODE] = (run_table){.bits = is_text ? 16 : 8, .order = opt->order, .most = opt->most_runs};
    b.runs[COMMANDS] = (run_table){.bits = 8, .order = COMMAND_ORDER, .most = opt->most_runs};
    int rc = -1;
    if (b.pool == NULL)
        complain("the threads cannot be started");
    else if (list_sides(&b) == 0 && (is_pair ? count_and_choose(&b, &held, &levels) : count_alone(&b)) == 0)
        rc = write_sides(&b, &held, &levels);
    if (rc == 0)
        fprintf(stderr, "packguard: done in %.1f s\n", now_seconds() - start);
    free_held(&held);
    free_builder(&b);
    return rc;
}

/*
 * Reads one package and stores what every check of model says about it in job. A
 * package that the rules flag has no scores, because no limit changes anything
 * for it. Returns 0 or -1.
 */
static int measure_package(const light_model *model, measure_job *job)
{
    package_text text = {0};
    light_verdict verdict = {0};
    int rc = light_read(model, &text, job->path, job->in_memory ? &job->files : NULL);
    if (rc == 0)
        rc = light_judge(model, &text, job->path, &verdict);
    if (rc == 0) {
        const word_points_data *points = model->file.points;
        job->scores[CODE] = (held_score){verdict.code.score, verdict.code.total};
        job->scores[COMMANDS] = (held_score){verdict.commands.score, verdict.commands.total};
        job->scores[STARTED_CHECK] = (held_score){verdict.started_score, 0};
        job->scores[MAP_CHECK] = (held_score){verdict.has_code ? verdict.map_score : -INFINITY, verdict.code.total};
        for (int c = 0; c < POINT_CHOICES; c++) {
            double sum = verdict.has_code ? 0.0 : -INFINITY;
            for (size_t i = 0; points != NULL && i < points->count; i++)
                sum += verdict.words[i] && points->points[i] >= least_points[c] ? points->points[i] : 0.0;
            job->scores[KINDS + c] = (held_score){sum, verdict.code.total};
        }
        job->by_rules = verdict.rules_flagged;
        for (int c = 0; c < CHECKS && job->by_rules; c++)
            job->scores[c] = (held_score){-INFINITY, 0};
    }
    free_light_verdict(&verdict);
    free_package_text(&text);
    return rc;
}

/* Pool body: measures one package of the batch after another. */
static void measure_worker(void *arg, size_t worker)
{
    measure_batch *batch = arg;
    (void)worker;
    for (size_t i; (i = atomic_fetch_add(&batch->next, 1)) < batch->count;)
        if (!batch->jobs[i].failed)
            batch->jobs[i].failed = measure_package(batch->model, &batch->jobs[i]) != 0;
}

/* Scores all packages of set, which are below root, with every check of model into held. Returns 0, or -1 (with a message). */
static int measure_side(const light_model *model, thread_pool *pool, const package_set *set, const char *root, model_side side,
                        held_table *held)
{
    for (int c = 0; c < CHECKS; c++)
        if ((held->scores[c][side] = malloc((set->count + 1) * sizeof **held->scores[c])) == NULL) {
            complain("out of memory");
            return -1;
        }
    for (size_t at = 0; at < set->count; at += BATCH_PACKAGES) {
        size_t n = set->count - at < BATCH_PACKAGES ? set->count - at : BATCH_PACKAGES;
        measure_batch batch = {.model = model, .jobs = calloc(n, sizeof *batch.jobs), .count = n};
        if (batch.jobs == NULL) {
            complain("out of memory");
            return -1;
        }
        for (size_t i = 0; i < n; i++) {
            measure_job *job = &batch.jobs[i];
            job->path = set->items[at + i].path;
            job->in_memory = set->files != NULL;
            if (job->in_memory)
                job->failed = load_from_zip(set, &set->items[at + i], root, &job->files) != 0;
        }
        atomic_init(&batch.next, 0);
        pool_run(pool, measure_worker, &batch);
        for (size_t i = 0; i < n; i++) {
            if (batch.jobs[i].failed)
                fprintf(stderr, "packguard: warning: %s cannot be read and is left out\n", batch.jobs[i].path);
            for (int c = 0; c < CHECKS && !batch.jobs[i].failed; c++)
                held->scores[c][side][held->count[side]] = batch.jobs[i].scores[c];
            held->count[side] += !batch.jobs[i].failed;
            held->by_rules[side] += (size_t)batch.jobs[i].by_rules;
            archive_free(&batch.jobs[i].files);
        }
        free(batch.jobs);
        if ((at / BATCH_PACKAGES) % (PROGRESS_EVERY / BATCH_PACKAGES) == 0 || at + n == set->count)
            fprintf(stderr, "packguard: %s: %zu of %zu packages measured\n", side_names[side], at + n, set->count);
    }
    return 0;
}

/* Measures the limits for the two files with the packages of opt. Returns 0, or -1 (with a message). */
static int measure_levels(const light_limits_options *opt, const side_file files[SIDES], held_table *held, limit_levels *levels)
{
    const light_limits none = {0};
    light_model model;
    if (light_open_sides(&model, &files[MALWARE], &files[HARMLESS], &none) != 0)
        return -1;
    held->exists[CODE] = model.code != NULL;
    held->exists[COMMANDS] = model.commands != NULL;
    held->window[CODE] = model.code != NULL ? model.file.code->window : 1;
    held->window[COMMANDS] = model.commands != NULL ? model.file.commands->window : 1;
    for (int c = KINDS; c < CHECKS; c++) {
        held->exists[c] = c == STARTED_CHECK ? model.has_started : c == MAP_CHECK ? model.has_maps : model.file.points != NULL;
        held->window[c] = held->window[CODE];
    }
    thread_pool *pool = pool_create(opt->nthreads);
    int rc = pool == NULL ? -1 : 0;
    if (rc != 0)
        complain("the threads cannot be started");
    for (int side = 0; side < SIDES && rc == 0; side++) {
        package_set set = {0};
        rc = list_packages(&set, opt->dirs[side], opt->files[side]);
        if (rc == 0)
            rc = measure_side(&model, pool, &set, opt->dirs[side], side, held);
        free_set(&set);
    }
    if (rc == 0 && (rc = choose_levels(held, opt->alarms, levels)) != 0)
        complain("out of memory");
    pool_free(pool);
    light_close(&model);
    return rc;
}

int measure_light(const light_limits_options *opt)
{
    side_file files[SIDES] = {{0}, {0}};
    held_table held = {0};
    limit_levels levels = {0};
    int rc = 0, has[SIDES] = {0};
    for (int i = 0; i < 2 && rc == 0; i++) {
        side_file file;
        rc = side_file_read(opt->models[i], &file);
        if (rc != 0)
            break;
        if (has[file.side]) {
            complain("%s and %s are both %s files: limits need one of each", opt->models[0], opt->models[1],
                     side_names[file.side]);
            side_file_free(&file);
            rc = -1;
            break;
        }
        has[file.side] = 1;
        files[file.side] = file;
    }
    if (rc == 0)
        rc = measure_levels(opt, files, &held, &levels);
    if (rc == 0)
        rc = set_limits(&files[MALWARE], &levels, files[HARMLESS].checksum);
    if (rc == 0)
        rc = side_file_write(opt->out_file, &files[MALWARE]);
    if (rc == 0) {
        print_levels(&held, &levels);
        fprintf(stderr, "packguard: %s written\n", opt->out_file);
    }
    free_held(&held);
    side_file_free(&files[MALWARE]);
    side_file_free(&files[HARMLESS]);
    return rc;
}

int merge_light(char *const *paths, size_t count, const char *out_file)
{
    side_file sum = {0};
    text_writer about = {0};
    int rc = side_file_read(paths[0], &sum);
    add_text(&about, "{\"side\": \"%s\", \"merged\": [%s", side_names[sum.side], rc == 0 ? sum.about : "");
    for (size_t i = 1; i < count && rc == 0; i++) {
        side_file more;
        rc = side_file_read(paths[i], &more);
        if (rc != 0)
            break;
        rc = side_files_merge(&sum, &more);
        add_text(&about, ", %s", more.about);
        side_file_free(&more);
    }
    add_text(&about, "]}");
    if (rc == 0 && about.failed) {
        complain("out of memory");
        rc = -1;
    }
    if (rc == 0) {
        free(sum.about);
        sum.about = about.text;
        about.text = NULL;
        rc = side_file_write(out_file, &sum);
    }
    if (rc == 0)
        fprintf(stderr, "packguard: %s written, %zu files merged\n", out_file, count);
    free(about.text);
    side_file_free(&sum);
    return rc;
}
