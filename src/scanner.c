#include "scanner.h"

#include "ast_view.h"
#include "boilerplate.h"
#include "clean.h"
#include "compresser.h"
#include "manifest.h"
#include "message.h"
#include "normalise.h"
#include "platform.h"
#include "prefilter.h"

#include <errno.h>
#include <float.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WORK_BLOCK   64u
#define SCORE_BLOCK  16u
#define SCRIPTS_FILE "install_scripts.txt"
#define CLEAN_MARK   "#clean"

_Static_assert(COMPRESS_DICT_SIZE >= 2u * SPLIT_THRESHOLD,
               "the LZMA dictionary must hold a whole reference chunk and a whole target chunk");

/* Work shared by all threads in one parallel pass over the references. */
typedef struct {
    ref_chunk *refs;
    size_t count;
    atomic_size_t next;
    atomic_int failed;
    const file_chunk *target;
    size_t target_csize;
    size_t group_count;
    const ref_holder *extra_holders;
    ref_holder hidden;
    int want_groups;
    const size_t *subset;
    uint32_t *digests;
    uint32_t *digest_len;
    const size_t *digest_first;
    const lzjd_index *index;
    uint32_t *slots;
    const char *step;
    const struct scan_worker *reporter;
} pass;

/* A file to read: its path for messages and reports, and its place in from unless it is on disk. */
typedef struct {
    const char *path;
    const archive *from;
    size_t index;
} input_file;

/* A holder of a dropped copy of the kept reference chunk at index kept. */
typedef struct {
    size_t kept;
    ref_holder holder;
} extra_pair;

/* One pool thread's own encoder, LZJD scratch, ranking buffers and best results. */
struct scan_worker {
    compressor comp;
    pass *work;
    chunk_score best;
    double *group_best;
    lzjd_builder builder;
    lzjd_query query;
    size_t *subset;
};

/* A run of pass body on every pool thread. */
typedef struct {
    reference_set *set;
    pass *work;
    void *(*body)(void *);
} pass_job;

/* Target chunks that the pool threads take one at a time and score on their own. */
typedef struct {
    reference_set *set;
    const file_chunk *const *chunks;
    size_t count;
    const ref_holder *hidden;
    chunk_score *out;
    double *group_best;
    double *seconds;
    atomic_size_t next;
    atomic_int failed;
} chunk_batch;

/* The group or package name of one reference file, used only while numbering them. */
typedef struct {
    char *text;
    size_t file;
} file_label;

static const ref_holder hide_nothing = {SIZE_MAX, SIZE_MAX};

/* A reference chunk with its content hash, used only while removing repeats. */
typedef struct {
    uint64_t hash;
    size_t index;
    const file_chunk *chunk;
} chunk_key;

/* Returns 1 if name ends in .js, .cjs or .mjs, otherwise 0. */
static int is_js(const char *name)
{
    static const char *const exts[] = {".js", ".cjs", ".mjs"};
    size_t len = strlen(name);
    for (size_t i = 0; i < sizeof exts / sizeof exts[0]; i++) {
        size_t elen = strlen(exts[i]);
        if (len > elen && strcmp(name + len - elen, exts[i]) == 0)
            return 1;
    }
    return 0;
}

/*
 * Reads the whole of file into a malloc'd buffer and stores its size in *len.
 * Returns NULL on failure (with a message).
 */
static unsigned char *read_input(const input_file *file, size_t *len)
{
    if (file->from != NULL)
        return archive_read(file->from, file->index, len);
    unsigned char *data = read_file(file->path, len);
    if (data == NULL)
        complain("%s: %s", file->path, strerror(errno));
    return data;
}

/* Returns 1 if the last component of path is exactly name, otherwise 0. */
static int has_name(const char *path, const char *name)
{
    size_t len = strlen(path);
    size_t start = len;
    while (start > 0 && !is_path_sep(path[start - 1]))
        start--;
    return strcmp(path + start, name) == 0;
}

/*
 * Appends path and its chunks to list, taking ownership of chunks.
 * Chunk lists with no chunks are freed and not added.
 * Returns 0 on success, -1 on failure.
 */
static int add_chunks(file_list *list, const char *path, chunk_list chunks, file_kind kind)
{
    if (chunks.count == 0) {
        free_chunks(&chunks);
        return 0;
    }
    if (list->count == list->cap) {
        size_t cap = list->cap ? list->cap * 2 : 1024;
        loaded_file *bigger = realloc(list->items, cap * sizeof *bigger);
        if (bigger == NULL) {
            free_chunks(&chunks);
            return -1;
        }
        list->items = bigger;
        list->cap = cap;
    }
    size_t len = strlen(path) + 1;
    char *copy = malloc(len);
    if (copy == NULL) {
        free_chunks(&chunks);
        return -1;
    }
    memcpy(copy, path, len);
    list->items[list->count] = (loaded_file){copy, chunks, kind, chunks.file_size, list->count, {{0}, 0}};
    list->count++;
    return 0;
}

/*
 * Splits len bytes of buf (taking ownership of it), with content-defined
 * chunking when use_cdc is nonzero, and appends them to list under path.
 * Returns 0 on success, -1 on failure.
 */
static int add_buffer(file_list *list, const char *path, unsigned char *buf, size_t len, file_kind kind,
                      int use_cdc)
{
    chunk_list chunks;
    int rc = use_cdc ? split_buffer_cdc(buf, len, &chunks) : split_buffer(buf, len, &chunks);
    if (rc != 0) {
        complain("%s: %s", path, strerror(errno));
        return -1;
    }
    return add_chunks(list, path, chunks, kind);
}

/*
 * Returns a malloc'd token stream of len bytes of JavaScript as view asks
 * for it: the syntax tree (see ast_js()) when view->normalise is 2,
 * otherwise the normalised copy (inline payload decoding whenever
 * view->decode is set, so a file that only wraps a payload still carries
 * that payload's code, and repeated blocks removed when view->collapse is
 * set), names and strings hidden as view->fixed_names says, storing its
 * length in *out_len. Returns NULL on failure.
 */
static unsigned char *normalised_copy(const unsigned char *data, size_t len, const view_options *view,
                                      size_t *out_len)
{
    int decode = view->decode != 0;
    unsigned char *norm = view->normalise == 2 ? ast_js_ex(data, len, decode, view->fixed_names, out_len)
                                               : normalise_js_ex(data, len, decode, view->fixed_names, out_len);
    if (norm != NULL && view->collapse)
        *out_len = collapse_repeats_ex(norm, *out_len, view->fixed_names);
    return norm;
}

/* Returns 1 when list holds a payload of exactly the len bytes of data, otherwise 0. */
static int has_payload(const payload_list *list, const unsigned char *data, size_t len)
{
    for (size_t i = 0; i < list->count; i++)
        if (list->len[i] == len && memcmp(list->data[i], data, len) == 0)
            return 1;
    return 0;
}

/*
 * Appends every payload of payloads to list as a file of its own,
 * <path>#payload<n> (n is its place in payloads, from 1): the decoded bytes in
 * the raw view, or their normalised copy when view->normalise is set. A
 * payload that known also holds is left out; known may be NULL. Frees
 * payloads and leaves it empty.
 * Returns 0 on success, -1 on failure.
 */
static int add_payload_files(file_list *list, const char *path, payload_list *payloads, const payload_list *known,
                             const view_options *view)
{
    if (payloads->count == 0)
        return 0;
    size_t name_len = strlen(path) + 32;
    char *name = malloc(name_len);
    int rc = name == NULL ? -1 : 0;
    for (size_t i = 0; i < payloads->count && rc == 0; i++) {
        unsigned char *buf = payloads->data[i];
        size_t buf_len = payloads->len[i];
        if (known != NULL && has_payload(known, buf, buf_len))
            continue;
        snprintf(name, name_len, "%s#payload%zu", path, i + 1);
        payloads->data[i] = NULL;
        if (view->normalise) {
            unsigned char *norm = normalised_copy(buf, buf_len, view, &buf_len);
            free(buf);
            if (norm == NULL) {
                rc = -1;
                break;
            }
            buf = norm;
        }
        rc = add_buffer(list, name, buf, buf_len, FILE_JS, view->use_cdc);
    }
    free(name);
    free_payloads(payloads);
    return rc;
}

/*
 * Appends the payloads that find_payloads() finds in len bytes of the
 * JavaScript file at path to list (see add_payload_files()).
 * Returns 0 on success, -1 on failure.
 */
static int add_payloads(file_list *list, const char *path, const unsigned char *data, size_t len,
                        const view_options *view)
{
    payload_list payloads;
    find_payloads(data, len, &payloads);
    return add_payload_files(list, path, &payloads, NULL, view);
}

/*
 * Appends len bytes of JavaScript to list under path as view reads them: a
 * copy of the bytes in the raw view, otherwise their token stream. The added
 * file records disk_size as its size before cleaning. data is only borrowed.
 * Returns 0 on success, -1 on failure.
 */
static int add_text(file_list *list, const char *path, const unsigned char *data, size_t len, size_t disk_size,
                    const view_options *view)
{
    size_t buf_len = len;
    unsigned char *buf;
    if (view->normalise) {
        buf = normalised_copy(data, len, view, &buf_len);
    } else {
        buf = malloc(len ? len : 1);
        if (buf != NULL && len > 0)
            memcpy(buf, data, len);
    }
    if (buf == NULL) {
        complain("%s: %s", path, view->normalise ? "normalising failed" : "out of memory");
        return -1;
    }
    size_t at = list->count;
    if (add_buffer(list, path, buf, buf_len, FILE_JS, view->use_cdc) != 0)
        return -1;
    if (list->count > at)
        list->items[at].disk_size = disk_size;
    return 0;
}

/*
 * Appends the JavaScript file at path, len bytes of raw, as CLEAN_BOTH reads
 * it: the original as with cleaning off, then the cleaned text as
 * <path>#clean when changed is set, then the payloads of the cleaned text that
 * the original does not have (see collect_files_ex()).
 * Returns 0 on success, -1 on failure.
 */
static int add_both(file_list *list, const char *path, const unsigned char *raw, size_t len,
                    const unsigned char *cleaned, size_t cleaned_len, int changed, const view_options *view)
{
    size_t at = list->count;
    if (add_text(list, path, raw, len, len, view) != 0)
        return -1;
    if (view->decode == 2 && add_payloads(list, path, raw, len, view) != 0)
        return -1;
    size_t extras = list->count;
    size_t name_len = strlen(path) + sizeof CLEAN_MARK;
    char *name = malloc(name_len);
    if (name == NULL)
        return -1;
    snprintf(name, name_len, "%s%s", path, CLEAN_MARK);
    int rc = changed ? add_text(list, name, cleaned, cleaned_len, len, view) : 0;
    if (rc == 0 && view->decode == 2) {
        payload_list payloads, known;
        find_clean_payloads(cleaned, cleaned_len, &payloads);
        list->undecoded += payloads.is_partial != 0;
        find_payloads(raw, len, &known);
        rc = add_payload_files(list, name, &payloads, &known, view);
        free_payloads(&known);
    }
    free(name);
    for (size_t i = extras; at < extras && i < list->count; i++)
        list->items[i].origin = at;
    return rc;
}

/*
 * Reads the JavaScript file, cleans it (see clean_js()), counts in
 * list what cleaning did and appends the file as view->clean asks (see
 * collect_files_ex()). An empty file is not added, and one that cleaning
 * would leave empty is read as it is.
 * Returns 0 on success, -1 on failure.
 */
static int add_cleaned_file(file_list *list, const input_file *file, const view_options *view)
{
    const char *path = file->path;
    size_t len = 0;
    unsigned char *raw = read_input(file, &len);
    if (raw == NULL)
        return -1;
    if (len == 0) {
        free(raw);
        return 0;
    }
    clean_stats stats = {0};
    size_t cleaned_len = 0;
    unsigned char *cleaned = clean_js(raw, len, &stats, &cleaned_len);
    if (cleaned == NULL) {
        complain("%s: cleaning failed", path);
        free(raw);
        return -1;
    }
    list->changed += stats.changed != 0;
    list->solved += stats.solved != 0;
    list->unsolved += stats.unsolved != 0;
    list->uncleaned += stats.is_partial != 0;
    const unsigned char *text = cleaned_len > 0 ? cleaned : raw;
    size_t text_len = cleaned_len > 0 ? cleaned_len : len;
    int rc;
    if (view->clean == CLEAN_BOTH) {
        rc = add_both(list, path, raw, len, text, text_len, stats.changed && cleaned_len > 0, view);
    } else {
        rc = add_text(list, path, text, text_len, len, view);
        if (rc == 0 && view->decode == 2) {
            payload_list payloads;
            find_clean_payloads(text, text_len, &payloads);
            list->undecoded += payloads.is_partial != 0;
            rc = add_payload_files(list, path, &payloads, NULL, view);
        }
    }
    free(cleaned);
    free(raw);
    return rc;
}

/*
 * Reads and splits file and appends it to list, using
 * content-defined chunking when view->use_cdc is nonzero, followed by its
 * payload files when it is JavaScript and view->decode is 2. Files with no
 * chunks (empty files) are not added.
 * Returns 0 on success, -1 on failure.
 */
static int add_file(file_list *list, const input_file *file, file_kind kind, const view_options *view)
{
    const char *path = file->path;
    chunk_list chunks;
    size_t len = 0;
    unsigned char *data = read_input(file, &len);
    if (data == NULL)
        return -1;
    int rc = view->use_cdc ? split_buffer_cdc(data, len, &chunks) : split_buffer(data, len, &chunks);
    if (rc != 0) {
        complain("%s: %s", path, strerror(errno));
        return -1;
    }
    if (kind != FILE_JS || view->decode != 2 || chunks.count == 0)
        return add_chunks(list, path, chunks, kind);
    size_t at = list->count;
    if (add_chunks(list, path, chunks, kind) != 0)
        return -1;
    const chunk_list *added = &list->items[at].chunks;
    return add_payloads(list, path, added->buffer, added->file_size, view);
}

/*
 * Reads the JavaScript file, replaces it with its normalised token
 * stream as view asks for it (see normalised_copy()), splits that stream and
 * appends it to list under the original path, followed by its normalised
 * payload files when view->decode is 2.
 * Returns 0 on success, -1 on failure.
 */
static int add_normalised_file(file_list *list, const input_file *file, const view_options *view)
{
    const char *path = file->path;
    size_t len = 0;
    unsigned char *raw = read_input(file, &len);
    if (raw == NULL)
        return -1;
    size_t norm_len = 0;
    unsigned char *norm = normalised_copy(raw, len, view, &norm_len);
    if (norm == NULL) {
        free(raw);
        complain("%s: normalising failed", path);
        return -1;
    }
    size_t at = list->count;
    int rc = add_buffer(list, path, norm, norm_len, FILE_JS, view->use_cdc);
    if (list->count > at)
        list->items[at].disk_size = len;
    if (rc == 0 && view->decode == 2)
        rc = add_payloads(list, path, raw, len, view);
    free(raw);
    return rc;
}

/*
 * Reads the package.json file, keeps only its install-script text (see
 * install_scripts()) and appends that to list under the same path, with where
 * each script ends. A package.json with no install scripts is not added.
 * Returns 0 on success, -1 on failure.
 */
static int add_manifest(file_list *list, const input_file *file)
{
    const char *path = file->path;
    size_t len = 0;
    unsigned char *json = read_input(file, &len);
    if (json == NULL)
        return -1;
    unsigned char *text;
    size_t text_len, at = list->count;
    string_ends ends;
    int rc = install_scripts(json, len, &text, &text_len, &ends);
    free(json);
    if (rc != 0)
        return -1;
    chunk_list chunks;
    if (split_buffer(text, text_len, &chunks) != 0 || add_chunks(list, path, chunks, FILE_INSTALL_SCRIPT) != 0)
        return -1;
    if (list->count > at)
        list->items[at].scripts = ends;
    return 0;
}

/*
 * Reads the JavaScript file, whatever its name, and appends it to list as view
 * asks (see collect_files_ex()). Returns 0 on success, -1 on failure.
 */
static int add_js(file_list *list, const input_file *file, const view_options *view)
{
    if (view->clean != CLEAN_OFF)
        return add_cleaned_file(list, file, view);
    return view->normalise ? add_normalised_file(list, file, view) : add_file(list, file, FILE_JS, view);
}

/*
 * Adds one file to list; depth is 0 for the path the caller passed, which is
 * added even when its name is not .js, .cjs or .mjs. A file named
 * package.json contributes only its install scripts (see install_scripts()),
 * and only when it is the path itself or directly inside it, since npm runs
 * the scripts of the package root only. A file named install_scripts.txt,
 * which is how reference sets store install scripts as they keep no
 * package.json, is added whole. Each added file is tagged with its kind:
 * FILE_INSTALL_SCRIPT for the two script names, FILE_JS for the three
 * JavaScript extensions, FILE_OTHER for any other file passed directly.
 * When view->normalise is nonzero only JavaScript files are added, each as
 * its normalised token stream; the rest of view applies as
 * collect_files_ex() describes.
 * Returns 0 on success, -1 on failure.
 */
static int collect_one(file_list *list, const input_file *file, int depth, const view_options *view)
{
    const char *path = file->path;
    if (has_name(path, "package.json"))
        return view->normalise || depth > 1 ? 0 : add_manifest(list, file);
    if (is_js(path))
        return add_js(list, file, view);
    int is_scripts = has_name(path, SCRIPTS_FILE);
    if (view->normalise || (depth != 0 && !is_scripts))
        return 0;
    return add_file(list, file, is_scripts ? FILE_INSTALL_SCRIPT : FILE_OTHER, view);
}

/*
 * Adds the file at path, or every file of the folder there except those in
 * node_modules folders, to list (see collect_one() for depth).
 * Returns 0 on success, -1 on failure.
 */
static int collect(file_list *list, const char *path, int depth, const view_options *view)
{
    path_kind kind = path_type(path);
    if (kind == PATH_MISSING) {
        complain("%s: no such file or directory", path);
        return -1;
    }
    if (kind == PATH_FILE)
        return collect_one(list, &(input_file){.path = path}, depth, view);
    if (kind != PATH_DIR)
        return 0;

    char **names;
    size_t n;
    if (list_dir(path, &names, &n) != 0) {
        complain("%s: %s", path, strerror(errno));
        return -1;
    }
    size_t plen = strlen(path);
    const char *sep = plen > 0 && is_path_sep(path[plen - 1]) ? "" : "/";
    int rc = 0;
    for (size_t i = 0; i < n && rc == 0; i++) {
        if (strcmp(names[i], "node_modules") == 0)
            continue;
        size_t len = plen + strlen(names[i]) + 2;
        char *child = malloc(len);
        if (child == NULL) {
            rc = -1;
            break;
        }
        snprintf(child, len, "%s%s%s", path, sep, names[i]);
        rc = collect(list, child, depth + 1, view);
        free(child);
    }
    free_names(names, n);
    return rc;
}

int collect_files(file_list *list, const char *path)
{
    view_options view = {0};
    return collect(list, path, 0, &view);
}

int collect_files_ex(file_list *list, const char *path, const view_options *view)
{
    return collect(list, path, 0, view);
}

/*
 * Returns how many components name has, or 0 when it lies in a folder called
 * node_modules or is itself called that, which a folder walk skips.
 */
static int walk_depth(const char *name)
{
    int depth = 0;
    while (*name != '\0') {
        size_t part = strcspn(name, "/");
        if (part == strlen("node_modules") && strncmp(name, "node_modules", part) == 0)
            return 0;
        depth++;
        name += part;
        name += *name == '/';
    }
    return depth;
}

int is_scanned_name(const char *name)
{
    int depth = walk_depth(name);
    if (depth == 0)
        return 0;
    if (has_name(name, "package.json"))
        return depth == 1;
    return is_js(name) || has_name(name, SCRIPTS_FILE);
}

int is_scanned_js(const char *name)
{
    return is_js(name) && walk_depth(name) > 0;
}

int is_bundled_name(const char *name)
{
    return walk_depth(name) == 0
           && (is_js(name) || has_name(name, "package.json") || has_name(name, SCRIPTS_FILE));
}

int collect_archive(file_list *list, const archive *from, const char *root, const view_options *view)
{
    size_t root_len = strlen(root);
    for (size_t i = 0; i < from->count; i++) {
        report_progress("read", i, from->count);
        const char *name = from->files[i].path;
        if (!is_scanned_name(name))
            continue;
        size_t len = root_len + strlen(name) + 2;
        char *path = malloc(len);
        if (path == NULL) {
            complain("%s: out of memory", name);
            return -1;
        }
        snprintf(path, len, "%s/%s", root, name);
        int rc = collect_one(list, &(input_file){path, from, i}, walk_depth(name), view);
        free(path);
        if (rc != 0)
            return -1;
    }
    return 0;
}

int collect_started(file_list *list, const archive *started, const char *root, const view_options *view)
{
    size_t root_len = strlen(root);
    const char *sep = root_len > 0 && is_path_sep(root[root_len - 1]) ? "" : "/";
    for (size_t i = 0; i < started->count; i++) {
        size_t len = root_len + strlen(started->files[i].path) + 2;
        char *path = malloc(len);
        if (path == NULL) {
            complain("%s: out of memory", started->files[i].path);
            return -1;
        }
        snprintf(path, len, "%s%s%s", root, sep, started->files[i].path);
        int rc = add_js(list, &(input_file){path, started, i}, view);
        free(path);
        if (rc != 0)
            return -1;
    }
    return 0;
}

void free_files(file_list *list)
{
    for (size_t i = 0; i < list->count; i++) {
        free(list->items[i].path);
        free_chunks(&list->items[i].chunks);
    }
    free(list->items);
    *list = (file_list){0};
}

/* Returns the 64-bit FNV-1a hash of len bytes of data. */
static uint64_t fnv1a(const unsigned char *data, size_t len)
{
    uint64_t h = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < len; i++) {
        h ^= data[i];
        h *= UINT64_C(1099511628211);
    }
    return h;
}

/*
 * qsort() comparator that orders chunk_keys by hash, then length, then
 * bytes, then original position, so identical chunks end up next to each
 * other with the earliest one first.
 */
static int compare_keys(const void *pa, const void *pb)
{
    const chunk_key *a = pa, *b = pb;
    if (a->hash != b->hash)
        return a->hash < b->hash ? -1 : 1;
    const file_chunk *ca = a->chunk, *cb = b->chunk;
    if (ca->length != cb->length)
        return ca->length < cb->length ? -1 : 1;
    int c = memcmp(ca->data, cb->data, ca->length);
    if (c != 0)
        return c;
    return a->index < b->index ? -1 : a->index > b->index;
}

/* Returns 1 if the chunks of keys a and b hold the same bytes, otherwise 0. */
static int same_chunk(const chunk_key *a, const chunk_key *b)
{
    return a->hash == b->hash && a->chunk->length == b->chunk->length
           && memcmp(a->chunk->data, b->chunk->data, a->chunk->length) == 0;
}

/*
 * Appends (kept, holder) to the growing array *pairs.
 * Returns 0 on success, -1 if memory runs out.
 */
static int push_pair(extra_pair **pairs, size_t *len, size_t *cap, size_t kept, ref_holder holder)
{
    if (*len == *cap) {
        size_t bigger_cap = *cap ? *cap * 2 : 1024;
        extra_pair *bigger = realloc(*pairs, bigger_cap * sizeof *bigger);
        if (bigger == NULL)
            return -1;
        *pairs = bigger;
        *cap = bigger_cap;
    }
    (*pairs)[(*len)++] = (extra_pair){kept, holder};
    return 0;
}

/*
 * Removes byte-identical repeats from refs[0..*count), keeping the first of
 * each in the original order, and records for every kept chunk the other
 * holders of a copy: they go into *extra_out (owned by the caller,
 * *extra_len entries) and each kept chunk's extra_first and extra_count
 * point into it. A holder with several copies is recorded once per run of
 * them, so it can appear more than once.
 * Returns 0 on success, -1 if memory runs out.
 */
static int drop_repeats(ref_chunk *refs, size_t *count, ref_holder **extra_out, size_t *extra_len)
{
    size_t n = *count;
    *extra_out = NULL;
    *extra_len = 0;
    int rc = -1;
    chunk_key *keys = malloc((n ? n : 1) * sizeof *keys);
    unsigned char *keep = calloc(n ? n : 1, 1);
    size_t *nextra = calloc(n ? n : 1, sizeof *nextra);
    size_t *cursor = malloc((n ? n : 1) * sizeof *cursor);
    extra_pair *pairs = NULL;
    size_t npairs = 0, cap = 0;
    ref_holder *extra = NULL;
    if (keys == NULL || keep == NULL || nextra == NULL || cursor == NULL)
        goto done;

    for (size_t i = 0; i < n; i++)
        keys[i] = (chunk_key){fnv1a(refs[i].chunk->data, refs[i].chunk->length), i, refs[i].chunk};
    qsort(keys, n, sizeof *keys, compare_keys);

    for (size_t i = 0; i < n;) {
        size_t end = i + 1;
        while (end < n && same_chunk(&keys[end - 1], &keys[end]))
            end++;
        size_t kept = keys[i].index;
        keep[kept] = 1;
        ref_holder prev = refs[kept].holder;
        for (size_t t = i + 1; t < end; t++) {
            ref_holder h = refs[keys[t].index].holder;
            if (h.group != prev.group || h.name != prev.name) {
                if (push_pair(&pairs, &npairs, &cap, kept, h) != 0)
                    goto done;
                nextra[kept]++;
                prev = h;
            }
        }
        i = end;
    }

    extra = malloc((npairs ? npairs : 1) * sizeof *extra);
    if (extra == NULL)
        goto done;
    size_t pos = 0;
    for (size_t i = 0; i < n; i++) {
        cursor[i] = pos;
        if (keep[i])
            pos += nextra[i];
    }
    for (size_t i = 0; i < npairs; i++)
        extra[cursor[pairs[i].kept]++] = pairs[i].holder;

    size_t k = 0;
    for (size_t i = 0; i < n; i++) {
        if (!keep[i])
            continue;
        refs[k] = refs[i];
        refs[k].extra_count = nextra[i];
        refs[k].extra_first = cursor[i] - nextra[i];
        k++;
    }
    *count = k;
    *extra_out = extra;
    *extra_len = npairs;
    extra = NULL;
    rc = 0;

done:
    free(extra);
    free(pairs);
    free(cursor);
    free(nextra);
    free(keep);
    free(keys);
    return rc;
}

/*
 * Thread body for caching C(x): claims WORK_BLOCK references at a time and
 * stores each one's compressed size.
 */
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

/*
 * Thread body for computing LZJD digests: claims WORK_BLOCK references at a
 * time and writes each one's digest to its LZJD_K slot in p->digests.
 */
static void *digest_worker(void *arg)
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
            long n = lzjd_digest(&w->builder, c->data, c->length, p->digests + i * LZJD_K);
            if (n < 0) {
                atomic_store(&p->failed, 1);
                break;
            }
            p->digest_len[i] = (uint32_t)n;
        }
    }
    return NULL;
}

/*
 * Thread body for building the index: claims WORK_BLOCK references at a time
 * and stores, for each value of their packed digests, its position in
 * p->index->values in p->slots.
 */
static void *slot_worker(void *arg)
{
    struct scan_worker *w = arg;
    pass *p = w->work;
    for (;;) {
        size_t begin = atomic_fetch_add(&p->next, WORK_BLOCK);
        if (begin >= p->count)
            break;
        size_t end = begin + WORK_BLOCK < p->count ? begin + WORK_BLOCK : p->count;
        for (size_t i = begin; i < end; i++)
            for (size_t j = 0; j < p->digest_len[i]; j++)
                p->slots[p->digest_first[i] + j] = lzjd_index_find(p->index, p->digests[p->digest_first[i] + j]);
    }
    return NULL;
}

/*
 * NCD(x, y) = (C(xy) - min(C(x), C(y))) / max(C(x), C(y)), with C(xy)
 * estimated as C(x) + C(y|x) so only the target is compressed per pair.
 */
static double ncd(size_t cx, size_t cy, size_t cy_given_x)
{
    size_t lo = cx < cy ? cx : cy;
    size_t hi = cx < cy ? cy : cx;
    return ((double)(cx + cy_given_x) - (double)lo) / (double)hi;
}

/* Returns 1 when hidden hides holder by its group or its package name, otherwise 0. */
static int is_hidden(ref_holder hidden, ref_holder holder)
{
    return holder.group == hidden.group || holder.name == hidden.name;
}

/* Returns 1 when at least one holder of ref is not hidden, otherwise 0. */
static int is_visible(const ref_chunk *ref, const ref_holder *extra_holders, ref_holder hidden)
{
    if (!is_hidden(hidden, ref->holder))
        return 1;
    for (size_t e = 0; e < ref->extra_count; e++)
        if (!is_hidden(hidden, extra_holders[ref->extra_first + e]))
            return 1;
    return 0;
}

/* Lowers group_best to d for the group of every holder of ref that is not hidden. */
static void lower_groups(const ref_chunk *ref, const ref_holder *extra_holders, ref_holder hidden, double d,
                         double *group_best)
{
    if (!is_hidden(hidden, ref->holder) && d < group_best[ref->holder.group])
        group_best[ref->holder.group] = d;
    for (size_t e = 0; e < ref->extra_count; e++) {
        ref_holder h = extra_holders[ref->extra_first + e];
        if (!is_hidden(hidden, h) && d < group_best[h.group])
            group_best[h.group] = d;
    }
}

/*
 * Scores the target of p against candidates begin..end (positions in
 * p->subset when it is set, otherwise reference indexes) with encoder comp,
 * skipping references that p->hidden hides. Lowers *best to the lowest NCD
 * found (the earliest reference on ties) and, when p->want_groups, each
 * group's entry of group_best to its lowest NCD.
 * Returns 0 on success, -1 if compression fails.
 */
static int score_range(const pass *p, compressor *comp, size_t begin, size_t end,
                       chunk_score *best, double *group_best)
{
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
        if (p->want_groups)
            lower_groups(ref, p->extra_holders, p->hidden, d, group_best);
    }
    return 0;
}

/*
 * Thread body for scoring one target chunk: claims SCORE_BLOCK candidates at
 * a time and keeps the lowest NCD it sees in w->best (the earliest reference
 * on ties). The small block keeps all threads busy on the few hundred
 * candidates the prefilter leaves.
 */
static void *score_worker(void *arg)
{
    struct scan_worker *w = arg;
    pass *p = w->work;
    w->best = (chunk_score){DBL_MAX, SIZE_MAX};
    if (p->want_groups)
        for (size_t g = 0; g < p->group_count; g++)
            w->group_best[g] = DBL_MAX;
    for (;;) {
        size_t begin = atomic_fetch_add(&p->next, SCORE_BLOCK);
        if (begin >= p->count || atomic_load(&p->failed))
            break;
        size_t end = begin + SCORE_BLOCK < p->count ? begin + SCORE_BLOCK : p->count;
        if (score_range(p, &w->comp, begin, end, &w->best, w->group_best) != 0) {
            atomic_store(&p->failed, 1);
            break;
        }
    }
    return NULL;
}

/* Pool job that runs a pass_job's body on the calling pool thread's worker. */
static void run_body(void *arg, size_t worker)
{
    pass_job *job = arg;
    struct scan_worker *w = &job->set->workers[worker];
    w->work = job->work;
    job->body(w);
    w->work = NULL;
}

/*
 * Runs body on every pool thread at once and waits for all of them.
 * Returns 0 on success, -1 if a worker failed.
 */
static int run_pass(reference_set *set, pass *p, void *(*body)(void *))
{
    atomic_store(&p->next, 0);
    atomic_store(&p->failed, 0);
    pass_job job = {set, p, body};
    pool_run(set->pool, run_body, &job);
    return atomic_load(&p->failed) ? -1 : 0;
}

/*
 * Stores in *start and *len the group key of the reference file at path
 * loaded from dir: the first path component below dir, or the file's own
 * name when it sits directly in dir or dir is the file itself.
 */
static void group_key(const char *path, const char *dir, const char **start, size_t *len)
{
    const char *rel = path;
    size_t dlen = strlen(dir);
    if (strncmp(path, dir, dlen) == 0)
        rel = path + dlen;
    while (is_path_sep(*rel))
        rel++;
    if (*rel == '\0') {
        rel = path;
        for (const char *p = path; *p; p++)
            if (is_path_sep(*p) && p[1] != '\0')
                rel = p + 1;
    }
    size_t n = 0;
    while (rel[n] != '\0' && !is_path_sep(rel[n]))
        n++;
    *start = rel;
    *len = n;
}

/*
 * Stores in *start and *len the package key of the reference file at path
 * loaded from dir: the second path component below dir when the file sits
 * at least two folders down (in v1, <package>@<version>), otherwise the
 * group key.
 */
static void package_key(const char *path, const char *dir, const char **start, size_t *len)
{
    group_key(path, dir, start, len);
    const char *second = *start + *len;
    if (!is_path_sep(*second))
        return;
    second++;
    size_t n = 0;
    while (second[n] != '\0' && !is_path_sep(second[n]))
        n++;
    if (n > 0 && is_path_sep(second[n])) {
        *start = second;
        *len = n;
    }
}

/*
 * Gives every reference file its package id in set->file_package and fills
 * set->package_names with one copy of each distinct package_key() in walk
 * order; consecutive files with the same key share an id, and a file made from
 * another one (see loaded_file.origin) takes that one's id. Returns 0 on
 * success, -1 if memory runs out (package_names and package_count then hold
 * what was made so far).
 */
static int assign_packages(reference_set *set, const char *dir)
{
    set->package_names = malloc(set->files.count * sizeof *set->package_names);
    if (set->package_names == NULL)
        return -1;
    const char *prev = NULL;
    size_t prev_len = 0;
    for (size_t i = 0; i < set->files.count; i++) {
        size_t origin = set->files.items[i].origin;
        if (origin != i) {
            set->file_package[i] = set->file_package[origin];
            continue;
        }
        const char *k;
        size_t len;
        package_key(set->files.items[i].path, dir, &k, &len);
        if (prev == NULL || len != prev_len || memcmp(k, prev, len) != 0) {
            char *name = malloc(len + 1);
            if (name == NULL)
                return -1;
            memcpy(name, k, len);
            name[len] = '\0';
            set->package_names[set->package_count++] = name;
            prev = k;
            prev_len = len;
        }
        set->file_package[i] = set->package_count - 1;
    }
    return 0;
}

/*
 * Returns the length of the part of the path component part (len bytes)
 * before its version: up to its last '@', not counting one at the very
 * start. A component with no version is returned whole.
 */
static size_t versionless(const char *part, size_t len)
{
    for (size_t i = len; i > 1; i--)
        if (part[i - 1] == '@')
            return i - 1;
    return len;
}

/*
 * Returns a malloc'd package name for len bytes of name: lower case, leading
 * '@' removed and every run of '/', '@' and '_' written as one '/'. This is
 * norm_name() of experiments/v9/scripts/build_refs.py, which keeps test
 * packages out of the references. Returns NULL if memory runs out.
 */
static char *normal_name(const char *name, size_t len)
{
    char *out = malloc(len + 1);
    if (out == NULL)
        return NULL;
    size_t n = 0;
    size_t i = 0;
    while (i < len && name[i] == '@')
        i++;
    for (; i < len; i++) {
        char c = name[i];
        if (c == '/' || c == '@' || c == '_') {
            if (n == 0 || out[n - 1] != '/')
                out[n++] = '/';
        } else {
            out[n++] = c >= 'A' && c <= 'Z' ? (char)(c - 'A' + 'a') : c;
        }
    }
    out[n] = '\0';
    return out;
}

/*
 * Returns the malloc'd label of the reference file at path loaded from dir
 * under key (group_key() or package_key()): the normalised package name when
 * the key is a <package>@<version> folder, otherwise the key itself.
 * Returns NULL if memory runs out.
 */
static char *holder_label(const char *path, const char *dir,
                          void (*key)(const char *, const char *, const char **, size_t *))
{
    const char *k;
    size_t len;
    key(path, dir, &k, &len);
    size_t bare = versionless(k, len);
    if (bare < len && is_path_sep(k[len]))
        return normal_name(k, bare);
    char *copy = malloc(len + 1);
    if (copy == NULL)
        return NULL;
    memcpy(copy, k, len);
    copy[len] = '\0';
    return copy;
}

/* qsort() comparator that orders file_labels by text, then by file. */
static int compare_labels(const void *pa, const void *pb)
{
    const file_label *a = pa, *b = pb;
    int c = strcmp(a->text, b->text);
    if (c != 0)
        return c;
    return a->file < b->file ? -1 : a->file > b->file;
}

/*
 * Numbers the distinct holder_label()s of the reference files under key in
 * walk order, storing each file's number in id[file], and fills *names
 * (owned by the caller, *count entries) with them. A file made from another
 * one takes that one's label. Files with equal labels share a number wherever
 * they are in the walk. Returns 0 on success, -1 if memory runs out (*names
 * and *count then hold what was made so far).
 */
static int number_labels(const reference_set *set, const char *dir,
                         void (*key)(const char *, const char *, const char **, size_t *),
                         char ***names, size_t *count, size_t *id)
{
    size_t n = set->files.count;
    int rc = -1;
    file_label *labels = calloc(n, sizeof *labels);
    size_t *first = malloc(n * sizeof *first);
    *names = calloc(n, sizeof **names);
    *count = 0;
    if (labels == NULL || first == NULL || *names == NULL)
        goto done;
    for (size_t i = 0; i < n; i++) {
        const loaded_file *origin = &set->files.items[set->files.items[i].origin];
        labels[i] = (file_label){holder_label(origin->path, dir, key), i};
        if (labels[i].text == NULL)
            goto done;
    }
    qsort(labels, n, sizeof *labels, compare_labels);
    for (size_t i = 0, start = 0; i < n; i++) {
        if (strcmp(labels[i].text, labels[start].text) != 0)
            start = i;
        first[labels[i].file] = i == start ? i : labels[start].file;
        id[labels[i].file] = i == start;
    }
    for (size_t i = 0; i < n; i++) {
        if (id[i]) {
            (*names)[*count] = labels[first[i]].text;
            labels[first[i]].text = NULL;
            id[i] = (*count)++;
        } else {
            id[i] = id[first[i]];
        }
    }
    rc = 0;

done:
    for (size_t i = 0; labels != NULL && i < n; i++)
        free(labels[i].text);
    free(labels);
    free(first);
    return rc;
}

/*
 * Gives every reference file its group and package name (see
 * load_references()) in set->file_holder. Returns 0 on success, -1 if memory
 * runs out.
 */
static int assign_holders(reference_set *set, const char *dir)
{
    size_t n = set->files.count;
    int rc = -1;
    size_t *group = malloc(n * sizeof *group);
    size_t *name = malloc(n * sizeof *name);
    set->file_holder = malloc(n * sizeof *set->file_holder);
    if (group != NULL && name != NULL && set->file_holder != NULL
        && number_labels(set, dir, group_key, &set->group_names, &set->group_count, group) == 0
        && number_labels(set, dir, package_key, &set->names, &set->name_count, name) == 0) {
        for (size_t i = 0; i < n; i++)
            set->file_holder[i] = (ref_holder){group[i], name[i]};
        rc = 0;
    }
    free(group);
    free(name);
    return rc;
}

/*
 * Counts in set->group_refs and set->name_refs how many kept references have
 * each group and package name as their first holder.
 * Returns 0 on success, -1 if memory runs out.
 */
static int count_holder_refs(reference_set *set)
{
    set->group_refs = calloc(set->group_count, sizeof *set->group_refs);
    set->name_refs = calloc(set->name_count, sizeof *set->name_refs);
    if (set->group_refs == NULL || set->name_refs == NULL)
        return -1;
    for (size_t i = 0; i < set->count; i++) {
        set->group_refs[set->refs[i].holder.group]++;
        set->name_refs[set->refs[i].holder.name]++;
    }
    return 0;
}

/*
 * Returns how many of the most similar references must be ranked so that at
 * least set->candidates of them stay visible under hidden: a reference can
 * only be hidden when its first holder is. Never more than set->count.
 */
static size_t ranked_count(const reference_set *set, ref_holder hidden)
{
    size_t n = set->candidates;
    if (hidden.group < set->group_count)
        n += set->group_refs[hidden.group];
    if (hidden.name < set->name_count)
        n += set->name_refs[hidden.name];
    return n < set->count ? n : set->count;
}

/* Returns the largest ranked_count() any hidden group and package name can need. */
static size_t max_ranked_count(const reference_set *set)
{
    size_t group = 0;
    size_t name = 0;
    for (size_t i = 0; i < set->group_count; i++)
        if (set->group_refs[i] > group)
            group = set->group_refs[i];
    for (size_t i = 0; i < set->name_count; i++)
        if (set->name_refs[i] > name)
            name = set->name_refs[i];
    size_t n = set->candidates + group + name;
    return n < set->count ? n : set->count;
}

/*
 * Computes the LZJD digest of every kept reference on all threads, packs the
 * digests end to end and turns them into set->index (the slot lookups also
 * run on all threads). Only set->digest_len outlives the call. Then gives
 * every worker its own query buffers and candidate list.
 * Returns 0 on success, -1 on failure.
 */
static int build_digests(reference_set *set)
{
    int rc = -1;
    uint32_t *digests = malloc(set->count * LZJD_K * sizeof *digests);
    size_t *first = malloc(set->count * sizeof *first);
    uint32_t *slots = NULL;
    set->digest_len = malloc(set->count * sizeof *set->digest_len);
    if (digests == NULL || first == NULL || set->digest_len == NULL)
        goto done;
    pass p = {.refs = set->refs, .count = set->count, .digests = digests, .digest_len = set->digest_len,
              .step = "index", .reporter = set->workers};
    if (run_pass(set, &p, digest_worker) != 0)
        goto done;

    size_t pos = 0;
    for (size_t i = 0; i < set->count; i++) {
        memmove(digests + pos, digests + i * LZJD_K, set->digest_len[i] * sizeof *digests);
        first[i] = pos;
        pos += set->digest_len[i];
    }
    if (lzjd_index_values(&set->index, digests, pos, set->digest_len, set->count) != 0)
        goto done;
    slots = malloc((pos ? pos : 1) * sizeof *slots);
    if (slots == NULL)
        goto done;
    pass s = {.refs = set->refs, .count = set->count, .digests = digests, .digest_len = set->digest_len,
              .digest_first = first, .index = &set->index, .slots = slots};
    if (run_pass(set, &s, slot_worker) != 0)
        goto done;
    free(digests);
    digests = NULL;
    if (lzjd_index_fill(&set->index, slots, first) != 0)
        goto done;

    size_t ranked = max_ranked_count(set);
    for (size_t i = 0; i < set->nthreads; i++) {
        set->workers[i].subset = malloc(ranked * sizeof *set->workers[i].subset);
        if (set->workers[i].subset == NULL || lzjd_query_init(&set->workers[i].query, set->count) != 0)
            goto done;
    }
    rc = 0;

done:
    free(slots);
    free(first);
    free(digests);
    return rc;
}

/* Returns the 64-bit FNV-1a hash of one chunk. */
static uint64_t chunk_hash(const file_chunk *chunk)
{
    uint64_t h = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < chunk->length; i++) {
        h ^= chunk->data[i];
        h *= UINT64_C(1099511628211);
    }
    return h;
}

/*
 * Builds an open-addressed table over the kept reference chunks, keyed by
 * their content hash and verified with memcmp on lookup.
 * Returns 0 on success, -1 if memory runs out.
 */
static int exact_hash_build(reference_set *set)
{
    size_t cap = 1;
    while (cap < set->count * 2) {
        if (cap > SIZE_MAX / 2)
            return -1;
        cap *= 2;
    }
    uint64_t *hashes = malloc(cap * sizeof *hashes);
    size_t *refs = malloc(cap * sizeof *refs);
    if (hashes == NULL || refs == NULL) {
        free(hashes);
        free(refs);
        return -1;
    }
    for (size_t i = 0; i < cap; i++)
        refs[i] = SIZE_MAX;
    for (size_t i = 0; i < set->count; i++) {
        uint64_t h = chunk_hash(set->refs[i].chunk);
        size_t pos = (size_t)h & (cap - 1);
        while (refs[pos] != SIZE_MAX)
            pos = (pos + 1) & (cap - 1);
        hashes[pos] = h;
        refs[pos] = i;
    }
    set->exact_hash = hashes;
    set->exact_ref = refs;
    set->exact_cap = cap;
    return 0;
}

/* Returns the reference index of a byte-identical chunk, or SIZE_MAX. */
static size_t exact_hash_find(const reference_set *set, const file_chunk *chunk)
{
    if (set->exact_cap == 0)
        return SIZE_MAX;
    uint64_t h = chunk_hash(chunk);
    size_t pos = (size_t)h & (set->exact_cap - 1);
    while (set->exact_ref[pos] != SIZE_MAX) {
        if (set->exact_hash[pos] == h) {
            size_t r = set->exact_ref[pos];
            const file_chunk *c = set->refs[r].chunk;
            if (c->length == chunk->length && memcmp(c->data, chunk->data, c->length) == 0)
                return r;
        }
        pos = (pos + 1) & (set->exact_cap - 1);
    }
    return SIZE_MAX;
}

/*
 * Prepares *out and, when not NULL, group_best for scoring chunk: no
 * reference and every group at DBL_MAX, except that a byte-identical
 * reference that is visible under hidden sets *out and its visible groups to
 * distance 0. Returns 1 when such a reference settles the result, which it
 * does unless group_best still needs the other groups' distances, otherwise 0.
 */
static int start_score(const reference_set *set, const file_chunk *chunk, ref_holder hidden, chunk_score *out,
                       double *group_best)
{
    *out = (chunk_score){DBL_MAX, SIZE_MAX};
    for (size_t g = 0; group_best != NULL && g < set->group_count; g++)
        group_best[g] = DBL_MAX;
    size_t exact = exact_hash_find(set, chunk);
    if (exact == SIZE_MAX || !is_visible(&set->refs[exact], set->extra_holders, hidden))
        return 0;
    *out = (chunk_score){0.0, exact};
    if (group_best == NULL)
        return 1;
    lower_groups(&set->refs[exact], set->extra_holders, hidden, 0.0, group_best);
    return 0;
}

int load_references_from(reference_set *set, const reference_source *source, size_t nthreads, size_t candidates,
                         int drop_boilerplate, const view_options *view, int use_exact_hash)
{
    const char *dir = source->root;
    *set = (reference_set){0};
    if (nthreads == 0)
        nthreads = 1;

    set->workers = calloc(nthreads, sizeof *set->workers);
    if (set->workers == NULL)
        goto fail;
    for (; set->nthreads < nthreads; set->nthreads++)
        if (compressor_init(&set->workers[set->nthreads].comp, COMPRESS_PRESET,
                            COMPRESS_DICT_SIZE, COMPRESS_LC) != 0)
            goto fail;
    set->pool = pool_create(nthreads);
    if (set->pool == NULL) {
        complain("could not start %zu threads", nthreads);
        goto fail;
    }

    int read = source->files != NULL ? collect_archive(&set->files, source->files, dir, view)
                                     : collect(&set->files, dir, 0, view);
    if (read != 0)
        goto fail;
    for (size_t i = 0; i < set->files.count; i++)
        set->total_chunks += set->files.items[i].chunks.count;
    if (set->total_chunks == 0) {
        complain("%s: no reference files", dir);
        goto fail;
    }

    set->file_package = malloc(set->files.count * sizeof *set->file_package);
    if (set->file_package == NULL || assign_holders(set, dir) != 0 || assign_packages(set, dir) != 0)
        goto fail;
    for (size_t i = 0; i < set->nthreads; i++)
        lzjd_builder_init(&set->workers[i].builder);
    for (size_t i = 0; i < set->nthreads; i++) {
        set->workers[i].group_best = malloc(set->group_count * sizeof *set->workers[i].group_best);
        if (set->workers[i].group_best == NULL)
            goto fail;
    }

    set->refs = malloc(set->total_chunks * sizeof *set->refs);
    if (set->refs == NULL)
        goto fail;
    for (size_t i = 0; i < set->files.count; i++)
        for (size_t j = 0; j < set->files.items[i].chunks.count; j++)
            set->refs[set->count++] = (ref_chunk){&set->files.items[i].chunks.chunks[j], i, set->file_holder[i],
                                                  0, 0, 0};
    if (drop_repeats(set->refs, &set->count, &set->extra_holders, &set->extra_count) != 0)
        goto fail;
    if (drop_boilerplate) {
        size_t kept = 0;
        for (size_t i = 0; i < set->count; i++)
            if (!is_boilerplate(set->refs[i].chunk->data, set->refs[i].chunk->length))
                set->refs[kept++] = set->refs[i];
        set->boilerplate_chunks = set->count - kept;
        set->count = kept;
        if (set->count == 0) {
            complain("%s: no reference chunks after dropping boilerplate", dir);
            goto fail;
        }
    }
    if (count_holder_refs(set) != 0 || (use_exact_hash && exact_hash_build(set) != 0))
        goto fail;

    pass p = {.refs = set->refs, .count = set->count, .step = "compress", .reporter = set->workers};
    if (run_pass(set, &p, cache_worker) != 0)
        goto fail;
    if (candidates > 0 && candidates < set->count) {
        set->candidates = candidates;
        if (build_digests(set) != 0)
            goto fail;
    }
    return 0;

fail:
    free_references(set);
    return -1;
}

int load_references_ex(reference_set *set, const char *dir, size_t nthreads, size_t candidates,
                       int drop_boilerplate, const view_options *view, int use_exact_hash)
{
    reference_source source = {dir, NULL};
    return load_references_from(set, &source, nthreads, candidates, drop_boilerplate, view, use_exact_hash);
}

int load_references(reference_set *set, const char *dir, size_t nthreads, size_t candidates,
                    int drop_boilerplate)
{
    view_options view = {0};
    return load_references_ex(set, dir, nthreads, candidates, drop_boilerplate, &view, 0);
}

/*
 * Puts in w->subset the set->candidates references visible under hidden
 * whose LZJD digests are most similar to chunk's (see lzjd_top()), using
 * worker w's scratch space, and stores how many there are in *count: fewer
 * only when fewer references are visible.
 * Returns 0 on success, -1 if memory runs out.
 */
static int pick_candidates(const reference_set *set, struct scan_worker *w, const file_chunk *chunk,
                           ref_holder hidden, size_t *count)
{
    uint32_t digest[LZJD_K];
    long n = lzjd_digest(&w->builder, chunk->data, chunk->length, digest);
    if (n < 0)
        return -1;
    size_t ranked = ranked_count(set, hidden);
    lzjd_top(&set->index, &w->query, digest, (size_t)n, ranked, w->subset);
    size_t kept = 0;
    for (size_t i = 0; i < ranked && kept < set->candidates; i++)
        if (is_visible(&set->refs[w->subset[i]], set->extra_holders, hidden))
            w->subset[kept++] = w->subset[i];
    *count = kept;
    return 0;
}

/*
 * Fills *p for scoring chunk under hidden with worker w's encoder and
 * candidate list: the compressed size of the chunk and the references to
 * score it against. Returns 0 on success, -1 on failure.
 */
static int prepare_pass(const reference_set *set, struct scan_worker *w, const file_chunk *chunk,
                        ref_holder hidden, int want_groups, pass *p)
{
    *p = (pass){.refs = set->refs, .count = set->count, .target = chunk, .group_count = set->group_count,
                .extra_holders = set->extra_holders, .hidden = hidden, .want_groups = want_groups};
    if (set->candidates > 0) {
        p->subset = w->subset;
        if (pick_candidates(set, w, chunk, hidden, &p->count) != 0)
            return -1;
    }
    return compressed_size(&w->comp, chunk->data, chunk->length, &p->target_csize);
}

/*
 * Scores chunk under hidden on the calling thread alone with worker w's
 * encoder and buffers, exactly as score_split() does across all threads: the
 * same candidates, the same lowest NCD and the same tie rule. When
 * group_best is not NULL it receives set->group_count per-group results.
 * Returns 0 on success, -1 on failure.
 */
static int score_alone(const reference_set *set, struct scan_worker *w, const file_chunk *chunk,
                       ref_holder hidden, chunk_score *out, double *group_best)
{
    if (start_score(set, chunk, hidden, out, group_best))
        return 0;
    pass p;
    if (prepare_pass(set, w, chunk, hidden, group_best != NULL, &p) != 0)
        return -1;
    return score_range(&p, &w->comp, 0, p.count, out, group_best);
}

/* Pool job: each thread takes the next chunk of a chunk_batch and scores it alone. */
static void batch_worker(void *arg, size_t worker)
{
    chunk_batch *b = arg;
    struct scan_worker *w = &b->set->workers[worker];
    for (;;) {
        size_t i = atomic_fetch_add(&b->next, 1);
        if (i >= b->count || atomic_load(&b->failed))
            break;
        double t0 = now_seconds();
        double *row = b->group_best ? b->group_best + i * b->set->group_count : NULL;
        ref_holder hidden = b->hidden ? b->hidden[i] : hide_nothing;
        if (score_alone(b->set, w, b->chunks[i], hidden, &b->out[i], row) != 0) {
            atomic_store(&b->failed, 1);
            break;
        }
        if (b->seconds != NULL)
            b->seconds[i] = now_seconds() - t0;
    }
}

/*
 * Scores chunk under hidden with its candidates split across all threads
 * (see score_chunk() and score_chunks_without()).
 * Returns 0 on success, -1 on failure.
 */
static int score_split(reference_set *set, const file_chunk *chunk, ref_holder hidden, chunk_score *out,
                       double *group_best)
{
    if (start_score(set, chunk, hidden, out, group_best))
        return 0;
    pass p;
    if (prepare_pass(set, &set->workers[0], chunk, hidden, group_best != NULL, &p) != 0)
        return -1;
    if (run_pass(set, &p, score_worker) != 0)
        return -1;
    for (size_t i = 0; i < set->nthreads; i++) {
        chunk_score b = set->workers[i].best;
        if (b.ncd < out->ncd || (b.ncd == out->ncd && b.ref < out->ref))
            *out = b;
        for (size_t g = 0; group_best != NULL && g < set->group_count; g++)
            if (set->workers[i].group_best[g] < group_best[g])
                group_best[g] = set->workers[i].group_best[g];
    }
    return 0;
}

int score_chunks_without(reference_set *set, const file_chunk *const *chunks, size_t count,
                         const ref_holder *hidden, chunk_score *out, double *group_best, double *seconds)
{
    if (set == NULL || set->count == 0 || (chunks == NULL && count > 0) || (out == NULL && count > 0))
        return -1;
    if (count < set->nthreads) {
        for (size_t i = 0; i < count; i++) {
            double t0 = now_seconds();
            double *row = group_best ? group_best + i * set->group_count : NULL;
            if (score_split(set, chunks[i], hidden ? hidden[i] : hide_nothing, &out[i], row) != 0)
                return -1;
            if (seconds != NULL)
                seconds[i] = now_seconds() - t0;
        }
        return 0;
    }
    chunk_batch b = {.set = set, .chunks = chunks, .count = count, .hidden = hidden, .out = out,
                     .group_best = group_best, .seconds = seconds};
    atomic_init(&b.next, 0);
    atomic_init(&b.failed, 0);
    pool_run(set->pool, batch_worker, &b);
    return atomic_load(&b.failed) ? -1 : 0;
}

int score_chunks(reference_set *set, const file_chunk *const *chunks, size_t count,
                 chunk_score *out, double *group_best, double *seconds)
{
    return score_chunks_without(set, chunks, count, NULL, out, group_best, seconds);
}

int score_chunk(reference_set *set, const file_chunk *chunk, chunk_score *out, double *group_best)
{
    if (set == NULL || set->count == 0 || chunk == NULL || out == NULL)
        return -1;
    return score_split(set, chunk, hide_nothing, out, group_best);
}

void free_references(reference_set *set)
{
    if (set == NULL)
        return;
    pool_free(set->pool);
    for (size_t i = 0; i < set->nthreads; i++)
        compressor_free(&set->workers[i].comp);
    if (set->workers != NULL) {
        for (size_t i = 0; i < set->nthreads; i++) {
            free(set->workers[i].group_best);
            lzjd_query_free(&set->workers[i].query);
            free(set->workers[i].subset);
            lzjd_builder_free(&set->workers[i].builder);
        }
    }
    free(set->workers);
    for (size_t i = 0; i < set->group_count; i++)
        free(set->group_names[i]);
    free(set->group_names);
    for (size_t i = 0; i < set->name_count; i++)
        free(set->names[i]);
    free(set->names);
    for (size_t i = 0; i < set->package_count; i++)
        free(set->package_names[i]);
    free(set->package_names);
    free(set->file_package);
    free(set->file_holder);
    free(set->group_refs);
    free(set->name_refs);
    free(set->extra_holders);
    lzjd_index_free(&set->index);
    free(set->digest_len);
    free(set->exact_hash);
    free(set->exact_ref);
    free(set->refs);
    free_files(&set->files);
    *set = (reference_set){0};
}
