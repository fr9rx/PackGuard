#include "model_file.h"

#include "chunker.h"
#include "message.h"

#include <errno.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define HEADER_BYTES 24u
#define HAS_CODE     1u
#define HAS_COMMANDS 2u
#define HAS_POINTS   4u
#define HAS_HIDDEN   8u
#define HAS_GRAMMAR  16u
#define ALL_PARTS    31u

static const char magic[8] = {'P', 'G', 'L', 'I', 'G', 'H', 'T', '1'};

/* Bytes being put together, and whether something went wrong on the way. */
typedef struct {
    unsigned char *data;
    size_t len;
    size_t cap;
    int failed;
} byte_writer;

/* Bytes being taken apart, how far that is, and whether they ended early or held something impossible. */
typedef struct {
    const unsigned char *data;
    size_t len;
    size_t at;
    int failed;
} byte_reader;

/* Returns the 64-bit FNV-1a hash of len bytes of data. */
static uint64_t checksum_of(const unsigned char *data, size_t len)
{
    uint64_t h = UINT64_C(0xcbf29ce484222325);
    for (size_t i = 0; i < len; i++)
        h = (h ^ data[i]) * UINT64_C(0x100000001b3);
    return h;
}

/* Appends n bytes of s to w. */
static void put_bytes(byte_writer *w, const void *s, size_t n)
{
    if (w->failed || n == 0)
        return;
    if (n > w->cap - w->len) {
        size_t cap = w->cap ? w->cap : 4096;
        while (cap - w->len < n)
            cap *= 2;
        unsigned char *more = realloc(w->data, cap);
        if (more == NULL) {
            w->failed = 1;
            return;
        }
        w->data = more;
        w->cap = cap;
    }
    memcpy(w->data + w->len, s, n);
    w->len += n;
}

/* Appends the low n bytes of x to w, lowest first. */
static void put_fixed(byte_writer *w, uint64_t x, size_t n)
{
    unsigned char bytes[8];
    for (size_t i = 0; i < n; i++)
        bytes[i] = (unsigned char)(x >> (8 * i));
    put_bytes(w, bytes, n);
}

/* Appends the 64 bits of x to w. */
static void put_double(byte_writer *w, double x)
{
    uint64_t bits;
    memcpy(&bits, &x, sizeof bits);
    put_fixed(w, bits, 8);
}

/* Appends the text s with its length in front to w. */
static void put_text(byte_writer *w, const char *s)
{
    size_t n = strlen(s);
    put_fixed(w, n, 4);
    put_bytes(w, s, n);
}

int is_model_word(const unsigned char *s, size_t n)
{
    if (n == 0 || n > MODEL_WORD_MOST)
        return 0;
    for (size_t i = 0; i < n; i++)
        if (s[i] <= ' ' || s[i] > '~')
            return 0;
    return 1;
}

/* Appends count words to w, each with its length in front. */
static void put_words(byte_writer *w, const char *const *words, size_t count)
{
    for (size_t i = 0; i < count; i++) {
        size_t n = strlen(words[i]);
        w->failed |= !is_model_word((const unsigned char *)words[i], n);
        put_fixed(w, n, 1);
        put_bytes(w, words[i], n);
    }
}

/* Appends a count model without its rules to w. */
static void put_counts(byte_writer *w, const count_model_data *data)
{
    put_fixed(w, (uint64_t)data->order, 1);
    put_fixed(w, data->words != NULL, 1);
    put_fixed(w, data->window, 4);
    put_double(w, data->threshold);
    put_double(w, data->growth);
    put_fixed(w, data->word_count, 4);
    if (data->words != NULL)
        put_words(w, data->words, data->word_count);
    put_fixed(w, data->runs, 8);
    put_fixed(w, data->table_bytes, 8);
    for (size_t i = 0; i < data->table_bytes; i += 8)
        put_fixed(w, data->table[i / 8], data->table_bytes - i < 8 ? data->table_bytes - i : 8);
}

/* Appends the rules of a count model to w. */
static void put_rules(byte_writer *w, const count_model_data *data)
{
    put_fixed(w, data->rule_count, 4);
    for (size_t i = 0; i < data->rule_count; i++) {
        put_fixed(w, data->rules[i].left, 2);
        put_fixed(w, data->rules[i].right, 2);
    }
}

/* Appends points to w. */
static void put_points(byte_writer *w, const word_points_data *data)
{
    put_double(w, data->threshold);
    put_double(w, data->growth);
    put_fixed(w, data->count, 4);
    put_words(w, data->words, data->count);
    for (size_t i = 0; i < data->count; i++)
        put_double(w, data->points[i]);
}

int model_file_write(const char *path, const model_file *m)
{
    byte_writer w = {0};
    put_bytes(&w, magic, sizeof magic);
    put_fixed(&w, 0, 8);
    put_fixed(&w, 0, 8);
    put_fixed(&w, (uint64_t)m->view.normalise, 1);
    put_fixed(&w, (uint64_t)m->view.decode, 1);
    put_fixed(&w, (uint64_t)m->view.collapse, 1);
    put_fixed(&w, (uint64_t)m->view.clean, 1);
    put_fixed(&w, (uint64_t)m->view.fixed_names, 1);
    put_text(&w, m->about != NULL ? m->about : "{}");
    put_fixed(&w, (m->code != NULL ? HAS_CODE : 0) | (m->commands != NULL ? HAS_COMMANDS : 0)
                  | (m->points != NULL ? HAS_POINTS : 0) | (m->hidden != NULL ? HAS_HIDDEN : 0)
                  | (m->grammar != NULL ? HAS_GRAMMAR : 0), 1);
    const count_model_data *const plain[] = {m->code, m->commands, m->hidden};
    for (size_t i = 0; i < 3; i++) {
        w.failed |= plain[i] != NULL && plain[i]->rule_count > 0;
        if (plain[i] != NULL)
            put_counts(&w, plain[i]);
    }
    if (m->points != NULL)
        put_points(&w, m->points);
    if (m->grammar != NULL) {
        put_counts(&w, m->grammar);
        put_rules(&w, m->grammar);
    }
    if (w.failed || w.len > MODEL_FILE_MOST) {
        free(w.data);
        complain("%s: the model cannot be written: it is too large, holds an odd word, or memory ran out", path);
        return -1;
    }
    uint64_t length = w.len - HEADER_BYTES, sum = checksum_of(w.data + HEADER_BYTES, w.len - HEADER_BYTES);
    for (size_t i = 0; i < 8; i++) {
        w.data[8 + i] = (unsigned char)(length >> (8 * i));
        w.data[16 + i] = (unsigned char)(sum >> (8 * i));
    }
    FILE *f = fopen(path, "wb");
    int ok = f != NULL && fwrite(w.data, 1, w.len, f) == w.len;
    if (f != NULL && fclose(f) != 0)
        ok = 0;
    free(w.data);
    if (!ok)
        complain("%s: %s", path, strerror(errno));
    return ok ? 0 : -1;
}

/* Returns the next n bytes of r and moves past them, or NULL when there are fewer. */
static const unsigned char *take_bytes(byte_reader *r, size_t n)
{
    if (r->failed || n > r->len - r->at) {
        r->failed = 1;
        return NULL;
    }
    r->at += n;
    return r->data + r->at - n;
}

/* Returns the next number of n bytes, lowest first, or 0 when r ends before. */
static uint64_t take_fixed(byte_reader *r, size_t n)
{
    const unsigned char *s = take_bytes(r, n);
    uint64_t x = 0;
    for (size_t i = 0; s != NULL && i < n; i++)
        x |= (uint64_t)s[i] << (8 * i);
    return x;
}

/* Returns the next number of n bytes when it is at most most; otherwise r has failed and the result is 0. */
static uint64_t take_up_to(byte_reader *r, size_t n, uint64_t most)
{
    uint64_t x = take_fixed(r, n);
    r->failed |= x > most;
    return r->failed ? 0 : x;
}

/* Returns the next double, which must be a finite number. */
static double take_double(byte_reader *r)
{
    uint64_t bits = take_fixed(r, 8);
    double x;
    memcpy(&x, &bits, sizeof x);
    r->failed |= !isfinite(x);
    return r->failed ? 0.0 : x;
}

/*
 * Returns count words of r in one allocation: the pointers and behind them the
 * text. The words must be in rising strcmp() order. Returns NULL, and r has
 * failed, when they are not, r ends before or memory runs out.
 */
static const char **take_words(byte_reader *r, size_t count)
{
    byte_reader ahead = *r;
    size_t text = 0;
    for (size_t i = 0; i < count && !ahead.failed; i++) {
        size_t n = (size_t)take_fixed(&ahead, 1);
        const unsigned char *s = take_bytes(&ahead, n);
        ahead.failed |= s == NULL || !is_model_word(s, n);
        text += n + 1;
    }
    const char **words = ahead.failed ? NULL : malloc(count * sizeof *words + text + 1);
    r->failed |= words == NULL;
    char *to = words != NULL ? (char *)(words + count) : NULL;
    for (size_t i = 0; i < count && !r->failed; i++) {
        size_t n = (size_t)take_fixed(r, 1);
        memcpy(to, take_bytes(r, n), n);
        to[n] = '\0';
        words[i] = to;
        to += n + 1;
        r->failed |= i > 0 && strcmp(words[i - 1], words[i]) >= 0;
    }
    if (r->failed) {
        free(words);
        return NULL;
    }
    return words;
}

/* Returns the count model that comes next in r, or NULL, and r has failed. */
static count_model_data *take_counts(byte_reader *r)
{
    count_model_data *data = calloc(1, sizeof *data);
    if (data == NULL) {
        r->failed = 1;
        return NULL;
    }
    data->order = (int)take_up_to(r, 1, COUNT_MODEL_MAX_ORDER);
    int has_words = (int)take_up_to(r, 1, 1);
    data->window = (size_t)take_up_to(r, 4, 1u << 20);
    data->threshold = take_double(r);
    data->growth = take_double(r);
    data->word_count = (size_t)take_up_to(r, 4, UINT16_MAX - 1);
    if (has_words)
        data->words = take_words(r, data->word_count);
    uint64_t runs = take_fixed(r, 8), bytes = take_fixed(r, 8);
    r->failed |= bytes > r->len - r->at || runs > bytes / 3;
    uint64_t *table = r->failed ? NULL : calloc((size_t)bytes / 8 + 1, sizeof *table);
    r->failed |= table == NULL;
    const unsigned char *s = r->failed ? NULL : take_bytes(r, (size_t)bytes);
    for (size_t i = 0; s != NULL && i < bytes; i++)
        table[i / 8] |= (uint64_t)s[i] << (i % 8 * 8);
    data->table = table;
    data->table_bytes = (size_t)bytes;
    data->runs = (size_t)runs;
    if (r->failed) {
        free_count_data(data);
        return NULL;
    }
    return data;
}

/* Reads the rules that come next in r into data. r has failed when they end early or memory runs out. */
static void take_rules(byte_reader *r, count_model_data *data)
{
    size_t count = (size_t)take_up_to(r, 4, UINT16_MAX);
    r->failed |= count > (r->len - r->at) / 4;
    grammar_rule *rules = r->failed ? NULL : malloc((count + 1) * sizeof *rules);
    r->failed |= rules == NULL;
    for (size_t i = 0; i < count && !r->failed; i++) {
        rules[i].left = (uint16_t)take_fixed(r, 2);
        rules[i].right = (uint16_t)take_fixed(r, 2);
    }
    data->rules = rules;
    data->rule_count = r->failed ? 0 : count;
}

/* Returns the points that come next in r, or NULL, and r has failed. */
static word_points_data *take_points(byte_reader *r)
{
    word_points_data *data = calloc(1, sizeof *data);
    if (data == NULL) {
        r->failed = 1;
        return NULL;
    }
    data->threshold = take_double(r);
    data->growth = take_double(r);
    data->count = (size_t)take_up_to(r, 4, UINT16_MAX - 1);
    data->words = take_words(r, data->count);
    double *points = r->failed ? NULL : malloc((data->count + 1) * sizeof *points);
    r->failed |= points == NULL;
    for (size_t i = 0; i < data->count && !r->failed; i++)
        points[i] = take_double(r);
    data->points = points;
    if (r->failed) {
        free_point_data(data);
        return NULL;
    }
    return data;
}

/* Fills out from the len bytes at data, the whole file. Returns 0, or -1 when they are no intact model file. */
static int parse_file(const unsigned char *data, size_t len, model_file *out)
{
    byte_reader r = {data, len, 0, 0};
    const unsigned char *start = take_bytes(&r, sizeof magic);
    if (start == NULL || memcmp(start, magic, sizeof magic) != 0)
        return -1;
    uint64_t length = take_fixed(&r, 8);
    out->checksum = take_fixed(&r, 8);
    if (r.failed || length != len - HEADER_BYTES || checksum_of(data + HEADER_BYTES, len - HEADER_BYTES) != out->checksum)
        return -1;
    out->view.normalise = (int)take_up_to(&r, 1, 2);
    out->view.decode = (int)take_up_to(&r, 1, 2);
    out->view.collapse = (int)take_up_to(&r, 1, 1);
    out->view.clean = (int)take_up_to(&r, 1, CLEAN_BOTH);
    out->view.fixed_names = (int)take_up_to(&r, 1, 1);
    size_t n = (size_t)take_fixed(&r, 4);
    const unsigned char *about = take_bytes(&r, n);
    out->about = about != NULL ? malloc(n + 1) : NULL;
    if (out->about == NULL)
        return -1;
    memcpy(out->about, about, n);
    out->about[n] = '\0';
    unsigned parts = (unsigned)take_up_to(&r, 1, ALL_PARTS);
    if (!r.failed && (parts & HAS_CODE)) {
        out->code = take_counts(&r);
        if (out->code != NULL)
            out->code->fixed_names = out->view.fixed_names;
    }
    if (!r.failed && (parts & HAS_COMMANDS))
        out->commands = take_counts(&r);
    if (!r.failed && (parts & HAS_HIDDEN))
        out->hidden = take_counts(&r);
    if (!r.failed && (parts & HAS_POINTS))
        out->points = take_points(&r);
    if (!r.failed && (parts & HAS_GRAMMAR) && (out->grammar = take_counts(&r)) != NULL)
        take_rules(&r, out->grammar);
    return r.failed || parts == 0 || r.at != r.len ? -1 : 0;
}

int model_file_read(const char *path, model_file *out)
{
    *out = (model_file){0};
    size_t len;
    unsigned char *data = read_file(path, &len);
    if (data == NULL) {
        complain("%s: %s", path, strerror(errno));
        return -1;
    }
    int rc = len > MODEL_FILE_MOST ? -1 : parse_file(data, len, out);
    free(data);
    if (rc != 0) {
        model_file_free(out);
        complain("%s: not a model file of packguard light, or damaged", path);
    }
    return rc;
}

double model_points_limit(const model_file *m, size_t total)
{
    size_t window = m->code != NULL ? m->code->window : 1;
    return m->points != NULL ? m->points->threshold + limit_rise(m->points->growth, total, window) : 0.0;
}

void free_count_data(count_model_data *data)
{
    if (data == NULL)
        return;
    free((void *)data->words);
    free((void *)data->table);
    free((void *)data->rules);
    free(data);
}

void free_point_data(word_points_data *data)
{
    if (data == NULL)
        return;
    free((void *)data->words);
    free((void *)data->points);
    free(data);
}

void model_file_free(model_file *m)
{
    free_count_data(m->code);
    free_count_data(m->commands);
    free_point_data(m->points);
    free_count_data(m->hidden);
    free_count_data(m->grammar);
    free(m->about);
    *m = (model_file){0};
}
