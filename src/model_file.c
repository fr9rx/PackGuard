#include "model_file.h"

#include "chunker.h"
#include "message.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#define HAS_CODE     1u
#define HAS_COMMANDS 2u
#define HAS_POINTS   4u
#define HAS_HIDDEN   8u
#define HAS_GRAMMAR  16u
#define ALL_PARTS    31u
#define MAGIC        "PGLIGHT1"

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
    uint64_t checksum;
    start_model_file(&w, MAGIC);
    put_view(&w, &m->view);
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
    return finish_model_file(&w, path, MODEL_FILE_MOST, &checksum);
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
    if (open_model_file(&r, MAGIC, &out->checksum) != 0)
        return -1;
    out->view = take_view(&r);
    out->about = take_text(&r);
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
