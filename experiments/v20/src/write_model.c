#define _GNU_SOURCE

#include "../../v15/src/context_model.h"

#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define SYMBOL_BITS 16
#define LONGEST_RUN 4

static int count_and_note(context_model *m, const uint16_t *s, size_t n);

#define main count_score_main
#define model_count count_and_note
#include "../../v15/src/count_score.c"
#undef model_count
#undef main

/* Every run of symbols one side counted, packed two bytes per symbol, in the order they were met. */
typedef struct {
    uint64_t *runs;
    size_t count;
    size_t cap;
} run_list;

/* The bytes of the packed table. */
typedef struct {
    unsigned char *data;
    size_t len;
    size_t cap;
} byte_list;

static run_list noted;
static size_t longest_run;

/* Counts s in m as model_count() does and notes every run of 1 to longest_run symbols that ends in it. */
static int count_and_note(context_model *m, const uint16_t *s, size_t n)
{
    if (noted.count + n * longest_run > noted.cap) {
        size_t cap = (noted.count + n * longest_run) * 3 / 2;
        uint64_t *more = realloc(noted.runs, cap * sizeof *more);
        if (more == NULL)
            return -1;
        noted.runs = more;
        noted.cap = cap;
    }
    for (size_t at = 0; at < n; at++) {
        uint64_t run = 0;
        for (size_t k = 0; k < longest_run && k <= at; k++) {
            run |= ((uint64_t)s[at - k] + 1) << (SYMBOL_BITS * k);
            noted.runs[noted.count++] = run;
        }
    }
    return model_count(m, s, n);
}

/* Orders runs by their packed value, which puts shorter runs first. */
static int by_value(const void *a, const void *b)
{
    uint64_t x = *(const uint64_t *)a, y = *(const uint64_t *)b;
    return x < y ? -1 : x > y;
}

/* Appends x to out in groups of 7 bits, low ones first, the high bit set on all but the last. Returns 0 or -1. */
static int put(byte_list *out, uint64_t x)
{
    if (out->len + 10 > out->cap) {
        size_t cap = out->cap ? out->cap * 2 : 1 << 16;
        unsigned char *more = realloc(out->data, cap);
        if (more == NULL)
            return -1;
        out->data = more;
        out->cap = cap;
    }
    for (; x >= 0x80; x >>= 7)
        out->data[out->len++] = (unsigned char)(x | 0x80);
    out->data[out->len++] = (unsigned char)x;
    return 0;
}

/* Moves *at past the entries of r equal to run and returns how many there were. */
static uint64_t take(const run_list *r, size_t *at, uint64_t run)
{
    size_t first = *at;
    while (*at < r->count && r->runs[*at] == run)
        (*at)++;
    return *at - first;
}

/* Packs every distinct run as its distance from the last one, its malware and its benign count. Returns 0 or -1. */
static int pack(const run_list *m, const run_list *b, byte_list *out, size_t *distinct)
{
    uint64_t last = 0;
    for (size_t i = 0, j = 0; i < m->count || j < b->count; ++*distinct) {
        uint64_t run = j >= b->count || (i < m->count && m->runs[i] < b->runs[j]) ? m->runs[i] : b->runs[j];
        uint64_t in_m = take(m, &i, run), in_b = take(b, &j, run);
        if (put(out, run - last) != 0 || put(out, in_m) != 0 || put(out, in_b) != 0)
            return -1;
        last = run;
    }
    return 0;
}

/*
 * Writes the model as the C source file src/fixed_model_data.c. A question
 * mark is escaped, because C reads ??= in a string as a trigraph.
 * Returns 0 or -1.
 */
static int write_source(const char *path, const char *vocab, const byte_list *table, size_t distinct, int order,
                        size_t window, const char *threshold)
{
    FILE *f = fopen(path, "wb");
    if (f == NULL)
        return -1;
    fprintf(f, "#include \"count_model.h\"\n\nstatic const char *const words[] = {");
    size_t words = 0;
    for (const char *p = vocab; *p != '\0'; words++) {
        size_t n = strcspn(p, "\n");
        fputs(words % 6 == 0 ? "\n    \"" : " \"", f);
        for (size_t i = 0; i < n; i++)
            fprintf(f, "%s%c", p[i] == '?' || p[i] == '"' || p[i] == '\\' ? "\\" : "", p[i]);
        fputs("\",", f);
        p += n + (p[n] == '\n');
    }
    fprintf(f, "\n};\n\nstatic const uint64_t table[] = {");
    for (size_t i = 0; i < table->len; i += 8) {
        uint64_t x = 0;
        for (size_t k = 0; k < 8 && i + k < table->len; k++)
            x |= (uint64_t)table->data[i + k] << (8 * k);
        fprintf(f, "%s0x%" PRIx64 ",", i % 48 == 0 ? "\n    " : " ", x);
    }
    fprintf(f, "\n};\n\nconst count_model_data js_fixed_count_model = {\n    .words = words,\n    .word_count = %zu,\n"
               "    .table = table,\n    .table_bytes = %zu,\n    .runs = %zu,\n    .order = %d,\n    .window = %zu,\n"
               "    .threshold = %s,\n    .fixed_names = 1,\n};\n", words, table->len, distinct, order, window, threshold);
    return fclose(f) == 0 ? 0 : -1;
}

/*
 * write_model <corpus-prefix> <roles> <order> <window> <threshold> <out.c>
 * <scores.csv>: does what v17's program of this name does for more words than
 * fit in a byte: counts the packages as count_score does, writes the counts as
 * C source and scores every counted package with v15's own code, so that the
 * scanner can be compared with it.
 */
int main(int argc, char **argv)
{
    if (argc != 8)
        return 2;
    corpus c = {.windows = {64, 256, 1024}};
    int order = atoi(argv[3]);
    size_t window = strtoull(argv[4], NULL, 10), vocab_len;
    longest_run = (size_t)order + 1;
    char *vocab = slurp(argv[1], ".vocab", &vocab_len);
    if (order < 1 || longest_run > LONGEST_RUN || vocab == NULL || load(&c, argv[1], argv[2]) != 0
        || c.alphabet > UINT16_MAX - 1)
        return 1;
    side sides[2] = {{.c = &c, .role = 'm'}, {.c = &c, .role = 'b'}};
    run_list runs[2];
    for (int i = 0; i < 2; i++) {
        sides[i].use = calloc(c.file_count + 1, 1);
        sides[i].package_total = calloc(c.package_count + 1, sizeof(size_t));
        if (sides[i].use == NULL || sides[i].package_total == NULL)
            return 1;
    }
    if (choose_files(&c, &sides[0], &sides[1]) != 0)
        return 1;
    balance(&sides[0], &sides[1]);
    for (int i = 0; i < 2; i++) {
        noted = (run_list){0};
        count_side(&sides[i]);
        runs[i] = noted;
        if (sides[i].failed)
            return 1;
        qsort(runs[i].runs, runs[i].count, sizeof *runs[i].runs, by_value);
        printf("%c counted %" PRIu64 " cap %zu\n", sides[i].role, sides[i].model.symbols, sides[i].cap);
    }
    byte_list table = {0};
    size_t distinct = 0;
    if (pack(&runs[0], &runs[1], &table, &distinct) != 0
        || write_source(argv[6], vocab, &table, distinct, order, window, argv[5]) != 0)
        return 1;
    printf("%zu distinct runs, %zu bytes packed\n", distinct, table.len);
    free(runs[0].runs);
    free(runs[1].runs);

    for (size_t i = 0; i < c.package_count; i++)
        c.roles[i] = c.roles[i] == '-' ? '-' : 's';
    scoring w = {.c = &c, .malware = &sides[0].model, .benign = &sides[1].model};
    w.scores = calloc(c.package_count + 1, sizeof *w.scores);
    if (w.scores == NULL)
        return 1;
    for (size_t i = 0; i < c.package_count; i++)
        for (int o = 0; o < ORDER_CHOICES; o++)
            for (int v = 0; v < WINDOW_CHOICES; v++)
                w.scores[i].score[o][v] = -INFINITY;
    pthread_mutex_init(&w.take, NULL);
    pthread_t second;
    int threaded = pthread_create(&second, NULL, score_packages, &w) == 0;
    score_packages(&w);
    if (threaded)
        pthread_join(second, NULL);
    return w.failed || write_scores(&c, w.scores, argv[7]) != 0;
}
