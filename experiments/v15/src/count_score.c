#define _GNU_SOURCE

#include "context_model.h"

#include <math.h>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BLOCK 512u
#define ORDER_CHOICES 3
#define WINDOW_CHOICES 3

static const int orders[ORDER_CHOICES] = {3, 4, 6};

/* One file of the corpus: its package, where its symbols start, how many there are and their hash. */
typedef struct {
    size_t package;
    size_t start;
    size_t count;
    uint64_t hash;
} corpus_file;

/* The corpus, the role of every package (m or b counted, s scored, - unused) and the three window lengths. */
typedef struct {
    uint16_t *symbols;
    size_t symbol_count;
    corpus_file *files;
    size_t file_count;
    char *roles;
    size_t package_count;
    size_t windows[WINDOW_CHOICES];
    uint32_t alphabet;
} corpus;

/* One side being counted: which files it uses, the most symbols a package may give, and the finished model. */
typedef struct {
    const corpus *c;
    char role;
    unsigned char *use;
    size_t *package_total;
    size_t cap;
    context_model model;
    int failed;
} side;

/* The best window of one package under each setting: its score, the file it is in and its first symbol there. */
typedef struct {
    double score[ORDER_CHOICES][WINDOW_CHOICES];
    size_t file[ORDER_CHOICES][WINDOW_CHOICES];
    size_t at[ORDER_CHOICES][WINDOW_CHOICES];
    size_t symbols;
} package_score;

/* What the scoring threads share. */
typedef struct {
    const corpus *c;
    const context_model *malware;
    const context_model *benign;
    package_score *scores;
    size_t next;
    int failed;
    pthread_mutex_t take;
} scoring;

/* Reads a whole file into a malloc'd, 0-terminated buffer and stores its length. Returns NULL on failure. */
static char *slurp(const char *prefix, const char *suffix, size_t *len)
{
    char path[4096];
    snprintf(path, sizeof path, "%s%s", prefix, suffix);
    FILE *f = fopen(path, "rb");
    if (f == NULL)
        return NULL;
    char *data = NULL;
    if (fseek(f, 0, SEEK_END) == 0) {
        long size = ftell(f);
        rewind(f);
        data = size >= 0 ? malloc((size_t)size + 1) : NULL;
        if (data != NULL && fread(data, 1, (size_t)size, f) == (size_t)size) {
            data[size] = '\0';
            *len = (size_t)size;
        } else {
            free(data);
            data = NULL;
        }
    }
    fclose(f);
    return data;
}

/* Loads what tokenise wrote under prefix and the roles file, one character per package. Returns 0 or -1. */
static int load(corpus *c, const char *prefix, const char *roles)
{
    size_t bytes, text_len, vocab_len;
    c->symbols = (uint16_t *)slurp(prefix, ".symbols", &bytes);
    char *text = slurp(prefix, ".files", &text_len);
    char *vocab = slurp(prefix, ".vocab", &vocab_len);
    c->roles = slurp(roles, "", &c->package_count);
    if (c->symbols == NULL || text == NULL || vocab == NULL || c->roles == NULL)
        return -1;
    c->symbol_count = bytes / sizeof(uint16_t);
    while (c->package_count > 0 && c->roles[c->package_count - 1] == '\n')
        c->package_count--;
    for (size_t i = 0; i < vocab_len; i++)
        c->alphabet += vocab[i] == '\n';
    size_t lines = 0;
    for (size_t i = 0; i < text_len; i++)
        lines += text[i] == '\n';
    c->files = malloc((lines + 1) * sizeof *c->files);
    if (c->files == NULL)
        return -1;
    char *p = text;
    for (size_t i = 0; i < lines; i++) {
        corpus_file f;
        f.package = strtoull(p, &p, 10);
        f.start = strtoull(p, &p, 10);
        f.count = strtoull(p, &p, 10);
        f.hash = strtoull(p, &p, 16);
        if (f.package >= c->package_count || f.start + f.count > c->symbol_count)
            return -1;
        c->files[c->file_count++] = f;
    }
    free(text);
    free(vocab);
    return 0;
}

/* Orders file numbers by hash, then by number, for qsort_r(). */
static int by_hash(const void *a, const void *b, void *files)
{
    size_t x = *(const size_t *)a, y = *(const size_t *)b;
    uint64_t hx = ((const corpus_file *)files)[x].hash, hy = ((const corpus_file *)files)[y].hash;
    return hx != hy ? (hx < hy ? -1 : 1) : (x < y ? -1 : x > y);
}

/*
 * Chooses the files each side counts: the first copy of every distinct file
 * of its packages, without the files that both sides hold. Returns 0 or -1.
 */
static int choose_files(const corpus *c, side *malware, side *benign)
{
    size_t *order = malloc((c->file_count + 1) * sizeof *order);
    if (order == NULL)
        return -1;
    for (size_t i = 0; i < c->file_count; i++)
        order[i] = i;
    qsort_r(order, c->file_count, sizeof *order, by_hash, c->files);
    for (size_t i = 0, end; i < c->file_count; i = end) {
        size_t first_m = SIZE_MAX, first_b = SIZE_MAX;
        for (end = i; end < c->file_count && c->files[order[end]].hash == c->files[order[i]].hash; end++) {
            char role = c->roles[c->files[order[end]].package];
            if (role == 'm' && first_m == SIZE_MAX)
                first_m = order[end];
            if (role == 'b' && first_b == SIZE_MAX)
                first_b = order[end];
        }
        if (first_m != SIZE_MAX && first_b == SIZE_MAX) {
            malware->use[first_m] = 1;
            malware->package_total[c->files[first_m].package] += c->files[first_m].count;
        }
        if (first_b != SIZE_MAX && first_m == SIZE_MAX) {
            benign->use[first_b] = 1;
            benign->package_total[c->files[first_b].package] += c->files[first_b].count;
        }
    }
    free(order);
    return 0;
}

/* Returns how many symbols side s gives when no package gives more than cap. */
static size_t capped_total(const side *s, size_t cap)
{
    size_t total = 0;
    for (size_t i = 0; i < s->c->package_count; i++)
        total += s->package_total[i] < cap ? s->package_total[i] : cap;
    return total;
}

/*
 * Sets the cap of the larger side to the highest one that gives no more
 * symbols than the smaller side has, so that every package still counts and
 * only the big ones are cut.
 */
static void balance(side *a, side *b)
{
    size_t total_a = capped_total(a, SIZE_MAX), total_b = capped_total(b, SIZE_MAX);
    side *large = total_a > total_b ? a : b;
    size_t target = total_a > total_b ? total_b : total_a;
    size_t low = 0, high = total_a + total_b;
    a->cap = b->cap = SIZE_MAX;
    while (low < high) {
        size_t mid = low + (high - low + 1) / 2;
        if (capped_total(large, mid) <= target)
            low = mid;
        else
            high = mid - 1;
    }
    large->cap = low;
}

/*
 * Thread body: counts the chosen files of one side. A package above the cap
 * gives the start of each of its blocks of BLOCK symbols, the same share of
 * every block, which adds up to the cap within one symbol.
 */
static void *count_side(void *arg)
{
    side *s = arg;
    const corpus *c = s->c;
    size_t *done = calloc(c->package_count + 1, sizeof *done);
    s->failed = done == NULL || model_init(&s->model, c->alphabet) != 0;
    for (size_t i = 0; i < c->file_count && !s->failed; i++) {
        const corpus_file *f = &c->files[i];
        if (!s->use[i])
            continue;
        size_t total = s->package_total[f->package];
        if (total <= s->cap) {
            s->failed = model_count(&s->model, c->symbols + f->start, f->count) != 0;
            continue;
        }
        double share = (double)s->cap / (double)total;
        for (size_t at = 0; at < f->count && !s->failed; at += BLOCK) {
            size_t n = f->count - at < BLOCK ? f->count - at : BLOCK;
            size_t before = done[f->package];
            size_t take = (size_t)(floor((double)(before + n) * share) - floor((double)before * share));
            done[f->package] = before + n;
            s->failed = model_count(&s->model, c->symbols + f->start + at, take) != 0;
        }
    }
    free(done);
    return NULL;
}

/*
 * Scores file number i of the corpus and improves best with its best
 * windows. diff has room for ORDER_CHOICES values per symbol. A window's
 * score is the sum of its bits divided by the full window length, so a file
 * shorter than the window needs stronger evidence per symbol.
 */
static void score_file(const scoring *w, size_t i, double *diff, package_score *best)
{
    const corpus_file *f = &w->c->files[i];
    const uint16_t *s = w->c->symbols + f->start;
    double pm[MODEL_MAX_ORDER + 1], pb[MODEL_MAX_ORDER + 1];
    for (size_t at = 0; at < f->count; at++) {
        symbol_probability(w->malware, s, at, pm);
        symbol_probability(w->benign, s, at, pb);
        for (int o = 0; o < ORDER_CHOICES; o++)
            diff[at * ORDER_CHOICES + (size_t)o] = log2(pm[orders[o]] / pb[orders[o]]);
    }
    for (int o = 0; o < ORDER_CHOICES; o++)
        for (int v = 0; v < WINDOW_CHOICES; v++) {
            size_t window = w->c->windows[v];
            double sum = 0;
            for (size_t at = 0; at < f->count; at++) {
                sum += diff[at * ORDER_CHOICES + (size_t)o];
                if (at >= window)
                    sum -= diff[(at - window) * ORDER_CHOICES + (size_t)o];
                if ((at + 1 >= window || at + 1 == f->count) && sum / (double)window > best->score[o][v]) {
                    best->score[o][v] = sum / (double)window;
                    best->file[o][v] = i;
                    best->at[o][v] = at + 1 > window ? at + 1 - window : 0;
                }
            }
        }
    best->symbols += f->count;
}

/* Thread body: scores one package after another; the files of a package follow each other in the corpus. */
static void *score_packages(void *arg)
{
    scoring *w = arg;
    const corpus *c = w->c;
    size_t longest = 1;
    for (size_t i = 0; i < c->file_count; i++)
        if (c->files[i].count > longest)
            longest = c->files[i].count;
    double *diff = malloc(longest * ORDER_CHOICES * sizeof *diff);
    for (;;) {
        pthread_mutex_lock(&w->take);
        w->failed |= diff == NULL;
        size_t first = w->failed ? c->file_count : w->next;
        size_t end = first;
        while (end < c->file_count && c->files[end].package == c->files[first].package)
            end++;
        w->next = end;
        pthread_mutex_unlock(&w->take);
        if (first >= c->file_count)
            break;
        size_t package = c->files[first].package;
        for (size_t i = first; c->roles[package] == 's' && i < end; i++)
            score_file(w, i, diff, &w->scores[package]);
    }
    free(diff);
    return NULL;
}

/* Writes one CSV line per scored package that holds symbols. Returns 0 or -1. */
static int write_scores(const corpus *c, const package_score *scores, const char *path)
{
    FILE *f = fopen(path, "w");
    if (f == NULL)
        return -1;
    fprintf(f, "package,symbols");
    for (int o = 0; o < ORDER_CHOICES; o++)
        for (int v = 0; v < WINDOW_CHOICES; v++)
            fprintf(f, ",o%d_w%zu,o%d_w%zu_file,o%d_w%zu_at", orders[o], c->windows[v], orders[o], c->windows[v],
                    orders[o], c->windows[v]);
    fputc('\n', f);
    for (size_t i = 0; i < c->package_count; i++) {
        if (c->roles[i] != 's' || scores[i].symbols == 0)
            continue;
        fprintf(f, "%zu,%zu", i, scores[i].symbols);
        for (int o = 0; o < ORDER_CHOICES; o++)
            for (int v = 0; v < WINDOW_CHOICES; v++)
                fprintf(f, ",%.6f,%zu,%zu", scores[i].score[o][v], scores[i].file[o][v], scores[i].at[o][v]);
        fputc('\n', f);
    }
    return fclose(f) == 0 ? 0 : -1;
}

/*
 * count_score <corpus-prefix> <roles> <out.csv> <threads> <w1> <w2> <w3> [whole]:
 * counts the packages with role m and b, balances the two sides unless whole
 * is given, and scores those with role s, with every order of orders and the
 * three windows.
 */
int main(int argc, char **argv)
{
    corpus c = {0};
    int whole = argc == 9 && strcmp(argv[8], "whole") == 0;
    if (argc != 8 && !whole) {
        fprintf(stderr, "usage: count_score <corpus-prefix> <roles> <out.csv> <threads> <w1> <w2> <w3> [whole]\n");
        return 2;
    }
    for (int v = 0; v < WINDOW_CHOICES; v++)
        c.windows[v] = strtoull(argv[5 + v], NULL, 10);
    if (c.windows[0] == 0 || c.windows[1] == 0 || c.windows[2] == 0 || load(&c, argv[1], argv[2]) != 0) {
        fprintf(stderr, "cannot load %s with %s\n", argv[1], argv[2]);
        return 1;
    }
    side sides[2] = {{.c = &c, .role = 'm'}, {.c = &c, .role = 'b'}};
    for (int i = 0; i < 2; i++) {
        sides[i].use = calloc(c.file_count + 1, 1);
        sides[i].package_total = calloc(c.package_count + 1, sizeof(size_t));
        if (sides[i].use == NULL || sides[i].package_total == NULL)
            return 1;
    }
    if (choose_files(&c, &sides[0], &sides[1]) != 0)
        return 1;
    balance(&sides[0], &sides[1]);
    if (whole)
        sides[0].cap = sides[1].cap = SIZE_MAX;
    pthread_t counter;
    int threaded = pthread_create(&counter, NULL, count_side, &sides[0]) == 0;
    if (!threaded)
        count_side(&sides[0]);
    count_side(&sides[1]);
    if (threaded)
        pthread_join(counter, NULL);
    if (sides[0].failed || sides[1].failed) {
        fprintf(stderr, "out of memory while counting\n");
        return 1;
    }
    for (int i = 0; i < 2; i++)
        printf("%c available %zu counted %llu cap %zu contexts %zu followers %zu MiB %zu\n", sides[i].role,
               capped_total(&sides[i], SIZE_MAX), (unsigned long long)sides[i].model.symbols, sides[i].cap,
               sides[i].model.contexts.used, sides[i].model.followers.used,
               (sides[i].model.contexts.cap + sides[i].model.followers.cap + sides[i].model.distinct.cap) * 12 >> 20);
    fflush(stdout);

    scoring w = {.c = &c, .malware = &sides[0].model, .benign = &sides[1].model};
    w.scores = malloc((c.package_count + 1) * sizeof *w.scores);
    if (w.scores == NULL)
        return 1;
    for (size_t i = 0; i < c.package_count; i++) {
        memset(&w.scores[i], 0, sizeof w.scores[i]);
        for (int o = 0; o < ORDER_CHOICES; o++)
            for (int v = 0; v < WINDOW_CHOICES; v++)
                w.scores[i].score[o][v] = -INFINITY;
    }
    pthread_mutex_init(&w.take, NULL);
    pthread_t threads[16];
    size_t wanted = strtoull(argv[4], NULL, 10), started = 0;
    while (started < wanted && started < 16 && pthread_create(&threads[started], NULL, score_packages, &w) == 0)
        started++;
    if (started == 0)
        score_packages(&w);
    for (size_t i = 0; i < started; i++)
        pthread_join(threads[i], NULL);
    if (w.failed || write_scores(&c, w.scores, argv[3]) != 0) {
        fprintf(stderr, "scoring failed\n");
        return 1;
    }
    for (int i = 0; i < 2; i++) {
        model_free(&sides[i].model);
        free(sides[i].use);
        free(sides[i].package_total);
    }
    free(w.scores);
    free(c.symbols);
    free(c.files);
    free(c.roles);
    return 0;
}
