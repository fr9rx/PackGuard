#define _GNU_SOURCE
#define WRITE_MODEL_PARTS_ONLY
#include "../../v17/src/write_model.c"

#include "repair.h"

enum { PROBABILITIES = MODEL_MAX_ORDER + 1 };

#undef MODEL_MAX_ORDER
#define MODEL_MAX_ORDER 3
#define model_count count_symbols
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Warray-parameter"
#include "../../v15/src/context_model.c"
#pragma GCC diagnostic pop
#undef model_count

#define RULE_ORDERS MODEL_MAX_ORDER
#define RUN_BITS 16
#define SIZES 3

static const size_t grammar_sizes[SIZES] = {256, 1024, 4096};

/* Where model_count() puts the code that v15's count_side() chose: the grammar being learned and the side at work. */
typedef struct {
    repair *grammar;
    const corpus *c;
    const uint32_t *groups;
    int side;
} piece_sink;

/* The best window of one package for every longest context and window: its score, its file and its first token. */
typedef struct {
    double score[RULE_ORDERS][WINDOW_CHOICES];
    size_t file[RULE_ORDERS][WINDOW_CHOICES];
    size_t at[RULE_ORDERS][WINDOW_CHOICES];
    size_t tokens;
} rule_score;

/* What the scoring threads share: rules from to to are still to be applied to the files, whose lengths are counts. */
typedef struct {
    corpus *c;
    const repair *grammar;
    const uint32_t *lengths;
    size_t *counts;
    size_t from;
    size_t to;
    context_model models[2];
    rule_score *scores;
    size_t next;
    size_t checked;
    size_t different;
    int failed;
    pthread_mutex_t take;
} rule_scoring;

/* The settings of the shipped model, as text where they are copied into the C source. */
typedef struct {
    size_t rules;
    int order;
    size_t window;
    const char *threshold;
} ship_settings;

static piece_sink sink;

/* Returns the number of the package that the symbols at s belong to. The files of the corpus are in order of start. */
static size_t package_at(const corpus *c, const uint16_t *s)
{
    size_t at = (size_t)(s - c->symbols), low = 0, high = c->file_count;
    while (high - low > 1) {
        size_t mid = low + (high - low) / 2;
        if (c->files[mid].start <= at)
            low = mid;
        else
            high = mid;
    }
    return c->files[low].package;
}

/*
 * Stands in for v15's model_count(), so that count_side() hands the files and
 * shares it chose to the grammar instead of counting their tokens.
 */
int model_count(context_model *m, const uint16_t *s, size_t n)
{
    (void)m;
    return n == 0 ? 0 : repair_add(sink.grammar, s, n, sink.groups[package_at(sink.c, s)], sink.side);
}

/* Reads one group number per package from the file at path. Returns a malloc'd array, or NULL on failure. */
static uint32_t *read_groups(const char *path, size_t packages)
{
    size_t len;
    char *text = slurp(path, "", &len);
    uint32_t *groups = calloc(packages + 1, sizeof *groups);
    if (text == NULL || groups == NULL)
        return NULL;
    char *p = text, *end;
    for (size_t i = 0; i < packages; i++, p = end) {
        groups[i] = (uint32_t)strtoul(p, &end, 10);
        if (end == p || groups[i] >= packages)
            return NULL;
    }
    free(text);
    return groups;
}

/* Fills grammar with the code v15 counts: the same files, balanced in the same way, cut at the same places. */
static int collect_pieces(const corpus *c, const uint32_t *groups, repair *grammar)
{
    side sides[2] = {{.c = c, .role = 'm'}, {.c = c, .role = 'b'}};
    for (int i = 0; i < 2; i++) {
        sides[i].use = calloc(c->file_count + 1, 1);
        sides[i].package_total = calloc(c->package_count + 1, sizeof(size_t));
        if (sides[i].use == NULL || sides[i].package_total == NULL)
            return -1;
    }
    if (choose_files(c, &sides[0], &sides[1]) != 0)
        return -1;
    balance(&sides[0], &sides[1]);
    for (int i = 0; i < 2; i++) {
        size_t before = grammar->piece_count, tokens = 0;
        sink = (piece_sink){grammar, c, groups, i};
        count_side(&sides[i]);
        if (sides[i].failed)
            return -1;
        for (size_t k = before; k < grammar->piece_count; k++)
            tokens += grammar->pieces[k].count;
        printf("%c tokens %zu cap %zu pieces %zu\n", sides[i].role, tokens, sides[i].cap, grammar->piece_count - before);
        model_free(&sides[i].model);
        free(sides[i].use);
        free(sides[i].package_total);
    }
    return 0;
}

/* Counts the pieces of both sides, as the rules read them, in models. Returns 0, or -1 when memory runs out. */
static int count_pieces(const repair *g, context_model models[2])
{
    if (model_init(&models[0], g->words + (uint32_t)g->rule_count) != 0
        || model_init(&models[1], g->words + (uint32_t)g->rule_count) != 0)
        return -1;
    for (size_t i = 0; i < g->piece_count; i++)
        if (count_symbols(&models[g->pieces[i].side], g->pieces[i].symbols, g->pieces[i].count) != 0)
            return -1;
    return 0;
}

/* Hashes the tokens that symbol stands for, one after another, into *h as tokenise did, and counts them in *n. */
static void hash_tokens(const repair *g, uint16_t symbol, uint64_t *h, size_t *n)
{
    if (symbol >= g->words) {
        hash_tokens(g, g->rules[symbol - g->words].left, h, n);
        hash_tokens(g, g->rules[symbol - g->words].right, h, n);
        return;
    }
    *h = (*h ^ (symbol & 0xff)) * 0x100000001b3u;
    *h = (*h ^ (symbol >> 8)) * 0x100000001b3u;
    ++*n;
}

/* Returns 1 when expanding the symbols of file i gives the tokens it was read with, otherwise 0. */
static int expands_back(const rule_scoring *w, size_t i)
{
    const corpus_file *f = &w->c->files[i];
    uint64_t h = 0xcbf29ce484222325u;
    size_t n = 0;
    for (size_t at = 0; at < w->counts[i]; at++)
        hash_tokens(w->grammar, w->c->symbols[f->start + at], &h, &n);
    return n == f->count && h == f->hash;
}

/*
 * Scores file i and improves best with its best windows. The bits of a
 * symbol are spread evenly over the tokens it stands for, and windows are
 * measured in tokens. diff has room for RULE_ORDERS values per token.
 */
static void score_rule_file(const rule_scoring *w, size_t i, double *diff, rule_score *best)
{
    const corpus_file *f = &w->c->files[i];
    const uint16_t *s = w->c->symbols + f->start;
    double pm[PROBABILITIES], pb[PROBABILITIES];
    size_t token = 0;
    for (size_t at = 0; at < w->counts[i]; at++) {
        size_t end = token + w->lengths[s[at]];
        symbol_probability(&w->models[0], s, at, pm);
        symbol_probability(&w->models[1], s, at, pb);
        for (int o = 0; o < RULE_ORDERS; o++) {
            double each = log2(pm[o + 1] / pb[o + 1]) / (double)w->lengths[s[at]];
            for (size_t t = token; t < end; t++)
                diff[t * RULE_ORDERS + (size_t)o] = each;
        }
        token = end;
    }
    for (int o = 0; o < RULE_ORDERS; o++)
        for (int v = 0; v < WINDOW_CHOICES; v++) {
            size_t window = w->c->windows[v];
            double sum = 0;
            for (size_t t = 0; t < token; t++) {
                sum += diff[t * RULE_ORDERS + (size_t)o];
                if (t >= window)
                    sum -= diff[(t - window) * RULE_ORDERS + (size_t)o];
                if ((t + 1 >= window || t + 1 == token) && sum / (double)window > best->score[o][v]) {
                    best->score[o][v] = sum / (double)window;
                    best->file[o][v] = i;
                    best->at[o][v] = t + 1 > window ? t + 1 - window : 0;
                }
            }
        }
    best->tokens += token;
}

/* Thread body: applies the new rules to the files of one package after another, checks them and scores them. */
static void *score_rule_packages(void *arg)
{
    rule_scoring *w = arg;
    corpus *c = w->c;
    size_t longest = 1, checked = 0, different = 0;
    for (size_t i = 0; i < c->file_count; i++)
        if (c->files[i].count > longest)
            longest = c->files[i].count;
    double *diff = malloc(longest * RULE_ORDERS * sizeof *diff);
    for (;;) {
        pthread_mutex_lock(&w->take);
        w->failed |= diff == NULL;
        size_t first = w->failed ? c->file_count : w->next, end = first;
        while (end < c->file_count && c->files[end].package == c->files[first].package)
            end++;
        w->next = end;
        pthread_mutex_unlock(&w->take);
        if (first >= c->file_count)
            break;
        size_t package = c->files[first].package;
        for (size_t i = first; c->roles[package] == 's' && i < end; i++) {
            for (size_t k = w->from; k < w->to; k++)
                w->counts[i] = repair_replace(c->symbols + c->files[i].start, w->counts[i], w->grammar->rules[k].left,
                                              w->grammar->rules[k].right, (uint16_t)(w->grammar->words + k));
            different += !expands_back(w, i);
            checked++;
            score_rule_file(w, i, diff, &w->scores[package]);
        }
    }
    free(diff);
    pthread_mutex_lock(&w->take);
    w->checked += checked;
    w->different += different;
    pthread_mutex_unlock(&w->take);
    return NULL;
}

/* Writes one CSV line per scored package that holds tokens, in the form of v15's count_score. Returns 0 or -1. */
static int write_rule_scores(const corpus *c, const rule_score *scores, const char *prefix, const char *suffix)
{
    char path[4096];
    snprintf(path, sizeof path, "%s%s", prefix, suffix);
    FILE *f = fopen(path, "w");
    if (f == NULL)
        return -1;
    fprintf(f, "package,symbols");
    for (int o = 1; o <= RULE_ORDERS; o++)
        for (int v = 0; v < WINDOW_CHOICES; v++)
            fprintf(f, ",o%d_w%zu,o%d_w%zu_file,o%d_w%zu_at", o, c->windows[v], o, c->windows[v], o, c->windows[v]);
    fputc('\n', f);
    for (size_t i = 0; i < c->package_count; i++) {
        if (c->roles[i] != 's' || scores[i].tokens == 0)
            continue;
        fprintf(f, "%zu,%zu", i, scores[i].tokens);
        for (int o = 0; o < RULE_ORDERS; o++)
            for (int v = 0; v < WINDOW_CHOICES; v++)
                fprintf(f, ",%.6f,%zu,%zu", scores[i].score[o][v], scores[i].file[o][v], scores[i].at[o][v]);
        fputc('\n', f);
    }
    return fclose(f) == 0 ? 0 : -1;
}

/*
 * Applies the rules that the files of scored packages have not seen yet,
 * scores those packages with models and writes <prefix><suffix>.
 * Returns 0 on success, -1 on failure or when a file does not expand back.
 */
static int score_with(rule_scoring *w, context_model models[2], size_t threads, const char *prefix, const char *suffix)
{
    corpus *c = w->c;
    pthread_t started[16];
    size_t running = 0;
    w->models[0] = models[0];
    w->models[1] = models[1];
    w->from = w->to;
    w->to = w->grammar->rule_count;
    w->next = w->checked = w->different = 0;
    memset(w->scores, 0, c->package_count * sizeof *w->scores);
    for (size_t i = 0; i < c->package_count; i++)
        for (int o = 0; o < RULE_ORDERS; o++)
            for (int v = 0; v < WINDOW_CHOICES; v++)
                w->scores[i].score[o][v] = -INFINITY;
    while (running < threads && running < 16
           && pthread_create(&started[running], NULL, score_rule_packages, w) == 0)
        running++;
    if (running == 0)
        score_rule_packages(w);
    for (size_t i = 0; i < running; i++)
        pthread_join(started[i], NULL);
    printf("rules %zu: %zu files joined, %zu did not expand back\n", w->to, w->checked, w->different);
    return w->failed || w->different > 0 ? -1 : write_rule_scores(c, w->scores, prefix, suffix);
}

/*
 * Writes one line "left right count groups malware benign" per rule to
 * <prefix>.rules: the pair, how often and in how many groups it stood together
 * when the rule was made, and how often each side's code holds the rule once
 * all rules are applied. Returns 0 or -1.
 */
static int write_rules(const repair *g, const char *prefix)
{
    char path[4096];
    snprintf(path, sizeof path, "%s.rules", prefix);
    FILE *f = fopen(path, "w");
    size_t *held = calloc(g->width * 2, sizeof *held);
    if (f == NULL || held == NULL)
        return -1;
    for (size_t i = 0; i < g->piece_count; i++)
        for (size_t at = 0; at < g->pieces[i].count; at++)
            held[g->pieces[i].symbols[at] * 2 + g->pieces[i].side]++;
    for (size_t i = 0; i < g->rule_count; i++)
        fprintf(f, "%u %u %u %u %zu %zu\n", g->rules[i].left, g->rules[i].right, g->rules[i].count, g->rules[i].groups,
                held[(g->words + i) * 2], held[(g->words + i) * 2 + 1]);
    free(held);
    return fclose(f) == 0 ? 0 : -1;
}

/* Notes every run of 1 to order + 1 symbols of one side's pieces, RUN_BITS per symbol, sorted. Returns 0 or -1. */
static int note_runs(const repair *g, int which, int order, run_list *out)
{
    size_t total = 0;
    for (size_t i = 0; i < g->piece_count; i++)
        if (g->pieces[i].side == which)
            total += g->pieces[i].count;
    out->runs = malloc((total * (size_t)(order + 1) + 1) * sizeof *out->runs);
    if (out->runs == NULL)
        return -1;
    for (size_t i = 0; i < g->piece_count; i++)
        for (size_t at = 0; g->pieces[i].side == which && at < g->pieces[i].count; at++) {
            uint64_t run = 0;
            for (size_t k = 0; k <= (size_t)order && k <= at; k++) {
                run |= (uint64_t)(g->pieces[i].symbols[at - k] + 1) << (RUN_BITS * k);
                out->runs[out->count++] = run;
            }
        }
    qsort(out->runs, out->count, sizeof *out->runs, by_value);
    return 0;
}

/*
 * Writes the grammar and its counts as the C source src/grammar_model_data.c.
 * A question mark is escaped, because C reads ??= in a string as a trigraph.
 * Returns 0 or -1.
 */
static int write_grammar_source(const char *prefix, const char *vocab, const repair *g, const byte_list *table,
                                size_t distinct, const ship_settings *ship)
{
    char path[4096];
    snprintf(path, sizeof path, "%s.c", prefix);
    FILE *f = fopen(path, "wb");
    if (f == NULL)
        return -1;
    fprintf(f, "#include \"count_model.h\"\n\nstatic const char *const words[] = {");
    size_t words = 0;
    for (const char *p = vocab; *p != '\0'; words++) {
        size_t n = strcspn(p, "\n");
        fputs(words % 10 == 0 ? "\n    \"" : " \"", f);
        for (size_t i = 0; i < n; i++)
            fprintf(f, "%s%c", p[i] == '?' || p[i] == '"' || p[i] == '\\' ? "\\" : "", p[i]);
        fputs("\",", f);
        p += n + (p[n] == '\n');
    }
    fprintf(f, "\n};\n\nstatic const grammar_rule rules[] = {");
    for (size_t i = 0; i < g->rule_count; i++)
        fprintf(f, "%s{%u, %u},", i % 8 == 0 ? "\n    " : " ", g->rules[i].left, g->rules[i].right);
    fprintf(f, "\n};\n\nstatic const uint64_t table[] = {");
    for (size_t i = 0; i < table->len; i += 8) {
        uint64_t x = 0;
        for (size_t k = 0; k < 8 && i + k < table->len; k++)
            x |= (uint64_t)table->data[i + k] << (8 * k);
        fprintf(f, "%s0x%" PRIx64 ",", i % 48 == 0 ? "\n    " : " ", x);
    }
    fprintf(f, "\n};\n\nconst count_model_data js_grammar_model = {\n    .words = words,\n    .word_count = %zu,\n"
               "    .table = table,\n    .table_bytes = %zu,\n    .runs = %zu,\n    .order = %d,\n    .window = %zu,\n"
               "    .threshold = %s,\n    .rules = rules,\n    .rule_count = %zu,\n};\n",
            words, table->len, distinct, ship->order, ship->window, ship->threshold, g->rule_count);
    return words == g->words && fclose(f) == 0 ? 0 : -1;
}

/* Packs the counts of a finished grammar and writes them and the rules as C source. Returns 0 or -1. */
static int ship_model(const char *prefix, const char *vocab, const repair *g, const ship_settings *ship)
{
    run_list runs[2] = {{0}, {0}};
    byte_list table = {0};
    size_t distinct = 0;
    if (note_runs(g, 0, ship->order, &runs[0]) != 0 || note_runs(g, 1, ship->order, &runs[1]) != 0
        || pack(&runs[0], &runs[1], &table, &distinct) != 0
        || write_grammar_source(prefix, vocab, g, &table, distinct, ship) != 0)
        return -1;
    printf("%zu distinct runs, %zu bytes packed\n", distinct, table.len);
    free(runs[0].runs);
    free(runs[1].runs);
    free(table.data);
    return 0;
}

#ifndef GRAMMAR_SCORE_PARTS_ONLY
/*
 * grammar_score <corpus-prefix> <roles> <groups> <out-prefix> <threads>
 * [<rules> <order> <window> <threshold>]
 *
 * Learns a grammar from the packages with role m and b, from the files and
 * shares that v15's count_score counts, and writes it as <out-prefix>.rules.
 * After 256, 1,024 and 4,096 rules it counts what the rules read, scores the
 * packages with role s and writes <out-prefix>.r<rules>.csv.
 *
 * With the four settings it learns that many rules only, writes the model as
 * C source to <out-prefix>.c, and then scores every package that has a role.
 */
int main(int argc, char **argv)
{
    corpus c = {.windows = {64, 256, 1024}};
    int shipping = argc == 10;
    if (argc != 6 && !shipping) {
        fprintf(stderr, "usage: grammar_score <corpus-prefix> <roles> <groups> <out-prefix> <threads> "
                        "[<rules> <order> <window> <threshold>]\n");
        return 2;
    }
    ship_settings ship = {0};
    size_t vocab_len;
    char *vocab = slurp(argv[1], ".vocab", &vocab_len);
    uint32_t *groups = NULL;
    if (vocab == NULL || load(&c, argv[1], argv[2]) != 0 || (groups = read_groups(argv[3], c.package_count)) == NULL) {
        fprintf(stderr, "cannot load %s with %s and %s\n", argv[1], argv[2], argv[3]);
        return 1;
    }
    if (shipping) {
        ship = (ship_settings){strtoull(argv[6], NULL, 10), atoi(argv[7]), strtoull(argv[8], NULL, 10), argv[9]};
        if (ship.rules == 0 || ship.order < 1 || ship.order > RULE_ORDERS || ship.window == 0)
            return 2;
    }
    repair g;
    size_t steps = shipping ? 1 : SIZES;
    if (repair_init(&g, c.alphabet, shipping ? ship.rules : grammar_sizes[SIZES - 1], (uint32_t)c.package_count) != 0
        || collect_pieces(&c, groups, &g) != 0) {
        fprintf(stderr, "out of memory\n");
        return 1;
    }
    if (shipping)
        for (size_t i = 0; i < c.package_count; i++)
            c.roles[i] = c.roles[i] == '-' ? '-' : 's';
    uint32_t *lengths = malloc(g.width * sizeof *lengths);
    rule_scoring w = {.c = &c, .grammar = &g, .lengths = lengths};
    w.counts = malloc((c.file_count + 1) * sizeof *w.counts);
    w.scores = malloc((c.package_count + 1) * sizeof *w.scores);
    if (lengths == NULL || w.counts == NULL || w.scores == NULL)
        return 1;
    for (size_t i = 0; i < c.file_count; i++)
        w.counts[i] = c.files[i].count;
    pthread_mutex_init(&w.take, NULL);
    for (size_t step = 0; step < steps; step++) {
        size_t rules = shipping ? ship.rules : grammar_sizes[step];
        if (repair_learn(&g, rules) != 0) {
            fprintf(stderr, "only %zu rules found\n", g.rule_count);
            return 1;
        }
        for (size_t i = 0; i < g.words + g.rule_count; i++)
            lengths[i] = i < g.words ? 1 : lengths[g.rules[i - g.words].left] + lengths[g.rules[i - g.words].right];
        context_model models[2];
        if (count_pieces(&g, models) != 0) {
            fprintf(stderr, "out of memory while counting\n");
            return 1;
        }
        for (int i = 0; i < 2; i++)
            printf("rules %zu %c symbols %llu contexts %zu followers %zu MiB %zu\n", rules, i == 0 ? 'm' : 'b',
                   (unsigned long long)models[i].symbols, models[i].contexts.used, models[i].followers.used,
                   (models[i].contexts.cap + models[i].followers.cap + models[i].distinct.cap) * 12 >> 20);
        char suffix[32];
        snprintf(suffix, sizeof suffix, ".r%zu.csv", rules);
        if (score_with(&w, models, strtoull(argv[5], NULL, 10), argv[4], suffix) != 0
            || (shipping && ship_model(argv[4], vocab, &g, &ship) != 0)) {
            fprintf(stderr, "scoring or writing failed\n");
            return 1;
        }
        fflush(stdout);
        model_free(&models[0]);
        model_free(&models[1]);
    }
    if (write_rules(&g, argv[4]) != 0)
        return 1;
    repair_free(&g);
    free(lengths);
    free(w.counts);
    free(w.scores);
    free(groups);
    free(vocab);
    free(c.symbols);
    free(c.files);
    free(c.roles);
    return 0;
}
#endif
