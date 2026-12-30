#define GRAMMAR_SCORE_PARTS_ONLY
#include "../../experiments/v18/src/grammar_score.c"

#include "../../experiments/v21/tables/tables.h"
#include "../../src/count_model.h"

#define WORDS  6u
#define RULES  30u
#define ORDER  2
#define WINDOW 40u
#define LENGTH 4000u
#define FILES  20u

static int failures;

/* A small model made by the experiment's code: its grammar, its counts, and the data the scanner reads. */
typedef struct {
    repair learned;
    context_model counts[2];
    grammar_rule rules[RULES];
    uint32_t lengths[WORDS + RULES];
    uint64_t *table;
    count_model_data data;
} small_model;

/* Prints one PASS or FAIL line and counts a failure. */
static void check(const char *name, int ok)
{
    printf("%s %s\n", ok ? "PASS" : "FAIL", name);
    if (!ok)
        failures++;
}

/* Fills s with n words; a higher habit makes a word depend more often on the one before it. */
static void make_words(uint16_t *s, size_t n, unsigned habit)
{
    for (size_t i = 0; i < n; i++)
        s[i] = (uint16_t)(i > 0 && (unsigned)rand() % 10 < habit ? (s[i - 1] * 3 + habit) % WORDS
                                                                 : (unsigned)rand() % WORDS);
}

/* Learns, counts and packs a small model with the experiment's code. Returns 0 or -1. */
static int make_model(small_model *m, const char *const *words)
{
    static uint16_t s[LENGTH];
    run_list runs[2] = {{0}, {0}};
    byte_list packed = {0};
    size_t distinct = 0;
    if (repair_init(&m->learned, WORDS, RULES, FILES) != 0)
        return -1;
    for (uint32_t i = 0; i < FILES; i++) {
        make_words(s, LENGTH / 4, 3 + 4 * (i % 2));
        if (repair_add(&m->learned, s, LENGTH / 4, i, (int)(i % 2)) != 0)
            return -1;
    }
    if (repair_learn(&m->learned, RULES) != 0 || count_pieces(&m->learned, m->counts) != 0
        || note_runs(&m->learned, 0, ORDER, &runs[0]) != 0 || note_runs(&m->learned, 1, ORDER, &runs[1]) != 0
        || pack(&runs[0], &runs[1], &packed, &distinct) != 0
        || (m->table = calloc(packed.len / 8 + 2, sizeof *m->table)) == NULL)
        return -1;
    for (size_t i = 0; i < packed.len; i++)
        m->table[i / 8] |= (uint64_t)packed.data[i] << (i % 8 * 8);
    for (size_t i = 0; i < WORDS + RULES; i++)
        m->lengths[i] = i < WORDS ? 1 : m->lengths[m->learned.rules[i - WORDS].left]
                                        + m->lengths[m->learned.rules[i - WORDS].right];
    for (size_t k = 0; k < RULES; k++)
        m->rules[k] = (grammar_rule){m->learned.rules[k].left, m->learned.rules[k].right};
    m->data = (count_model_data){.words = words, .word_count = WORDS, .table = m->table, .table_bytes = packed.len,
                                 .runs = distinct, .order = ORDER, .window = WINDOW, .threshold = -100.0,
                                 .rules = m->rules, .rule_count = RULES};
    free(runs[0].runs);
    free(runs[1].runs);
    free(packed.data);
    return 0;
}

/* Writes the n tokens s as a stream of words; a number that is no word becomes "zz". Returns its length. */
static size_t make_stream(const count_model_data *data, const uint16_t *s, size_t n, char *out)
{
    size_t len = 0;
    for (size_t i = 0; i < n; i++)
        len += (size_t)sprintf(out + len, "%s ", s[i] < data->word_count ? data->words[s[i]] : "zz");
    return len;
}

/*
 * Returns 1 when the probabilities of all symbols add up to 1 on both sides
 * at each of steps places. The symbol for the next place is drawn as malware
 * would write it, so that the contexts are ones the model has counted, and
 * every 50th is one it never counted.
 */
static int adds_up(const count_model *m, size_t symbols, size_t steps)
{
    uint16_t s[512];
    double *p = malloc(symbols * sizeof *p);
    int ok = p != NULL && steps <= 512;
    for (size_t at = 0; ok && at < steps; at++) {
        double sum[2] = {0, 0}, both[2];
        for (size_t x = 0; x < symbols; x++) {
            s[at] = (uint16_t)x;
            count_model_probability(m, s, at, both);
            ok &= both[0] > 0 && both[1] > 0;
            p[x] = both[at % 2];
            sum[0] += both[0];
            sum[1] += both[1];
        }
        ok &= fabs(sum[0] - 1) < 1e-9 && fabs(sum[1] - 1) < 1e-9;
        double draw = (double)rand() / ((double)RAND_MAX + 1);
        size_t x = 0;
        while (x + 1 < symbols && draw >= p[x])
            draw -= p[x++];
        s[at] = at % 50 == 49 ? UINT16_MAX : (uint16_t)x;
    }
    free(p);
    return ok;
}

/* Adds up by hand what every symbol of the n joined ones at s weighs in window best, and compares best->shapes with it. */
static int shapes_are_right(const small_model *m, const uint16_t *s, size_t n, const count_window *best)
{
    double bits[WORDS + RULES] = {0}, total = 0;
    size_t times[WORDS + RULES] = {0}, token = 0;
    for (size_t at = 0; at < n; at++) {
        double pm[PROBABILITIES], pb[PROBABILITIES];
        symbol_probability(&m->counts[0], s, at, pm);
        symbol_probability(&m->counts[1], s, at, pb);
        size_t inside = 0;
        for (size_t end = token + m->lengths[s[at]]; token < end; token++)
            inside += token >= best->first && token < best->first + best->tokens;
        double part = log2(pm[ORDER] / pb[ORDER]) / m->lengths[s[at]] * (double)inside;
        bits[s[at]] += part;
        total += part;
        times[s[at]] += inside > 0;
    }
    int ok = fabs(total / WINDOW - best->score) < 1e-9;
    size_t above = 0;
    for (size_t x = 0; x < WORDS + RULES; x++)
        above += bits[x] > 0;
    ok &= best->shape_count == (above < COUNT_MODEL_SHAPES ? above : COUNT_MODEL_SHAPES);
    for (size_t i = 0; i < best->shape_count; i++) {
        const count_shape *shape = &best->shapes[i];
        size_t heavier = 0;
        for (size_t x = 0; x < WORDS + RULES; x++)
            heavier += bits[x] > bits[shape->symbol];
        ok &= heavier == i && shape->times == times[shape->symbol] && fabs(shape->bits - bits[shape->symbol]) < 1e-9;
    }
    return ok;
}

/*
 * Compares the scanner's count model with rules with the experiment's code on
 * made-up tokens, checks that damaged models are refused, and checks the
 * shipped model.
 */
int main(void)
{
    static const char *const words[WORDS] = {"!", "\?\?=", "I", "a", "ab", "b"};
    static uint16_t s[LENGTH];
    static char stream[LENGTH * 4];
    static small_model small;
    srand(1);
    int made = make_model(&small, words) == 0;
    check("the experiment's code makes a model", made);
    count_model *m = made ? count_model_open(&small.data) : NULL;
    check("it opens", m != NULL && count_model_has_grammar(m));
    if (m == NULL)
        return 1;
    check("the probabilities of all words and rules add up to 1", adds_up(m, WORDS + RULES, 400));

    int same_probabilities = 1, same_scores = 1, same_shapes = 1;
    double diff[LENGTH * RULE_ORDERS];
    for (int round = 0; round < 60; round++) {
        size_t n = round == 0 ? LENGTH : 1 + (size_t)rand() % 300, joined = n;
        make_words(s, n, (unsigned)rand() % 10);
        size_t len = make_stream(&small.data, s, n, stream);
        for (size_t k = 0; k < RULES; k++)
            joined = repair_replace(s, joined, small.rules[k].left, small.rules[k].right, (uint16_t)(WORDS + k));
        for (size_t at = 0; at < joined; at++) {
            double p[2], pm[PROBABILITIES], pb[PROBABILITIES];
            count_model_probability(m, s, at, p);
            symbol_probability(&small.counts[0], s, at, pm);
            symbol_probability(&small.counts[1], s, at, pb);
            same_probabilities &= p[0] == pm[ORDER] && p[1] == pb[ORDER];
        }
        corpus_file file = {.count = n};
        corpus c = {.symbols = s, .files = &file, .file_count = 1, .windows = {WINDOW, 1, 1}};
        rule_scoring w = {.c = &c, .lengths = small.lengths, .counts = &joined, .models = {small.counts[0], small.counts[1]}};
        rule_score slow = {0};
        for (int o = 0; o < RULE_ORDERS; o++)
            for (int v = 0; v < WINDOW_CHOICES; v++)
                slow.score[o][v] = -INFINITY;
        score_rule_file(&w, 0, diff, &slow);
        count_window best = {.score = -INFINITY};
        same_scores &= count_model_score(m, (unsigned char *)stream, len, &best) == 1
                       && fabs(best.score - slow.score[ORDER - 1][0]) < 1e-9 && best.first == slow.at[ORDER - 1][0];
        same_shapes &= shapes_are_right(&small, s, joined, &best);
    }
    check("probabilities are those of the experiment's models", same_probabilities);
    check("the best windows of 60 files are those of the experiment's code", same_scores);
    check("their shapes weigh what adding up by hand gives, heaviest first", same_shapes);

    s[0] = 999;
    make_words(s + 1, 200, 5);
    s[77] = 60000;
    size_t len = make_stream(&small.data, s, 201, stream);
    count_window best = {.score = -INFINITY};
    check("tokens never counted are scored", count_model_score(m, (unsigned char *)stream, len, &best) == 1
                                             && isfinite(best.score));
    count_window kept = best;
    int is_better = count_model_score(m, (unsigned char *)stream, len / 2, &best);
    check("a file that is no better only adds its size", is_better == 0 && best.total > kept.total);
    best.total = kept.total;
    check("a file that is no better changes nothing else", memcmp(&kept, &best, sizeof best) == 0);
    best = (count_window){.score = -INFINITY};
    check("an empty file has no window", count_model_score(m, (unsigned char *)stream, 0, &best) == 0);
    count_model_free(m);
    count_model_data high = small.data;
    high.threshold = 1000;
    m = count_model_open(&high);
    check("a window below the limit gets no shapes",
          count_model_score(m, (unsigned char *)stream, len, &best) == 1 && best.shape_count == 0);
    count_model_free(m);

    count_model_data bad = small.data;
    bad.table_bytes--;
    check("a table that is cut off is refused", count_model_open(&bad) == NULL);
    bad = small.data;
    bad.runs--;
    check("a table with bytes left over is refused", count_model_open(&bad) == NULL);
    bad = small.data;
    bad.order = 4;
    check("an order whose runs do not fit in 64 bits is refused", count_model_open(&bad) == NULL);
    bad = small.data;
    bad.rule_count = UINT16_MAX - WORDS;
    check("more symbols than a run can number are refused", count_model_open(&bad) == NULL);
    grammar_rule rules[RULES];
    memcpy(rules, small.rules, sizeof rules);
    rules[3].right = WORDS + 3;
    bad = small.data;
    bad.rules = rules;
    check("a rule that joins itself is refused", count_model_open(&bad) == NULL);
    int survived = 1;
    for (int i = 0; i < 2000; i++) {
        size_t at = (size_t)rand() % small.data.table_bytes;
        uint64_t old = small.table[at / 8];
        small.table[at / 8] ^= (uint64_t)(1 + rand() % 255) << (at % 8 * 8);
        m = count_model_open(&small.data);
        best = (count_window){.score = -INFINITY};
        if (m != NULL)
            survived &= count_model_score(m, (unsigned char *)stream, len, &best) >= 0;
        count_model_free(m);
        small.table[at / 8] = old;
    }
    check("2,000 damaged tables are refused or scored without a fault", survived);

    m = count_model_open(&js_grammar_model);
    check("the shipped model opens", m != NULL);
    int sorted = 1;
    for (size_t i = 1; i < js_grammar_model.word_count; i++)
        sorted &= strcmp(js_grammar_model.words[i - 1], js_grammar_model.words[i]) < 0;
    check("its words are distinct and in order", sorted);
    size_t symbols = js_grammar_model.word_count + js_grammar_model.rule_count;
    check("its probabilities add up to 1 in 500 contexts", m != NULL && adds_up(m, symbols, 500));
    count_model_free(m);

    repair_free(&small.learned);
    model_free(&small.counts[0]);
    model_free(&small.counts[1]);
    free(small.table);
    printf("%d failure(s)\n", failures);
    return failures ? 1 : 0;
}
