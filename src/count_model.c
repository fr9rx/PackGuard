#include "count_model.h"

#include "shape_text.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>

#define NO_WORD    UINT16_MAX
#define SHAPE_ROOM 256u
#define PROBES_MOST 512u

/* One run of symbols: its number, how often each side held it, what followed it there and how many different ones. */
typedef struct {
    uint64_t run;
    uint32_t count[2];
    uint64_t followed[2];
    uint32_t distinct[2];
} run_node;

struct count_model {
    const count_model_data *data;
    grammar *rules;
    size_t symbols;
    unsigned bits;
    run_node *nodes;
    size_t cap;
    run_node start;
};

/* The symbols of one file and how many there are. */
typedef struct {
    uint16_t *items;
    size_t count;
} symbol_list;

/* Mixes the bits of x so that near runs land far apart (the finaliser of SplitMix64). */
static uint64_t mix(uint64_t x)
{
    x ^= x >> 30;
    x *= 0xbf58476d1ce4e5b9u;
    x ^= x >> 27;
    x *= 0x94d049bb133111ebu;
    return x ^ (x >> 31);
}

/* Returns the slot of run in m: the one that holds it, or the empty one where it belongs. */
static run_node *find_run(const count_model *m, uint64_t run)
{
    size_t i = (size_t)mix(run) & (m->cap - 1);
    while (m->nodes[i].run != 0 && m->nodes[i].run != run)
        i = (i + 1) & (m->cap - 1);
    return &m->nodes[i];
}

/* Reads the number at byte *at of the packed table into *out and moves *at past it. Returns 0, or -1 at a bad end. */
static int read_number(const count_model_data *data, size_t *at, uint64_t *out)
{
    *out = 0;
    for (unsigned shift = 0; shift < 64 && *at < data->table_bytes; shift += 7, (*at)++) {
        uint64_t byte = data->table[*at / 8] >> (*at % 8 * 8) & 0xff;
        *out |= (byte & 0x7f) << shift;
        if (byte < 0x80) {
            (*at)++;
            return 0;
        }
    }
    return -1;
}

/*
 * Returns 1 when node, the slot of run in m, is at most PROBES_MOST slots from
 * where the search for it begins, otherwise 0. The table is at most half full,
 * so only runs that were chosen to land in the same slots are further away.
 */
static int is_near(const count_model *m, const run_node *node, uint64_t run)
{
    return (((size_t)(node - m->nodes) - (size_t)mix(run)) & (m->cap - 1)) <= PROBES_MOST;
}

/*
 * Returns 1 when at most PROBES_MOST slots of m in a row are in use, otherwise 0.
 * The search for a run that m does not hold ends at the next empty slot, so this
 * is how long it can take.
 */
static int has_gaps(const count_model *m)
{
    size_t in_a_row = 0;
    for (size_t i = 0; i < m->cap + PROBES_MOST && in_a_row <= PROBES_MOST; i++)
        in_a_row = m->nodes[i & (m->cap - 1)].run != 0 ? in_a_row + 1 : 0;
    return in_a_row <= PROBES_MOST;
}

/*
 * Fills the empty nodes of m from its packed table. A run's context is the
 * run without its last symbol, which is shorter and so was read before.
 * Returns 0, or -1 when the table is damaged or was made to be slow.
 */
static int unpack(count_model *m)
{
    size_t at = 0;
    uint64_t run = 0;
    for (size_t i = 0; i < m->data->runs; i++) {
        uint64_t step, count[2];
        if (read_number(m->data, &at, &step) != 0 || read_number(m->data, &at, &count[0]) != 0
            || read_number(m->data, &at, &count[1]) != 0 || step == 0 || step > UINT64_MAX - run
            || count[0] > UINT32_MAX || count[1] > UINT32_MAX)
            return -1;
        run += step;
        run_node *node = find_run(m, run);
        if (!is_near(m, node, run))
            return -1;
        node->run = run;
        uint64_t before = run >> m->bits;
        run_node *context = before == 0 ? &m->start : find_run(m, before);
        if (before != 0 && context->run == 0)
            return -1;
        for (int side = 0; side < 2; side++) {
            node->count[side] = (uint32_t)count[side];
            context->followed[side] += count[side];
            context->distinct[side] += count[side] > 0;
        }
    }
    return at == m->data->table_bytes && has_gaps(m) ? 0 : -1;
}

count_model *count_model_open(const count_model_data *data)
{
    unsigned bits = data->rule_count > 0 || data->word_count > COUNT_MODEL_BYTE_WORDS ? 16 : 8;
    if (data->order < 1 || data->order > COUNT_MODEL_MAX_ORDER || ((unsigned)data->order + 1) * bits > 64
        || data->window == 0 || data->word_count == 0 || data->word_count + data->rule_count >= (1u << bits) - 1
        || (data->words == NULL && (data->word_count != COUNT_MODEL_BYTES || data->rule_count > 0)))
        return NULL;
    count_model *m = calloc(1, sizeof *m);
    if (m == NULL)
        return NULL;
    m->data = data;
    m->symbols = data->word_count + data->rule_count;
    m->bits = bits;
    m->cap = 16;
    while (m->cap / 2 < data->runs)
        m->cap *= 2;
    m->nodes = calloc(m->cap, sizeof *m->nodes);
    if (data->rule_count > 0)
        m->rules = grammar_open(data->rules, data->rule_count, data->word_count);
    if (m->nodes == NULL || (data->rule_count > 0 && m->rules == NULL) || unpack(m) != 0) {
        count_model_free(m);
        return NULL;
    }
    return m;
}

void count_model_free(count_model *model)
{
    if (model == NULL)
        return;
    grammar_free(model->rules);
    free(model->nodes);
    free(model);
}

double count_model_threshold(const count_model *model)
{
    return model->data->threshold;
}

double limit_rise(double growth, size_t total, size_t window)
{
    return growth != 0 && total > window ? growth * log2((double)total / (double)window) : 0.0;
}

double count_model_limit(const count_model *model, size_t total)
{
    return model->data->threshold + limit_rise(model->data->growth, total, model->data->window);
}

int count_model_has_grammar(const count_model *model)
{
    return model->rules != NULL;
}

int count_model_has_fixed_names(const count_model *model)
{
    return model->data->fixed_names;
}

/* Returns the number that stands for symbol in a run's number. */
static uint64_t run_part(const count_model *m, uint16_t symbol)
{
    return symbol < m->symbols ? (uint64_t)symbol + 1 : ((uint64_t)1 << m->bits) - 1;
}

void count_model_probability(const count_model *model, const uint16_t *s, size_t at, double p[2])
{
    uint64_t last = run_part(model, s[at]);
    uint64_t context = 0;
    p[0] = p[1] = 1.0 / (double)model->symbols;
    int seen[2] = {1, 1};
    for (size_t k = 0; k <= (size_t)model->data->order && k <= at && (seen[0] || seen[1]); k++) {
        if (k > 0)
            context |= run_part(model, s[at - k]) << (model->bits * (k - 1));
        const run_node *before = k == 0 ? &model->start : find_run(model, context);
        const run_node *whole = find_run(model, context << model->bits | last);
        for (int side = 0; side < 2; side++) {
            seen[side] = seen[side] && before->followed[side] > 0;
            if (!seen[side])
                continue;
            double escape = before->distinct[side];
            p[side] = (whole->count[side] + escape * p[side]) / (before->followed[side] + escape);
        }
    }
}

/* Orders a word of n bytes at s against the 0-terminated word as strcmp() does. */
static int compare_word(const unsigned char *s, size_t n, const char *word)
{
    int c = strncmp((const char *)s, word, n);
    return c != 0 ? c : (word[n] == '\0' ? 0 : -1);
}

/* Returns the place of the word of n bytes at s in the model's words, or NO_WORD. */
static uint16_t find_word(const count_model_data *data, const unsigned char *s, size_t n)
{
    size_t low = 0, high = data->word_count;
    while (low < high) {
        size_t mid = low + (high - low) / 2;
        int c = compare_word(s, n, data->words[mid]);
        if (c == 0)
            return (uint16_t)mid;
        if (c < 0)
            high = mid;
        else
            low = mid + 1;
    }
    return NO_WORD;
}

uint16_t count_model_byte(unsigned char c)
{
    return c < COUNT_MODEL_BYTES - 1 ? c : COUNT_MODEL_BYTES - 1;
}

/* Reads the token stream into out, which has room for all of it, and joins its tokens by the rules of m, if any. */
static int read_symbols(const count_model *m, const unsigned char *stream, size_t len, symbol_list *out)
{
    if (m->data->words == NULL) {
        for (size_t i = 0; i < len; i++)
            out->items[out->count++] = count_model_byte(stream[i]);
        return 0;
    }
    for (size_t i = 0; i < len;) {
        const unsigned char *space = memchr(stream + i, ' ', len - i);
        size_t n = space != NULL ? (size_t)(space - stream) - i : len - i;
        if (n > 0)
            out->items[out->count++] = find_word(m->data, stream + i, n);
        i += n + 1;
    }
    return m->rules != NULL ? grammar_join(m->rules, out->items, &out->count) : 0;
}

/* Returns how many tokens symbol stands for in m. */
static size_t token_count(const count_model *m, uint16_t symbol)
{
    return m->rules != NULL ? grammar_tokens(m->rules, symbol) : 1;
}

/* Returns the bits per token by which symbol s[at] looks more like malware than like benign code. */
static double token_gain(const count_model *m, const uint16_t *s, size_t at)
{
    double p[2];
    count_model_probability(m, s, at, p);
    return log2(p[0] / p[1]) / (double)token_count(m, s[at]);
}

/* Puts shape into the heaviest shapes of best when it is one of them; equal ones stay in the order they came. */
static void keep_shape(count_window *best, count_shape shape)
{
    size_t i = best->shape_count < COUNT_MODEL_SHAPES ? best->shape_count++ : COUNT_MODEL_SHAPES;
    for (; i > 0 && best->shapes[i - 1].bits < shape.bits; i--)
        if (i < COUNT_MODEL_SHAPES)
            best->shapes[i] = best->shapes[i - 1];
    if (i < COUNT_MODEL_SHAPES)
        best->shapes[i] = shape;
}

/* Fills the shapes of best, a window of the file s, as count_model_score() describes. Returns 0 or -1. */
static int find_shapes(const count_model *m, const symbol_list *s, count_window *best)
{
    count_shape *all = calloc(m->symbols, sizeof *all);
    if (all == NULL)
        return -1;
    size_t end = best->first + best->tokens;
    best->shape_count = 0;
    for (size_t at = 0, token = 0; at < s->count && token < end; at++) {
        size_t next = token + token_count(m, s->items[at]);
        if (next > best->first && s->items[at] < m->symbols) {
            size_t from = token > best->first ? token : best->first, to = next < end ? next : end;
            count_shape *shape = &all[s->items[at]];
            shape->bits += token_gain(m, s->items, at) * (double)(to - from);
            shape->times++;
        }
        token = next;
    }
    for (size_t i = 0; i < m->symbols; i++) {
        all[i].symbol = (uint16_t)i;
        if (all[i].bits > 0)
            keep_shape(best, all[i]);
    }
    free(all);
    return 0;
}

/* Scores the symbols of one file as count_model_score() describes. */
static int score_symbols(const count_model *model, const symbol_list *symbols, count_window *best)
{
    size_t window = model->data->window;
    double *bits = malloc(window * sizeof *bits);
    int found = bits == NULL ? -1 : 0;
    size_t count = 0, token = 0, total = best->total;
    for (size_t at = 0; at < symbols->count; at++)
        count += token_count(model, symbols->items[at]);
    double sum = 0;
    for (size_t at = 0; found >= 0 && at < symbols->count; at++) {
        double gain = token_gain(model, symbols->items, at);
        for (size_t end = token + token_count(model, symbols->items[at]); token < end; token++) {
            sum += gain;
            if (token >= window)
                sum -= bits[token % window];
            bits[token % window] = gain;
            double score = sum / (double)window;
            if ((token + 1 >= window || token + 1 == count) && score > best->score) {
                size_t first = token + 1 > window ? token + 1 - window : 0;
                *best = (count_window){.score = score, .first = first, .tokens = token + 1 - first};
                found = 1;
            }
        }
    }
    if (found == 1 && model->rules != NULL && best->score > model->data->threshold
        && find_shapes(model, symbols, best) != 0)
        found = -1;
    best->total = total + count;
    free(bits);
    return found;
}

int count_model_score(const count_model *model, const unsigned char *stream, size_t len, count_window *best)
{
    size_t room = model->data->words == NULL ? len + 1 : len / 2 + 1;
    symbol_list symbols = {malloc(room * sizeof *symbols.items), 0};
    int found = -1;
    if (symbols.items != NULL && read_symbols(model, stream, len, &symbols) == 0)
        found = score_symbols(model, &symbols, best);
    free(symbols.items);
    return found;
}

int count_model_score_symbols(const count_model *model, const uint16_t *symbols, size_t count, count_window *best)
{
    symbol_list list = {(uint16_t *)symbols, count};
    return score_symbols(model, &list, best);
}

int keep_window(count_window *best, const count_window *own)
{
    size_t total = best->total + own->total;
    int is_better = own->score > best->score;
    if (is_better)
        *best = *own;
    best->total = total;
    return is_better;
}

char *count_model_shape_text(const count_model *model, const count_shape *shape)
{
    uint16_t tokens[SHAPE_ROOM];
    size_t whole = token_count(model, shape->symbol), n = 1;
    if (model->rules != NULL)
        n = grammar_expand(model->rules, shape->symbol, tokens, SHAPE_ROOM);
    else
        tokens[0] = shape->symbol;
    return shape_text(model->data->words, model->data->word_count, tokens, n, whole > n);
}
