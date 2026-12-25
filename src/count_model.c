#include "count_model.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>

#define NEVER_COUNTED 255u

/* One run of tokens: its number, how often each side held it, what followed it there and how many different tokens. */
typedef struct {
    uint64_t run;
    uint32_t count[2];
    uint32_t followed[2];
    uint32_t distinct[2];
} run_node;

struct count_model {
    const count_model_data *data;
    run_node *nodes;
    size_t cap;
    run_node start;
};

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
 * Fills the empty nodes of m from its packed table. A run's context is the
 * run without its last token, which is shorter and so was read before.
 * Returns 0, or -1 when the table is damaged.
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
        node->run = run;
        run_node *context = run >> 8 == 0 ? &m->start : find_run(m, run >> 8);
        if (run >> 8 != 0 && context->run == 0)
            return -1;
        for (int side = 0; side < 2; side++) {
            node->count[side] = (uint32_t)count[side];
            context->followed[side] += (uint32_t)count[side];
            context->distinct[side] += count[side] > 0;
        }
    }
    return at == m->data->table_bytes ? 0 : -1;
}

count_model *count_model_open(const count_model_data *data)
{
    if (data->order < 1 || data->order > COUNT_MODEL_MAX_ORDER || data->window == 0 || data->word_count == 0
        || data->word_count >= NEVER_COUNTED)
        return NULL;
    count_model *m = calloc(1, sizeof *m);
    if (m == NULL)
        return NULL;
    m->data = data;
    m->cap = 16;
    while (m->cap / 2 < data->runs)
        m->cap *= 2;
    m->nodes = calloc(m->cap, sizeof *m->nodes);
    if (m->nodes == NULL || unpack(m) != 0) {
        count_model_free(m);
        return NULL;
    }
    return m;
}

void count_model_free(count_model *model)
{
    if (model == NULL)
        return;
    free(model->nodes);
    free(model);
}

double count_model_threshold(const count_model *model)
{
    return model->data->threshold;
}

/* Returns the byte that stands for token in a run's number. */
static uint64_t run_byte(const count_model *m, uint16_t token)
{
    return token < m->data->word_count ? (uint64_t)token + 1 : NEVER_COUNTED;
}

void count_model_probability(const count_model *model, const uint16_t *s, size_t at, double p[2])
{
    uint64_t last = run_byte(model, s[at]);
    uint64_t context = 0;
    p[0] = p[1] = 1.0 / (double)model->data->word_count;
    int seen[2] = {1, 1};
    for (size_t k = 0; k <= (size_t)model->data->order && k <= at && (seen[0] || seen[1]); k++) {
        if (k > 0)
            context |= run_byte(model, s[at - k]) << (8 * (k - 1));
        const run_node *before = k == 0 ? &model->start : find_run(model, context);
        const run_node *whole = find_run(model, context << 8 | last);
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

/* Returns the place of the word of n bytes at s in the model's words, or NEVER_COUNTED. */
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
    return NEVER_COUNTED;
}

int count_model_score(const count_model *model, const unsigned char *stream, size_t len, count_window *best)
{
    size_t window = model->data->window;
    uint16_t *tokens = malloc((len / 2 + 1) * sizeof *tokens);
    double *bits = malloc(window * sizeof *bits);
    if (tokens == NULL || bits == NULL) {
        free(tokens);
        free(bits);
        return -1;
    }
    size_t count = 0;
    for (size_t i = 0; i < len;) {
        const unsigned char *space = memchr(stream + i, ' ', len - i);
        size_t n = space != NULL ? (size_t)(space - stream) - i : len - i;
        if (n > 0)
            tokens[count++] = find_word(model->data, stream + i, n);
        i += n + 1;
    }
    int found = 0;
    double sum = 0;
    for (size_t at = 0; at < count; at++) {
        double p[2];
        count_model_probability(model, tokens, at, p);
        double gain = log2(p[0] / p[1]);
        sum += gain;
        if (at >= window)
            sum -= bits[at % window];
        bits[at % window] = gain;
        double score = sum / (double)window;
        if ((at + 1 >= window || at + 1 == count) && score > best->score) {
            size_t first = at + 1 > window ? at + 1 - window : 0;
            *best = (count_window){score, first, at + 1 - first};
            found = 1;
        }
    }
    free(tokens);
    free(bits);
    return found;
}
