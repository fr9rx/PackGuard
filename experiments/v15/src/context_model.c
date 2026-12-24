#include "context_model.h"

#include <stdlib.h>
#include <string.h>

#define FIRST_CAP ((size_t)1 << 16)

/* Mixes the bits of x so that near keys land far apart (the finaliser of SplitMix64). */
static uint64_t mix(uint64_t x)
{
    x ^= x >> 30;
    x *= 0xbf58476d1ce4e5b9u;
    x ^= x >> 27;
    x *= 0x94d049bb133111ebu;
    return x ^ (x >> 31);
}

/* Returns the key of the context that puts symbol in front of the context with key ctx; never 0. */
static uint64_t extend(uint64_t ctx, uint16_t symbol)
{
    uint64_t key = mix(ctx * 0x9e3779b97f4a7c15u + symbol + 1);
    return key != 0 ? key : 1;
}

/* Returns the key of symbol following the context with key ctx; never 0. */
static uint64_t follow(uint64_t ctx, uint16_t symbol)
{
    uint64_t key = mix((ctx ^ 0xd6e8feb86659fd93u) + ((uint64_t)symbol + 1) * 0xa0761d6478bd642fu);
    return key != 0 ? key : 1;
}

/* Returns the slot of key in t: the one that holds it, or the empty one where it belongs. */
static size_t find_slot(const count_table *t, uint64_t key)
{
    size_t i = (size_t)key & (t->cap - 1);
    while (t->keys[i] != 0 && t->keys[i] != key)
        i = (i + 1) & (t->cap - 1);
    return i;
}

/* Returns the count of key in t, 0 when it is not there. */
static uint32_t count_of(const count_table *t, uint64_t key)
{
    size_t i = find_slot(t, key);
    return t->keys[i] == key ? t->counts[i] : 0;
}

/* Gives t cap slots (a power of two) and moves its entries over. Returns 0, or -1 when memory runs out. */
static int resize(count_table *t, size_t cap)
{
    count_table next = {calloc(cap, sizeof(uint64_t)), calloc(cap, sizeof(uint32_t)), cap, t->used};
    if (next.keys == NULL || next.counts == NULL) {
        free(next.keys);
        free(next.counts);
        return -1;
    }
    for (size_t i = 0; i < t->cap; i++) {
        if (t->keys[i] == 0)
            continue;
        size_t to = find_slot(&next, t->keys[i]);
        next.keys[to] = t->keys[i];
        next.counts[to] = t->counts[i];
    }
    free(t->keys);
    free(t->counts);
    *t = next;
    return 0;
}

/* Adds 1 to the count of key. Returns 1 when key is new, 0 when it was there, -1 when memory runs out. */
static int add_one(count_table *t, uint64_t key)
{
    if ((t->used + 1) * 4 > t->cap * 3 && resize(t, t->cap * 2) != 0)
        return -1;
    size_t i = find_slot(t, key);
    int is_new = t->keys[i] == 0;
    if (is_new) {
        t->keys[i] = key;
        t->used++;
    }
    if (t->counts[i] != UINT32_MAX)
        t->counts[i]++;
    return is_new;
}

int model_init(context_model *m, uint32_t alphabet)
{
    memset(m, 0, sizeof *m);
    m->alphabet = alphabet;
    if (alphabet == 0 || resize(&m->followers, FIRST_CAP) != 0 || resize(&m->contexts, FIRST_CAP) != 0 ||
        resize(&m->distinct, FIRST_CAP) != 0) {
        model_free(m);
        return -1;
    }
    return 0;
}

void model_free(context_model *m)
{
    count_table *tables[] = {&m->followers, &m->contexts, &m->distinct};
    for (size_t i = 0; i < 3; i++) {
        free(tables[i]->keys);
        free(tables[i]->counts);
    }
    memset(m, 0, sizeof *m);
}

int model_count(context_model *m, const uint16_t *s, size_t n)
{
    for (size_t at = 0; at < n; at++) {
        uint64_t ctx = 1;
        for (size_t k = 0; k <= MODEL_MAX_ORDER && k <= at; k++) {
            if (k > 0)
                ctx = extend(ctx, s[at - k]);
            int is_new = add_one(&m->followers, follow(ctx, s[at]));
            if (is_new < 0 || add_one(&m->contexts, ctx) < 0 || (is_new && add_one(&m->distinct, ctx) < 0))
                return -1;
        }
    }
    m->symbols += n;
    return 0;
}

void symbol_probability(const context_model *m, const uint16_t *s, size_t at, double p[MODEL_MAX_ORDER + 1])
{
    double shorter = 1.0 / m->alphabet;
    uint64_t ctx = 1;
    int seen = 1;
    for (size_t k = 0; k <= MODEL_MAX_ORDER; k++) {
        if (k > at)
            seen = 0;
        if (seen && k > 0)
            ctx = extend(ctx, s[at - k]);
        uint32_t total = seen ? count_of(&m->contexts, ctx) : 0;
        if (total == 0) {
            seen = 0;
        } else {
            double escape = count_of(&m->distinct, ctx);
            shorter = (count_of(&m->followers, follow(ctx, s[at])) + escape * shorter) / (total + escape);
        }
        p[k] = shorter;
    }
}
