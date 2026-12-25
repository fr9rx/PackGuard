#include "grammar.h"

#include <stdlib.h>
#include <string.h>

#define NO_RULE UINT32_MAX
#define NOWHERE SIZE_MAX

/* One slot of the table that finds a pair's rule: the pair plus 1, 0 when empty, and the number of its rule. */
typedef struct {
    uint64_t pair;
    uint32_t rule;
} pair_slot;

struct grammar {
    const grammar_rule *rules;
    size_t count;
    size_t words;
    uint32_t *tokens;
    pair_slot *slots;
    size_t cap;
};

/* The places of the symbols before and after one symbol, NOWHERE at the ends and after a symbol that was joined away. */
typedef struct {
    size_t before;
    size_t after;
} neighbours;

/* The places where rules may fit, as a binary heap: the lowest rule first, and the leftmost place of a rule first. */
typedef struct {
    uint64_t *items;
    size_t count;
} place_heap;

/* Returns the slot of the pair in g: the one that holds it, or the empty one where it belongs. */
static pair_slot *find_pair(const grammar *g, uint16_t left, uint16_t right)
{
    uint64_t pair = ((uint64_t)left << 16 | right) + 1;
    size_t i = (size_t)(pair * 0x9e3779b97f4a7c15u >> 40) & (g->cap - 1);
    while (g->slots[i].pair != 0 && g->slots[i].pair != pair)
        i = (i + 1) & (g->cap - 1);
    return &g->slots[i];
}

/* Returns the number of the rule that joins left and right, or NO_RULE. */
static uint32_t rule_of(const grammar *g, uint16_t left, uint16_t right)
{
    const pair_slot *slot = find_pair(g, left, right);
    return slot->pair != 0 ? slot->rule : NO_RULE;
}

grammar *grammar_open(const grammar_rule *rules, size_t count, size_t words)
{
    if (words == 0 || words > UINT16_MAX || count > UINT16_MAX - words)
        return NULL;
    grammar *g = calloc(1, sizeof *g);
    if (g == NULL)
        return NULL;
    g->rules = rules;
    g->count = count;
    g->words = words;
    g->cap = 16;
    while (g->cap / 4 < count)
        g->cap *= 2;
    g->tokens = malloc((count + 1) * sizeof *g->tokens);
    g->slots = calloc(g->cap, sizeof *g->slots);
    int ok = g->tokens != NULL && g->slots != NULL;
    for (size_t k = 0; k < count && ok; k++) {
        ok = rules[k].left < words + k && rules[k].right < words + k;
        if (!ok)
            break;
        uint64_t tokens = (uint64_t)grammar_tokens(g, rules[k].left) + grammar_tokens(g, rules[k].right);
        pair_slot *slot = find_pair(g, rules[k].left, rules[k].right);
        ok = tokens <= UINT32_MAX && slot->pair == 0;
        g->tokens[k] = (uint32_t)tokens;
        *slot = (pair_slot){((uint64_t)rules[k].left << 16 | rules[k].right) + 1, (uint32_t)k};
    }
    if (!ok) {
        grammar_free(g);
        return NULL;
    }
    return g;
}

void grammar_free(grammar *g)
{
    if (g == NULL)
        return;
    free(g->tokens);
    free(g->slots);
    free(g);
}

size_t grammar_tokens(const grammar *g, uint16_t symbol)
{
    return symbol < g->words || symbol - g->words >= g->count ? 1 : g->tokens[symbol - g->words];
}

/* Adds a place to the heap, which has room for it. */
static void heap_push(place_heap *h, uint64_t item)
{
    size_t i = h->count++;
    for (; i > 0 && h->items[(i - 1) / 2] > item; i = (i - 1) / 2)
        h->items[i] = h->items[(i - 1) / 2];
    h->items[i] = item;
}

/* Removes the first place from the heap, which is not empty, and returns it. */
static uint64_t heap_pop(place_heap *h)
{
    uint64_t first = h->items[0], last = h->items[--h->count];
    size_t i = 0;
    for (size_t child = 1; child < h->count; child = 2 * i + 1) {
        child += child + 1 < h->count && h->items[child + 1] < h->items[child];
        if (h->items[child] >= last)
            break;
        h->items[i] = h->items[child];
        i = child;
    }
    h->items[i] = last;
    return first;
}

/* Adds the place at to h when a rule joins the symbol there and the one after it. */
static void note_place(const grammar *g, const uint16_t *symbols, const neighbours *near, size_t at, place_heap *h)
{
    if (at == NOWHERE || near[at].after == NOWHERE)
        return;
    uint32_t rule = rule_of(g, symbols[at], symbols[near[at].after]);
    if (rule != NO_RULE)
        heap_push(h, (uint64_t)rule << 48 | at);
}

/*
 * A rule's symbol can only be joined by later rules, so taking the places by
 * rule and then from the left does what applying one rule after another to
 * the whole file does. A place is noted once at the start and at most twice
 * per join, and a join leaves one symbol fewer, so 3 per symbol are enough.
 */
int grammar_join(const grammar *g, uint16_t *symbols, size_t *count)
{
    size_t n = *count;
    if (n < 2 || g->count == 0)
        return 0;
    if (n > SIZE_MAX / (3 * sizeof(uint64_t)) || (uint64_t)n >= (uint64_t)1 << 48)
        return -1;
    neighbours *near = malloc(n * sizeof *near);
    place_heap heap = {malloc(3 * n * sizeof *heap.items), 0};
    if (near == NULL || heap.items == NULL) {
        free(near);
        free(heap.items);
        return -1;
    }
    for (size_t i = 0; i < n; i++)
        near[i] = (neighbours){i > 0 ? i - 1 : NOWHERE, i + 1 < n ? i + 1 : NOWHERE};
    for (size_t i = 0; i < n; i++)
        note_place(g, symbols, near, i, &heap);
    while (heap.count > 0) {
        uint64_t item = heap_pop(&heap);
        size_t at = (size_t)(item & (((uint64_t)1 << 48) - 1));
        const grammar_rule *rule = &g->rules[item >> 48];
        size_t next = near[at].after;
        if (next == NOWHERE || symbols[at] != rule->left || symbols[next] != rule->right)
            continue;
        symbols[at] = (uint16_t)(g->words + (size_t)(item >> 48));
        near[at].after = near[next].after;
        if (near[next].after != NOWHERE)
            near[near[next].after].before = at;
        near[next].after = NOWHERE;
        note_place(g, symbols, near, near[at].before, &heap);
        note_place(g, symbols, near, at, &heap);
    }
    size_t out = 0;
    for (size_t at = 0; at != NOWHERE; at = near[at].after)
        symbols[out++] = symbols[at];
    *count = out;
    free(near);
    free(heap.items);
    return 0;
}

size_t grammar_expand(const grammar *g, uint16_t symbol, uint16_t *out, size_t room)
{
    if (room == 0)
        return 0;
    if (symbol < g->words || symbol - g->words >= g->count) {
        *out = symbol;
        return 1;
    }
    const grammar_rule *rule = &g->rules[symbol - g->words];
    size_t n = grammar_expand(g, rule->left, out, room);
    return n + grammar_expand(g, rule->right, out + n, room - n);
}
