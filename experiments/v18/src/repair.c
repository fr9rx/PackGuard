#include "repair.h"

#include <stdlib.h>
#include <string.h>

#define RULED_OUT ((int32_t)1 << 30)

int repair_init(repair *r, uint32_t words, size_t rules, uint32_t groups)
{
    memset(r, 0, sizeof *r);
    r->words = words;
    r->width = words + rules;
    r->rule_cap = rules;
    r->group_count = groups;
    if (words == 0 || r->width > UINT16_MAX)
        return -1;
    r->rules = calloc(rules + 1, sizeof *r->rules);
    r->pairs = calloc(r->width * r->width, sizeof *r->pairs);
    r->row_count = calloc(r->width, sizeof *r->row_count);
    r->row_right = calloc(r->width, sizeof *r->row_right);
    r->row_changed = malloc(r->width);
    r->group_seen = calloc((size_t)groups + 1, sizeof *r->group_seen);
    if (r->rules == NULL || r->pairs == NULL || r->row_count == NULL || r->row_right == NULL || r->row_changed == NULL
        || r->group_seen == NULL) {
        repair_free(r);
        return -1;
    }
    memset(r->row_changed, 1, r->width);
    return 0;
}

void repair_free(repair *r)
{
    for (size_t i = 0; i < r->piece_count; i++)
        free(r->pieces[i].symbols);
    free(r->pieces);
    free(r->rules);
    free(r->pairs);
    free(r->row_count);
    free(r->row_right);
    free(r->row_changed);
    free(r->group_seen);
    memset(r, 0, sizeof *r);
}

/* Adds change to the count of every pair in piece p. Of three equal symbols in a row only the first two are a pair. */
static void count_pairs(repair *r, const repair_piece *p, int32_t change)
{
    const uint16_t *s = p->symbols;
    for (size_t i = 0; i + 1 < p->count; i++) {
        r->pairs[s[i] * r->width + s[i + 1]] += change;
        r->row_changed[s[i]] = 1;
        if (s[i] == s[i + 1] && i + 2 < p->count && s[i + 2] == s[i])
            i++;
    }
}

int repair_add(repair *r, const uint16_t *s, size_t n, uint32_t group, int side)
{
    if (n == 0)
        return 0;
    if (group >= r->group_count)
        return -1;
    if (r->piece_count == r->piece_cap) {
        size_t cap = r->piece_cap ? r->piece_cap * 2 : 1024;
        repair_piece *more = realloc(r->pieces, cap * sizeof *more);
        if (more == NULL)
            return -1;
        r->pieces = more;
        r->piece_cap = cap;
    }
    uint16_t *copy = malloc(n * sizeof *copy);
    if (copy == NULL)
        return -1;
    memcpy(copy, s, n * sizeof *copy);
    r->pieces[r->piece_count++] = (repair_piece){copy, n, group, side};
    count_pairs(r, &r->pieces[r->piece_count - 1], 1);
    return 0;
}

size_t repair_replace(uint16_t *s, size_t n, uint16_t left, uint16_t right, uint16_t joined)
{
    size_t in = 0;
    while (in + 1 < n && !(s[in] == left && s[in + 1] == right))
        in++;
    if (in + 1 >= n)
        return n;
    size_t out = in;
    while (in < n) {
        int fits = in + 1 < n && s[in] == left && s[in + 1] == right;
        s[out++] = fits ? joined : s[in];
        in += fits ? 2 : 1;
    }
    return out;
}

/* Returns 1 when left stands before right somewhere in piece p, otherwise 0. */
static int holds_pair(const repair_piece *p, uint16_t left, uint16_t right)
{
    for (size_t i = 0; i + 1 < p->count; i++)
        if (p->symbols[i] == left && p->symbols[i + 1] == right)
            return 1;
    return 0;
}

/* Returns how many groups hold the pair, counting no further than most. */
static uint32_t groups_with(repair *r, uint16_t left, uint16_t right, uint32_t most)
{
    uint32_t found = 0;
    r->stamp++;
    for (size_t i = 0; i < r->piece_count && found < most; i++) {
        const repair_piece *p = &r->pieces[i];
        if (r->group_seen[p->group] != r->stamp && holds_pair(p, left, right)) {
            r->group_seen[p->group] = r->stamp;
            found++;
        }
    }
    return found;
}

/* Looks up again which pair that begins with left is the most frequent one. */
static void refresh_row(repair *r, size_t left, size_t symbols)
{
    const int32_t *row = r->pairs + left * r->width;
    int32_t top = 0;
    size_t right = 0;
    for (size_t i = 0; i < symbols; i++)
        if (row[i] > top) {
            top = row[i];
            right = i;
        }
    r->row_count[left] = top;
    r->row_right[left] = (uint16_t)right;
    r->row_changed[left] = 0;
}

int repair_learn(repair *r, size_t rules)
{
    while (r->rule_count < rules) {
        size_t symbols = r->words + r->rule_count, left = 0;
        int32_t top = 0;
        for (size_t i = 0; i < symbols; i++) {
            if (r->row_changed[i])
                refresh_row(r, i, symbols);
            if (r->row_count[i] > top) {
                top = r->row_count[i];
                left = i;
            }
        }
        if (top == 0 || r->rule_count == r->rule_cap)
            return -1;
        uint16_t a = (uint16_t)left, b = r->row_right[left];
        if (groups_with(r, a, b, REPAIR_MIN_GROUPS) < REPAIR_MIN_GROUPS) {
            r->pairs[left * r->width + b] -= RULED_OUT;
            r->row_changed[left] = 1;
            continue;
        }
        r->rules[r->rule_count] = (repair_rule){a, b, (uint32_t)top, groups_with(r, a, b, UINT32_MAX)};
        for (size_t i = 0; i < r->piece_count; i++) {
            repair_piece *p = &r->pieces[i];
            if (!holds_pair(p, a, b))
                continue;
            count_pairs(r, p, -1);
            p->count = repair_replace(p->symbols, p->count, a, b, (uint16_t)symbols);
            count_pairs(r, p, 1);
        }
        r->rule_count++;
    }
    return 0;
}
