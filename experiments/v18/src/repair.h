#ifndef PACKGUARD_REPAIR_H
#define PACKGUARD_REPAIR_H

#include <stddef.h>
#include <stdint.h>

#define REPAIR_MIN_GROUPS 5u

/* One piece of counted code: its symbols, its group of related packages and its side, 0 malware or 1 benign. */
typedef struct {
    uint16_t *symbols;
    size_t count;
    uint32_t group;
    int side;
} repair_piece;

/* One rule: the two symbols it joins, how often they stood together when it was made, and in how many groups. */
typedef struct {
    uint16_t left;
    uint16_t right;
    uint32_t count;
    uint32_t groups;
} repair_rule;

/* The code a grammar is learned from, the rules so far, and how often every pair of symbols stands together. */
typedef struct {
    repair_piece *pieces;
    size_t piece_count;
    size_t piece_cap;
    repair_rule *rules;
    size_t rule_count;
    size_t rule_cap;
    uint32_t words;
    size_t width;
    int32_t *pairs;
    int32_t *row_count;
    uint16_t *row_right;
    unsigned char *row_changed;
    uint32_t *group_seen;
    uint32_t group_count;
    uint32_t stamp;
} repair;

/*
 * Prepares r for learning up to rules rules over symbols 0 to words - 1, from
 * packages whose group numbers are below groups. Rule k becomes symbol
 * words + k. Returns 0 on success, -1 when memory runs out or the symbols do
 * not fit in 16 bits.
 */
int repair_init(repair *r, uint32_t words, size_t rules, uint32_t groups);

/* Frees everything r holds. */
void repair_free(repair *r);

/* Adds a copy of the n symbols s, before anything is learned. No rule reaches across two pieces. Returns 0 or -1. */
int repair_add(repair *r, const uint16_t *s, size_t n, uint32_t group, int side);

/*
 * Makes rules until r has rules of them. Each joins the pair that stands
 * together most often in all pieces at that moment, counted without overlap
 * from the left, among the pairs found in at least REPAIR_MIN_GROUPS groups;
 * ties go to the lower left symbol, then the lower right one. The pieces are
 * rewritten with every rule, so afterwards they hold the code as the rules
 * read it. Returns 0 on success, -1 when no pair is left that fits.
 */
int repair_learn(repair *r, size_t rules);

/*
 * Replaces every left followed by right in the n symbols s by joined, from
 * the left and without overlap. Doing so for every rule in the order they
 * were made is what applying a grammar means. Returns the new length.
 */
size_t repair_replace(uint16_t *s, size_t n, uint16_t left, uint16_t right, uint16_t joined);

#endif
