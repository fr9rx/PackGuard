#ifndef PACKGUARD_CONTEXT_MODEL_H
#define PACKGUARD_CONTEXT_MODEL_H

#include <stddef.h>
#include <stdint.h>

#define MODEL_MAX_ORDER 6

/* A hash table from 64-bit keys to counts, open addressing, empty where the key is 0. */
typedef struct {
    uint64_t *keys;
    uint32_t *counts;
    size_t cap;
    size_t used;
} count_table;

/* Counts of which symbol followed which context of 0 to MODEL_MAX_ORDER symbols, over an alphabet of size symbols. */
typedef struct {
    count_table followers;
    count_table contexts;
    count_table distinct;
    uint32_t alphabet;
    uint64_t symbols;
} context_model;

/*
 * Prepares an empty model for symbols 0 to alphabet - 1.
 * Returns 0 on success, -1 when memory runs out or alphabet is 0.
 */
int model_init(context_model *m, uint32_t alphabet);

/* Frees everything m holds. */
void model_free(context_model *m);

/*
 * Counts every symbol of s after each of its contexts of 0 to
 * MODEL_MAX_ORDER symbols. Contexts do not reach back before s[0].
 * Returns 0 on success, -1 when memory runs out.
 */
int model_count(context_model *m, const uint16_t *s, size_t n);

/*
 * Stores in p[k], for k from 0 to MODEL_MAX_ORDER, the probability of the
 * symbol s[at] after the symbols before it when at most the last k of them
 * are used. This is PPM with escape method C, blended instead of excluded:
 *
 *   p_k(x) = (count(x after c_k) + distinct(c_k) * p_{k-1}(x))
 *            / (count(c_k) + distinct(c_k))
 *
 * with c_k the last k symbols, distinct(c) the number of different symbols
 * seen after c, and p_{-1}(x) = 1 / alphabet. A context never seen passes
 * the shorter one's probability on. For every k the probabilities of all
 * symbols of the alphabet add up to 1, and none is 0. When fewer than k
 * symbols come before s[at], p[k] is the value for all of them.
 */
void symbol_probability(const context_model *m, const uint16_t *s, size_t at, double p[MODEL_MAX_ORDER + 1]);

#endif
