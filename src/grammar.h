#ifndef PACKGUARD_GRAMMAR_H
#define PACKGUARD_GRAMMAR_H

#include <stddef.h>
#include <stdint.h>

/* One rule: the two symbols it joins into one. */
typedef struct {
    uint16_t left;
    uint16_t right;
} grammar_rule;

/* Rules made ready for use. */
typedef struct grammar grammar;

/*
 * Makes the count rules at rules ready for use on words 0 to words - 1. Rule
 * k makes symbol words + k and may only join symbols below that. rules is
 * only borrowed and must stay in place.
 *
 * Returns the grammar, to be freed with grammar_free(), or NULL when memory
 * runs out or the rules are damaged: a rule that joins itself or a later one,
 * a pair joined twice, a symbol that stands for more than UINT32_MAX tokens,
 * or more symbols than 16 bits can number.
 */
grammar *grammar_open(const grammar_rule *rules, size_t count, size_t words);

/* Frees what grammar_open() returned; NULL is allowed. */
void grammar_free(grammar *g);

/* Returns how many tokens symbol stands for; 1 for a word and for a number that is no symbol. */
size_t grammar_tokens(const grammar *g, uint16_t symbol);

/*
 * Applies the rules to the *count words at symbols, in place, and stores the
 * new number in *count: every rule in turn, in the order they were made, from
 * the left and without overlap. Numbers that are no word stay as they are and
 * are never joined. The work grows with the number of words, not with the
 * number of rules.
 *
 * Returns 0 on success, -1 when memory runs out; symbols is then unchanged.
 */
int grammar_join(const grammar *g, uint16_t *symbols, size_t *count);

/*
 * Writes the first room words that symbol stands for to out.
 * Returns how many were written.
 */
size_t grammar_expand(const grammar *g, uint16_t symbol, uint16_t *out, size_t room);

#endif
