#ifndef PACKGUARD_COUNT_MODEL_H
#define PACKGUARD_COUNT_MODEL_H

#include <stddef.h>
#include <stdint.h>

#define COUNT_MODEL_MAX_ORDER 6

/* A counted model as it is shipped: its token words in strcmp() order, the packed counts and its settings. */
typedef struct {
    const char *const *words;
    size_t word_count;
    const uint64_t *table;
    size_t table_bytes;
    size_t runs;
    int order;
    size_t window;
    double threshold;
} count_model_data;

/* The shipped JavaScript model, written by experiments/v17/src/write_model.c. */
extern const count_model_data js_count_model;

/* A model unpacked for scoring. */
typedef struct count_model count_model;

/* The window of a file that looks most like malware: its score, its first token and how many tokens it has. */
typedef struct {
    double score;
    size_t first;
    size_t tokens;
} count_window;

/*
 * Unpacks data for scoring. Its table lists every run of 1 to order + 1
 * tokens that was counted, in rising order of the run's number, as three
 * numbers: the distance to the run before it, how often malware held it and
 * how often benign code did. A run's number has one byte per token, the last
 * token lowest, each the place of its word in words plus 1. A number is
 * written in groups of 7 bits, low ones first, with the high bit set on all
 * but the last byte; byte i is byte i % 8, from the low end, of table[i / 8].
 *
 * Returns the model, to be freed with count_model_free(), or NULL when memory
 * runs out or data is damaged.
 */
count_model *count_model_open(const count_model_data *data);

/* Frees what count_model_open() returned; NULL is allowed. */
void count_model_free(count_model *model);

/* Returns the score above which a package is flagged. */
double count_model_threshold(const count_model *model);

/*
 * Stores in p[0] and p[1] the probability that token s[at] follows the tokens
 * before it, in malware and in benign code. Tokens are places in the model's
 * words, and any other number is a token never counted. This is PPM with
 * escape method C, blended, over contexts of up to order tokens (see
 * experiments/v15): for every context the probabilities of all words add up
 * to 1, and none is 0.
 */
void count_model_probability(const count_model *model, const uint16_t *s, size_t at, double p[2]);

/*
 * Scores the token stream of one JavaScript file, as ast_js() with decode 1
 * and then collapse_repeats() write it. A window's score is how many bits
 * per token the malware counts predict it better than the benign ones: the
 * sum over its tokens divided by the full window length, so that a file
 * shorter than the window needs stronger evidence. *best is replaced when a
 * window of this file has a higher score, so one that starts at -INFINITY
 * ends up with the best window of all files given.
 *
 * Returns 1 when *best was replaced, 0 when not, -1 when memory runs out.
 */
int count_model_score(const count_model *model, const unsigned char *stream, size_t len, count_window *best);

#endif
