#ifndef PACKGUARD_COUNT_MODEL_H
#define PACKGUARD_COUNT_MODEL_H

#include "grammar.h"

#include <stddef.h>
#include <stdint.h>

#define COUNT_MODEL_MAX_ORDER  6
#define COUNT_MODEL_SHAPES     5
#define COUNT_MODEL_BYTES      129
#define COUNT_MODEL_BYTE_WORDS 253

/* A counted model: its words in strcmp() order (NULL for a model of bytes), packed counts, settings and rules. */
typedef struct {
    const char *const *words;
    size_t word_count;
    const uint64_t *table;
    size_t table_bytes;
    size_t runs;
    int order;
    size_t window;
    double threshold;
    double growth;
    const grammar_rule *rules;
    size_t rule_count;
    int fixed_names;
} count_model_data;

extern const count_model_data js_count_model;
extern const count_model_data js_fixed_count_model;
extern const count_model_data js_grammar_model;
extern const count_model_data script_count_model;

/* A model unpacked for scoring. */
typedef struct count_model count_model;

/* A code shape in a window: its symbol, the bits by which it speaks for malware there, and how often it occurs. */
typedef struct {
    uint16_t symbol;
    double bits;
    size_t times;
} count_shape;

/* The window that looks most like malware: its score, first token, length and heaviest shapes, and all tokens looked at. */
typedef struct {
    double score;
    size_t first;
    size_t tokens;
    size_t total;
    count_shape shapes[COUNT_MODEL_SHAPES];
    size_t shape_count;
} count_window;

/*
 * Unpacks data for scoring. Three JavaScript models are shipped:
 * js_count_model reads tokens and was written by
 * experiments/v17/src/write_model.c, js_fixed_count_model reads those of a
 * stream with fixed names and was written by experiments/v20/src/write_model.c,
 * js_grammar_model reads the rules of a
 * grammar and was written by experiments/v18/src/grammar_score.c. For install
 * scripts there is script_count_model, which reads bytes and was written by
 * experiments/v19/src/write_script_model.c.
 *
 * The symbols of a model are its words and, after them, the rules of its
 * grammar if it has one. Its table lists every run of
 * 1 to order + 1 symbols that was counted, in rising order of the run's
 * number, as three numbers: the distance to the run before it, how often
 * malware held it and how often benign code did. A run's number has one byte
 * per symbol, or two in a model with rules or with more than
 * COUNT_MODEL_BYTE_WORDS words, the last symbol lowest, each the symbol plus 1. A number is written in groups of 7 bits, low ones first,
 * with the high bit set on all but the last byte; byte i is byte i % 8, from
 * the low end, of table[i / 8].
 *
 * Returns the model, to be freed with count_model_free(), or NULL when memory
 * runs out or data is damaged.
 */
count_model *count_model_open(const count_model_data *data);

/* Frees what count_model_open() returned; NULL is allowed. */
void count_model_free(count_model *model);

/* Returns the score above which a package is flagged, whatever its size. */
double count_model_threshold(const count_model *model);

/*
 * Returns the score above which a package of total tokens is flagged. A larger
 * package has more windows and so more chances that one looks bad by accident.
 * The limit is the threshold up to one full window and rises by the model's
 * growth each time the package is twice as large.
 */
double count_model_limit(const count_model *model, size_t total);

/* Returns by how much a limit with this growth per doubling is raised for total tokens and windows of window tokens. */
double limit_rise(double growth, size_t total, size_t window);

/* Returns 1 when model reads the rules of a grammar, 0 when it reads tokens. */
int count_model_has_grammar(const count_model *model);

/* Returns 1 when model reads streams that ast_js_ex() wrote with fixed names, 0 when it reads those of ast_js(). */
int count_model_has_fixed_names(const count_model *model);

/* Returns the symbol of byte c in a model of bytes: every ASCII character is its own, all other bytes share one. */
uint16_t count_model_byte(unsigned char c);

/*
 * Stores in p[0] and p[1] the probability that symbol s[at] follows the
 * symbols before it, in malware and in benign code. A number that is no
 * symbol of the model is one never counted. This is PPM with escape method C,
 * blended, over contexts of up to order symbols (see experiments/v15): for
 * every context the probabilities of all symbols add up to 1, and none is 0.
 */
void count_model_probability(const count_model *model, const uint16_t *s, size_t at, double p[2]);

/*
 * Scores the token stream of one JavaScript file, as ast_js() with decode 1
 * and then collapse_repeats() write it (with fixed names when
 * count_model_has_fixed_names() is 1), or with a model of bytes the text of
 * install commands, where each byte is a token. A window's score is how many bits
 * per token the malware counts predict it better than the benign ones: the
 * sum over its tokens divided by the full window length, so that a file
 * shorter than the window needs stronger evidence. In a model with rules the
 * bits of a symbol are spread evenly over the tokens it stands for. *best is
 * replaced when a window of this file has a higher score, so one that starts
 * at -INFINITY ends up with the best window of all files given.
 *
 * When a model with rules scores a window above its threshold, best->shapes
 * holds the symbols that weigh most towards malware in it, heaviest first and
 * only those above 0 bits. A symbol cut by an end of the window weighs with
 * its tokens inside. Shapes explain a score and have no part in it.
 *
 * The tokens of the file are added to best->total, which starts at 0.
 *
 * Returns 1 when *best was replaced, 0 when not, -1 when memory runs out.
 */
int count_model_score(const count_model *model, const unsigned char *stream, size_t len, count_window *best);

/*
 * Like count_model_score() for a file whose tokens are already symbols of
 * model, a model without rules. A number that is no symbol is one never
 * counted.
 */
int count_model_score_symbols(const count_model *model, const uint16_t *symbols, size_t count, count_window *best);

/*
 * Returns shape's symbol as text close to code (see shape_text()), malloc'd,
 * or NULL when memory runs out. It holds words of the model only, never text
 * of a package.
 */
char *count_model_shape_text(const count_model *model, const count_shape *shape);

#endif
