#ifndef PACKGUARD_WORD_POINTS_H
#define PACKGUARD_WORD_POINTS_H

#include <stddef.h>

/* Telling words in strcmp() order, the points of each, and the sum above which a package is flagged. */
typedef struct {
    const char *const *words;
    const double *points;
    size_t count;
    double threshold;
} word_points_data;

extern const word_points_data js_word_points;

/*
 * Returns 1 when the token s (n bytes) of a stream that ast_js_ex() wrote with
 * fixed names is a word that can have points, otherwise 0: a name that Node or
 * the browser fixes (see is_platform_name()), a built-in name such as process,
 * the name of a built-in module, or the kind of a string (see string_token()).
 * Words of the language and marks of the syntax tree never have points.
 */
int is_point_word(const unsigned char *s, size_t n);

/*
 * Sets found[i] to 1 for every word i of data that is a token of stream, which
 * ast_js_ex() wrote with fixed names and which still has its repeated blocks.
 * found has data->count entries and keeps those set before, so that after all
 * files of a package each word counts once, however often it occurs.
 */
void word_points_find(const word_points_data *data, const unsigned char *stream, size_t len, unsigned char *found);

/* Returns the sum of the points of the words that found marks. */
double word_points_sum(const word_points_data *data, const unsigned char *found);

#endif
