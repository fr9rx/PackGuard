#ifndef PACKGUARD_WORD_POINTS_H
#define PACKGUARD_WORD_POINTS_H

#include <stddef.h>

#define TELLING_WORD_MAX 48u

/* Telling words in strcmp() order, their points, the sum above which a package is flagged and its rise per doubling. */
typedef struct {
    const char *const *words;
    const double *points;
    size_t count;
    double threshold;
    double growth;
} word_points_data;

/* A word found in a package: its text for people, what it is ("name", "module" or "string") and its points. */
typedef struct {
    char text[TELLING_WORD_MAX];
    const char *kind;
    double points;
} telling_word;

/*
 * The points that are shipped. A word's points are log2 of the share of
 * malware packages that use it over the share of harmless ones, counted by
 * experiments/v20/scripts/measure.py and never set by hand, so 3 points mean 8
 * times as common in malware.
 */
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

/*
 * Fills out, which has room for data->count entries, with the words that found
 * marks, those with the most points first and equal ones in the order of data.
 * The text of a string is what its kind means, such as "web address", never
 * the string itself. Returns how many there are.
 */
size_t word_points_list(const word_points_data *data, const unsigned char *found, telling_word *out);

#endif
