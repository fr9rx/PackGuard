#ifndef PACKGUARD_MODEL_FILE_H
#define PACKGUARD_MODEL_FILE_H

#include "byte_io.h"
#include "count_model.h"
#include "scanner.h"
#include "word_points.h"

#include <stddef.h>
#include <stdint.h>

#define MODEL_FILE_MOST (UINT64_C(1) << 30)

/* A model file: how code is read, its parts (NULL without one), what it says it was made from (JSON), and its checksum. */
typedef struct {
    view_options view;
    count_model_data *code;
    count_model_data *commands;
    word_points_data *points;
    count_model_data *hidden;
    count_model_data *grammar;
    char *about;
    uint64_t checksum;
} model_file;

/*
 * Writes m to a new file at path, replacing any file already there. The file
 * starts with the eight bytes "PGLIGHT1", the length of the rest and its
 * 64-bit FNV-1a checksum; the rest holds the parts of m. All numbers are
 * written the same way on every system, so equal models give equal files. The
 * checksum finds damage. It does not say who made the file.
 *
 * This is the file with both sides in one, which scans with references read.
 * packguard light writes one file per side instead (see side_file.h), and
 * side_files_join() makes one of these from two of them in memory. hidden and
 * grammar are for scans with references only, with --fixed-names 0 and with
 * --grammar 1: counts of syntax trees without readable names, and counts of
 * the rules of a grammar, which is the only part that may hold rules.
 *
 * Returns 0 on success, -1 (with a message) when the file cannot be written, a
 * word is not 1 to MODEL_WORD_MOST printable ASCII characters without a space,
 * a part other than grammar holds rules, or memory runs out.
 */
int model_file_write(const char *path, const model_file *m);

/*
 * Reads the file at path into out. Every length in it is checked against what
 * is left of the file before it is used. Whether the counts themselves make
 * sense is checked by count_model_open().
 *
 * Returns 0 on success, -1 (with a message) when the file is missing, cut,
 * damaged, larger than MODEL_FILE_MOST or no model file, or memory runs out;
 * out is then empty.
 */
int model_file_read(const char *path, model_file *out);

/*
 * Returns the sum of points above which a package whose JavaScript has total
 * tokens is flagged. It rises with the size as the limits of the counts do, by
 * the window of code. Without points it is 0.
 */
double model_points_limit(const model_file *m, size_t total);

/* Frees everything m holds and leaves it empty. */
void model_file_free(model_file *m);

/* Frees a count model whose words, table and rules are its own; NULL is allowed. */
void free_count_data(count_model_data *data);

/* Frees points whose words and values are their own; NULL is allowed. */
void free_point_data(word_points_data *data);

#endif
