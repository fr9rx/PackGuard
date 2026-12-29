#ifndef PACKGUARD_LIGHT_H
#define PACKGUARD_LIGHT_H

#include "count_model.h"
#include "model_file.h"
#include "package_text.h"

#include <stddef.h>

/* A model file made ready for judging packages; a part that the file does not have is NULL. */
typedef struct {
    model_file file;
    count_model *code;
    count_model *commands;
} light_model;

/* What the checks of a model say about one package: the best windows, where they are, the words found, and the verdicts. */
typedef struct {
    count_window code;
    char *code_file;
    int has_code;
    count_window commands;
    size_t commands_at;
    unsigned char *words;
    double word_score;
    int code_flagged;
    int commands_flagged;
    int words_flagged;
} light_verdict;

/* A scan in light mode: the model file, the packages (or --jobs), where reports go and how many threads work. */
typedef struct {
    const char *model_path;
    char **packages;
    size_t package_count;
    const char *out_file;
    const char *out_dir;
    int jobs;
    size_t nthreads;
} light_scan;

/* Opens the model file at path. Returns 0, or -1 (with a message) when it cannot be used; model is then empty. */
int light_open(light_model *model, const char *path);

/* Frees everything model holds and leaves it empty. */
void light_close(light_model *model);

/*
 * Judges text, a package that read_package_text() read with light_view() of
 * model, with every check the model has. The package is flagged when any of
 * them is above its limit, which may rise with the size of the package.
 * path is the one the package was read from. The streams of text are changed:
 * repeated blocks are dropped after its telling words were looked for.
 *
 * Returns 0 on success, -1 (with a message) when memory runs out; free out
 * with free_light_verdict() in both cases.
 */
int light_judge(const light_model *model, package_text *text, const char *path, light_verdict *out);

/* Frees what light_judge() stored in verdict. */
void free_light_verdict(light_verdict *verdict);

/* Returns how a package has to be read for light_judge(): as the model was counted, with its repeats still there. */
view_options light_view(const light_model *model);

/*
 * Scans packages with a model file alone, without any references, on
 * nthreads threads, a whole package on each. Reports are written in the order
 * of the packages, as a scan with references writes them, but with "mode" and
 * "model" (the checksum of the file) and without distances. The report of a
 * flagged package lists its code in chunks, which stage 2 reads; that of any
 * other package lists none. With jobs the paths come from standard input as
 * --jobs describes.
 *
 * Returns how many packages failed, or -1 (with a message) when the model
 * file cannot be used or standard input or output fails.
 */
int scan_light(const light_scan *scan);

#endif
