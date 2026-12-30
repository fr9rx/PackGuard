#ifndef PACKGUARD_LIGHT_H
#define PACKGUARD_LIGHT_H

#include "count_model.h"
#include "model_file.h"
#include "package_text.h"
#include "side_file.h"

#include <stddef.h>

#define LIGHT_NAME_ROOM     40u
#define LIGHT_WARNINGS      2u
#define LIGHT_WARNING_ROOM  600u

/* A model ready for judging packages (parts it lacks are NULL or empty), limits its file has no room for, name, and warnings. */
typedef struct {
    model_file file;
    count_model *code;
    count_model *commands;
    int has_started;
    size_limit started;
    behaviour_list maps[SIDES];
    int has_maps;
    size_limit map;
    rule_set rules;
    int has_rules;
    char name[LIGHT_NAME_ROOM];
    char warnings[LIGHT_WARNINGS][LIGHT_WARNING_ROOM];
    size_t warning_count;
} light_model;

/* What the checks of a model say about one package: the best windows, where they are, the words found, and the verdicts. */
typedef struct {
    count_window code;
    char *code_file;
    int has_code;
    double started_score;
    char *started_file;
    int started_flagged;
    count_window commands;
    size_t commands_at;
    unsigned char *words;
    double word_score;
    double map_score;
    int map_flagged;
    unsigned char *rules;
    int rule_points;
    int rules_flagged;
    int code_flagged;
    int commands_flagged;
    int words_flagged;
} light_verdict;

/* A scan in light mode: model files, false alarms allowed (below 0: as measured), packages, where reports go, which hold code, threads. */
typedef struct {
    const char *const *model_paths;
    size_t model_count;
    double alarms;
    char **packages;
    size_t package_count;
    const char *out_file;
    const char *out_dir;
    int jobs;
    int all_code;
    size_t nthreads;
} light_scan;

/*
 * Opens a light model: a malware file and a harmless file in any order, or one
 * model file with both sides in it, which has no limit for the code that
 * install scripts start and so does not judge it apart, and no maps of what
 * packages do. alarms chooses how strict it is: the
 * limits in the malware file for the largest share of false alarms (percent)
 * that is not above alarms, or below 0 those that the file was made for.
 * model->warnings says so when the limits were measured with another harmless
 * file, or when even the strictest ones allow more than alarms.
 *
 * Returns 0, or -1 (with a message) when the files cannot be used, are of the
 * same side or have no limits yet; model is then empty.
 */
int light_open(light_model *model, const char *const *paths, size_t count, double alarms);

/*
 * Joins two files that are read already into a model with limits and the rules
 * of the malware file. Returns 0, or -1 (with a message); model is then empty.
 */
int light_open_sides(light_model *model, const side_file *malware, const side_file *harmless, const light_limits *limits);

/* Frees everything model holds and leaves it empty. */
void light_close(light_model *model);

/*
 * Returns how much own, the best window of one file that install scripts
 * start, looks like malware: its bits per token, where a file shorter than
 * window tokens is judged by the tokens it has, but at least 32. Such scripts
 * are short, and few harmless packages start one, so little evidence counts.
 */
double started_score(const count_window *own, size_t window);

/*
 * Judges text, a package that read_package_text() read with light_view() of
 * model and, when model has maps, with its map, with every check the model has:
 * its code, its install commands, its telling words, what the whole package does
 * compared with what known malware and known harmless packages do, and once
 * more, by a limit of its own, the code that install
 * scripts start. The other limits hold for that code and for a package with
 * install scripts as well, so adding a harmless script hides nothing. The
 * package is flagged when any of them is above its limit, which may rise with
 * the size of the package. It is flagged as well when a strong rule of model is
 * true for it, or weak ones that have RULE_POINTS_LIMIT points together; text
 * was then read with these rules. path is the one the package was read from. The streams of text are changed:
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

/* Reads the package at path, or in files, for light_judge() with everything that model asks for, as read_package_text() does. */
int light_read(const light_model *model, package_text *out, const char *path, const archive *files);

/*
 * Scans packages with model files alone, without any references, on
 * nthreads threads, a whole package on each. Reports are written in the order
 * of the packages, as a scan with references writes them, but with "mode" and
 * "model" (the checksums of the files) and without distances. The report of a
 * flagged package lists its code in chunks, which stage 2 reads; that of any
 * other package lists none, or its code as well with all_code. A package that
 * is too large to search never lists any. With jobs the paths come from
 * standard input as --jobs describes.
 *
 * Returns how many packages failed, or -1 (with a message) when the model
 * file cannot be used or standard input or output fails.
 */
int scan_light(const light_scan *scan);

#endif
