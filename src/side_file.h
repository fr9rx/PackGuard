#ifndef PACKGUARD_SIDE_FILE_H
#define PACKGUARD_SIDE_FILE_H

#include "behaviour.h"
#include "model_file.h"
#include "scanner.h"

#include <stddef.h>
#include <stdint.h>

#define SIDE_FILE_MOST  (UINT64_C(1) << 35)
#define SIDE_WORDS_MOST (UINT16_MAX - 2u)

typedef enum {
    MALWARE,
    HARMLESS,
    SIDES
} model_side;

typedef enum {
    CODE,
    COMMANDS,
    KINDS
} text_kind;

/* How often one side holds each run of symbols, packed, with its words (NULL for bytes) and how it was counted. */
typedef struct {
    const char **words;
    size_t word_count;
    unsigned char *table;
    size_t table_bytes;
    size_t runs;
    int order;
    size_t window;
} side_counts;

/* Telling words in strcmp() order, how many packages of one side use each, and how many packages were looked at. */
typedef struct {
    const char **words;
    uint32_t *users;
    size_t count;
    size_t packages;
} side_words;

/* A limit: the score above which a package is flagged, and by how much it rises per doubling of the size. */
typedef struct {
    double threshold;
    double growth;
} size_limit;

/* The limits for one share of false alarms (percent), the fewest points of a word that counts, and what they did when measured. */
typedef struct {
    double alarms;
    size_limit checks[KINDS];
    size_limit points;
    double least_points;
    size_limit started;
    size_limit map;
    uint32_t malware;
    uint32_t caught;
    uint32_t harmless;
    uint32_t flagged;
} light_limits;

/* The file of one side: counts, words, maps, and in the malware file rules, limits, the one to use, and the harmless file they fit. */
typedef struct {
    model_side side;
    view_options view;
    side_counts *counts[KINDS];
    side_words *words;
    behaviour_list maps;
    char *rules;
    light_limits *limits;
    size_t limit_count;
    size_t usual;
    uint64_t partner;
    char *about;
    uint64_t checksum;
} side_file;

/*
 * Writes f to a new file at path, replacing any file there, and stores its
 * checksum in f. The file has the header of model_file_write() with
 * "PGLIGHT6" in front. Each side is counted and written without looking at
 * the other, so either can be made anew alone.
 *
 * The maps say what the packages of this side do, one map per package, without
 * names of packages: the set of actions, the set of those at load, the facts of
 * package_facts(), and for every action in the first set, in rising order, the
 * set of actions its result goes into.
 * The rules are the text that rules_parse() reads, which light_open_sides()
 * checks.
 *
 * The table of a side_counts lists the runs of 1 to order + 1 symbols that
 * this side holds, in the order and with the numbers that count_model_open()
 * describes, but as two numbers each: the distance to the run before and how
 * often it was counted.
 *
 * Returns 0 on success, -1 (with a message) on failure.
 */
int side_file_write(const char *path, side_file *f);

/*
 * Reads the file at path into out. Every length is checked before it is used;
 * the counts themselves are checked by side_files_join().
 * Returns 0 on success, -1 (with a message) on failure; out is then empty.
 */
int side_file_read(const char *path, side_file *out);

/* Returns 1 when the file at path begins like one that side_file_write() wrote, otherwise 0. */
int is_side_file(const char *path);

/* Frees everything f holds and leaves it empty. */
void side_file_free(side_file *f);

/* Frees counts whose parts are their own; NULL is allowed. */
void free_side_counts(side_counts *counts);

/*
 * Returns what data, counts of both sides without rules, says about one side,
 * or NULL when data is damaged or memory runs out. All words are kept.
 */
side_counts *side_counts_of(const count_model_data *data, model_side side);

/*
 * Returns the points of a word: log2 of how many times as common it is among
 * malware packages as among harmless ones, or 0 when fewer than five packages
 * of both sides together use it.
 */
double points_between(size_t in_malware, size_t malware, size_t in_harmless, size_t harmless);

/*
 * Joins a malware file and a harmless file into one model with limits, which
 * scores a package as if both sides had been counted together: how much
 * better the malware counts predict each piece of code than the harmless ones
 * do. So the harmless file speaks against every piece of code that harmless
 * packages hold too. A check that only one of the files can do is left out. The
 * maps are not part of a model_file; light_open_sides() takes them.
 *
 * Returns 0 on success, -1 (with a message) when the files read code in
 * different ways, are damaged or have nothing in common, or memory runs out;
 * out is then empty. Free out with model_file_free().
 */
int side_files_join(const side_file *malware, const side_file *harmless, const light_limits *limits, model_file *out);

/*
 * Adds the counts and maps of more to f, a file of the same side, as if the packages of
 * both had been counted in one go, except that a file which is in both sets
 * counts twice. Limits of f no longer fit and are dropped. Rules are taken from
 * more only when f has none.
 * Returns 0 on success, -1 (with a message) on failure.
 */
int side_files_merge(side_file *f, const side_file *more);

#endif
