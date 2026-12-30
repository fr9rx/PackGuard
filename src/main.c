#include "archive.h"
#include "calibrate.h"
#include "clean.h"
#include "count_model.h"
#include "decide.h"
#include "jobs.h"
#include "keyed_hash.h"
#include "light.h"
#include "light_build.h"
#include "message.h"
#include "normalise.h"
#include "package_text.h"
#include "platform.h"
#include "platform_names.h"
#include "primitives.h"
#include "report.h"
#include "rule_tool.h"
#include "scanner.h"
#include "trace.h"
#include "word_points.h"

#include <errno.h>
#include <float.h>
#include <math.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_THREADS        1024
#define MAX_NEAR           256
#define MAX_CANDIDATES     1000000
#define DEFAULT_CANDIDATES 256
#define BATCH_PACKAGES     64
#define BATCH_CHUNKS       256
#define DEFAULT_SAMPLE     2000
#define DEFAULT_SEED       1
#define DEFAULT_TOLERANCE  1.0
#define DEFAULT_ALARM      1.0
#define DEFAULT_OUT        "calibration.json"
#define DEFAULT_PASSWORD   "infected"
#define MALWARE_ROOT       "malware-zips"
#define BENIGN_ROOT        "benign-zips"
#define JOB_BATCH          16
#define KNOWN_GRAMMAR      0
#define KNOWN_TRACE        1
#define KNOWN_SCRIPT_MODEL 1
#define KNOWN_FIXED_NAMES  1
#define KNOWN_WORD_POINTS  0
#define STARTED_RULE_VOTES 0
#define VIEWS              3u
#define HITS_ROOM          128u
#define MODEL_NAME         "packguard.model"
#define MODEL_ENDING       ".model"
#define LIGHT_OUT          "light" MODEL_ENDING
#define LIGHT_ALARMS       2.0
#define LIGHT_MODELS       2
#define TOKEN_ORDER        3
#define TOKEN_WINDOW       256u
#define BYTE_ORDER_DEFAULT 5
#define BYTE_WINDOW        1024u
#define MAX_WINDOW         65536u
#define LEAST_RUNS         1000u
#define MOST_RUNS          1000000000u
#define DEFAULT_RUNS       4000000u

static const char *const clean_names[] = {"off", "only", "both"};
static const char *const light_views[] = {"raw", "normalised", "ast"};
static const char *const light_sides[SIDES] = {"malware", "harmless"};
static const char *const light_names[LIGHT_MODELS] = {"light-malware" MODEL_ENDING, "light-harmless" MODEL_ENDING};

typedef enum {
    VIEW_RAW,
    VIEW_NORM,
    VIEW_AST
} view_kind;

/* Paths of zip files, each malloc'd. */
typedef struct {
    char **paths;
    size_t count;
    size_t cap;
} zip_list;

/* The zip files references are read from, their password, and what is open of them. */
typedef struct {
    zip_list malware;
    zip_list benign;
    const char *password;
    archive malware_files;
    archive benign_files;
} zip_options;

/* Command-line settings. */
typedef struct {
    zip_options zips;
    int jobs;
    int all_code;
    size_t nthreads;
    size_t near_k;
    size_t candidates;
    long benign_candidates;
    size_t min_js_bytes;
    size_t min_norm_bytes;
    int drop_boilerplate;
    int use_cdc;
    int normalised;
    int decode;
    int collapse;
    int primitives;
    int script_rule;
    int count_model;
    int grammar;
    int grammar_given;
    int trace;
    int script_model;
    int fixed_names;
    int word_points;
    model_file model;
    count_model *counts;
    count_model *script_counts;
    const word_points_data *points;
    int known_mode;
    int clean;
    double threshold;
    double script_threshold;
    double norm_threshold;
    double margin;
    double norm_margin;
    double ast_threshold;
    int ast_overrides;
    const char *calibration_file;
    int light;
    const char *models[LIGHT_MODELS];
    size_t model_count;
    double alarms;
    calibration calibrated;
    const decision_rule *rule;
    const char *out_file;
    const char *out_dir;
    const char *ref_dir;
    const char *benign_dir;
    char **packages;
    size_t package_count;
} options;

/* Prints the command-line usage to stderr. */
static void usage(void)
{
    fprintf(stderr,
            "usage: packguard [scan] [--mode known|new] [-j threads] [-p candidates] [-m bytes]\n"
            "                 [-M bytes] [-b 0|1] [-c 0|1|2] [-n 0|1] [-e 0|1|2] [-x 0|1]\n"
            "                 [-t threshold] [-s script_threshold] [-u norm_threshold]\n"
            "                 [-B benign_dir] [-q candidates] [-g margin] [-G norm_margin]\n"
            "                 [-k groups] [-C calibration.json] [-a ast_threshold]\n"
            "                 [--clean off|only|both] [--script-rule 0|1] [--count-model 0|1]\n"
            "                 [--grammar 0|1] [--trace 0|1] [--script-model 0|1]\n"
            "                 [--fixed-names 0|1] [--word-points 0|1]\n"
            "                 [--ref-zip path]... [--benign-zip path]... [--zip-password text]\n"
            "                 [-o report.json | -d report_dir | --jobs]\n"
            "                 <reference_dir> <package_path>...\n"
            "       packguard calibrate [-B benign_dir] [--sample n] [--seed s]\n"
            "                 [--recall-tolerance points] [--ast 0|1] [--alarm-tolerance points]\n"
            "                 [-j threads] [--packages file.csv] [-o calibration.json]\n"
            "                 [--clean off|only|both] [--fixed-names 0|1] [--ref-zip path]...\n"
            "                 [--benign-zip path]... [--zip-password text] <reference_dir>\n"
            "       packguard light -B benign_dir [--view raw|normalised|ast] [--fixed-names 0|1]\n"
            "                 [--clean off|only|both] [--false-alarms percent] [--order n]\n"
            "                 [--window pieces] [--least-count n] [--max-runs n] [-j threads]\n"
            "                 [-o light.model] [--ref-zip path]... [--benign-zip path]...\n"
            "                 [--zip-password text] <reference_dir>\n"
            "       packguard light --side malware|harmless [-o file.model] ... <reference_dir>\n"
            "       packguard light --limits --model malware.model --model harmless.model\n"
            "                 -B benign_dir [--false-alarms percent] [-o malware.model]\n"
            "                 <malware_dir>\n"
            "       packguard light --merge -o all.model <part.model>...\n"
            "       packguard scan --mode light [--model malware.model --model harmless.model]\n"
            "                 [--false-alarms percent] [--all-code] [-j threads]\n"
            "                 [-o report.json | -d report_dir | --jobs] <package_path>...\n"
            "       packguard rules --model malware.model [--json] [-o rules.txt]\n"
            "       packguard rules --model malware.model --set rules.txt [-o out.model]\n"
            "       packguard rules --check rules.txt [--json] [-o out]\n"
            "       packguard rules --model malware.model | --check rules.txt [-j threads]\n"
            "                 <package_path>...\n"
            "       packguard clean <file>\n");
    fprintf(stderr,
            "  Scores every .js/.cjs/.mjs file and the root package.json install scripts\n"
            "  of each package_path against every file of reference_dir by NCD. The\n"
            "  references are loaded once for all packages. A package_path is a folder,\n"
            "  a file, or an npm package as .tgz, which is read in memory.\n"
            "  --mode known  v6: raw + normalised views, CDC on the normalised view,\n"
            "                payload files (-e 2), repeat collapsing (-x 1); thresholds\n"
            "                0.70 raw, 0.65 normalised, 0.50 install scripts; with -B,\n"
            "                benign margins 0.10 raw and 0.07 normalised, benign\n"
            "                prefilter -q 64, normalised chunks under 256 bytes\n"
            "                left out (-M 256). Options after --mode override it.\n"
            "  --mode new    raw NCD plus behavioural primitives, no normalised view;\n"
            "                threshold 0.50\n"
            "  -j  worker threads (default: all logical processors)\n"
            "  -p  LZJD prefilter: run NCD only on this many most similar reference\n"
            "      chunks per chunk (default %d; 0 scores every reference, exact)\n"
            "  -m  leave JavaScript chunks shorter than this many bytes out of the\n"
            "      package score (default 256; 0 scores every chunk)\n"
            "  -M  leave normalised-view chunks shorter than this many bytes out of\n"
            "      the verdict and the normalised score (default 0, every chunk)\n"
            "  -b  drop reference chunks that hold only a compiled module stub\n"
            "      (default 1; 0 keeps every reference chunk)\n"
            "  -t  also report each chunk's threshold and flagged state, and whether\n"
            "      any non-ignored chunk is at or below its threshold\n"
            "  -s  with -t, the threshold for install-script chunks (default 0.45)\n"
            "  -u  with -t, the threshold for normalised-view chunks (default: -t)\n",
            DEFAULT_CANDIDATES);
    fprintf(stderr,
            "  -e  decode base64/hex payloads: 0 off, 1 inline in the normalised view,\n"
            "      2 as payload files of their own in both views (default 1)\n"
            "  -x  drop blocks repeated 3 or more times from the normalised view\n"
            "      (default 0)\n"
            "  -B  benign reference directory: a chunk only counts when it is closer\n"
            "      to malware than to any benign reference by the margin\n"
            "  -q  with -B, LZJD prefilter candidates for the benign references\n"
            "      (default: -p)\n"
            "  -g  with -B, the margin for raw chunks (default 0)\n"
            "  -G  with -B, the margin for normalised-view chunks (default 0)\n"
            "  -k  also list, per chunk of each view, the closest reference groups\n"
            "      (first folder below reference_dir, or the package name when that is\n"
            "      a <package>@<version> folder) and their lowest NCD, up to this many\n"
            "  -C  judge chunks by the rule that packguard calibrate chose (default R1,\n"
            "      the closest group alone), and add the AST view when the file holds a\n"
            "      threshold for it\n"
            "  -a  add the AST view (the syntax tree in one standard form) and flag its\n"
            "      chunks at this threshold, with -G and -M as for the normalised view;\n"
            "      needs --mode known or -n 1 -t; after -C it overrides the file\n"
            "  --clean       take a JavaScript obfuscator's work off before every view:\n"
            "                off (default) reads files as they are, only judges the\n"
            "                cleaned code, both judges the original and the cleaned\n"
            "                code. -C never turns it on or off.\n"
            "  --script-rule 1 also flags a package whose install scripts combine network\n"
            "                use with reading the host or environment, running a command,\n"
            "                encoding or a sensitive path (default 0, 1 in --mode known);\n"
            "                needs --mode known or -t. --mode new always does this, and\n"
            "                for JavaScript too.\n"
            "  --count-model 1 also flags a package whose JavaScript follows the habits of\n"
            "                malware more than those of harmless code, by counts of which\n"
            "                piece of the syntax tree follows which (default 0, 1 in\n"
            "                --mode known); needs --mode known or -t\n"
            "  --grammar 1   the count model reads whole code shapes, joined by the rules of\n"
            "                a built-in grammar, in place of single pieces, and the report of\n"
            "                a package it flags names the shapes that weighed most. It has no\n"
            "                vote of its own (default 0); needs --count-model 1\n"
            "  --trace 1     follows what install scripts start: a file that node runs is\n"
            "                judged as JavaScript whatever it is called, and the commands of\n"
            "                shell files and of \"npm run\" scripts count as install scripts;\n"
            "                the report lists what was started and what cannot be read\n"
            "                (default 0, 1 in --mode known); needs --mode known or -t\n"
            "  --script-model 1  judges install commands by counts of which character\n"
            "                follows which in those of malware and of harmless packages, in\n"
            "                place of the keywords of --script-rule, which then only explain\n"
            "                (default 0, 1 in --mode known); needs --mode known or -t\n");
    fprintf(stderr,
            "  --fixed-names 1  the normalised view, the AST view and the count model hide\n"
            "                only what the author of the code can choose: names that Node or\n"
            "                the browser fix, such as execSync, stay readable, and so does\n"
            "                whether a string is a module, web address, IP address, shell\n"
            "                command or path of keys. With --grammar 1 the count model goes on\n"
            "                hiding all names (default 0, 1 in --mode known)\n"
            "  --word-points 1  also flags a package whose JavaScript uses enough telling\n"
            "                words. A word's points come from counting how much more often\n"
            "                malware uses it than harmless code, and the report lists the\n"
            "                words found (default 0); needs --mode known or -t\n"
            "  --ref-zip     read the malware references from this zip file, or from every\n"
            "                .zip of this folder, in place of reference_dir. Repeatable.\n"
            "                Nothing is unpacked to disk.\n"
            "  --benign-zip  the same for the benign references, in place of -B\n"
            "  --zip-password  password of those zips (default %s)\n"
            "  --jobs        read package paths from standard input, one per line, until it\n"
            "                closes, and write reports, progress and errors to standard\n"
            "                output, one JSON object per line\n"
            "  --all-code    light mode: the report of every package holds its code, not only\n"
            "                that of a flagged one, so that stage 2 can read every package\n"
            "  -o  write the report of a single package to this file (default: stdout)\n"
            "  -d  write one report per package to report_dir/<package dir name>.json\n",
            DEFAULT_PASSWORD);
    fprintf(stderr,
            "\n"
            "  calibrate chooses how many close reference groups a chunk needs, from the\n"
            "  references alone, with the views and limits of --mode known: it holds\n"
            "  sampled packages out, one at a time, and measures recall and false alarms.\n"
            "  --sample            packages drawn from each reference set (default %d)\n"
            "  --seed              seed of that draw (default %d)\n"
            "  --recall-tolerance  recall points a rule may lose against R1 (default %.0f)\n"
            "  --ast               1 also chooses a threshold for the AST view, or off\n"
            "                      (default 0)\n"
            "  --alarm-tolerance   false-alarm points the AST view may add (default %.0f)\n"
            "  --packages          also write every sampled package's verdicts as CSV\n"
            "  --clean             off (default), only or both, as for a scan\n"
            "  --fixed-names       0 or 1 (default), as for a scan\n"
            "  -o                  where to write the result (default %s)\n",
            DEFAULT_SAMPLE, DEFAULT_SEED, DEFAULT_TOLERANCE, DEFAULT_ALARM, DEFAULT_OUT);
    fprintf(stderr,
            "\n"
            "  light counts what malware and harmless packages look like and writes two files,\n"
            "  one of malware and one of harmless code. --mode light scans with those two\n"
            "  alone, without any references: the malware file speaks against a package, the\n"
            "  harmless file for it. The packages are folders, .tgz files, or folders or zips\n"
            "  of them. The files remember how code was read, so a scan reads it the same way.\n"
            "  --side              malware or harmless: make only that file, from one set of\n"
            "                      packages, and leave the other as it is\n"
            "  --limits            measure from which score on a package is flagged, for the\n"
            "                      two files given with --model, and write that into the\n"
            "                      malware file. Needed after either file was made alone. The\n"
            "                      packages must be ones that neither file counted\n"
            "  --merge             add up files of the same side, counted in parts\n"
            "  --model             with scan: a model file; give it twice for light mode, the\n"
            "                      malware file and the harmless file. Without it the files\n"
            "                      next to the program are read: light-malware.model and\n"
            "                      light-harmless.model for light mode, " MODEL_NAME "\n"
            "                      for the count models of the other modes\n"
            "  --view              what is counted of JavaScript: raw, its bytes; normalised,\n"
            "                      the tokens of the normalised view; ast (default), its\n"
            "                      syntax tree in one standard form\n"
            "  --fixed-names       0 or 1 (default), as for a scan; has no effect on raw\n"
            "  --clean             off (default), only or both, as for a scan\n"
            "  --false-alarms      percent of harmless packages that may be flagged (default\n"
            "                      %.0f). The limits are chosen on packages that are held back.\n"
            "                      With scan: less is stricter, more catches more; 0.1, 0.5,\n"
            "                      1, 2, 3, 5 and 10 are measured, others use the next lower\n"
            "  --order             how many pieces before a piece are looked at (default %d, for\n"
            "                      raw %d)\n"
            "  --window            how many pieces are judged together (default %u, for raw %u)\n"
            "  --least-count       leave out what was seen fewer times, for a smaller file\n"
            "                      (default 1, everything)\n"
            "  --max-runs          how many different runs of pieces are kept in memory (default\n"
            "                      %u, about 400 MB); beyond that the rarest are dropped\n"
            "  -o                  where to write (default %s). With both sides, -malware\n"
            "                      and -harmless are put before the ending\n",
            LIGHT_ALARMS, TOKEN_ORDER, BYTE_ORDER_DEFAULT, TOKEN_WINDOW, BYTE_WINDOW, DEFAULT_RUNS, LIGHT_OUT);
    fprintf(stderr,
            "\n"
            "  rules shows, checks and changes the written rules in a malware file for light\n"
            "  mode. A strong rule flags a package alone, weak ones when they have %d points\n"
            "  together. The rules are text, so they can be edited, copied and shared.\n"
            "  --model             the malware file whose rules to show, set or try\n"
            "  --check             a text file with rules: say what is wrong with them\n"
            "  --set               put the rules of this text file into the model, in place\n"
            "                      of those it has; an empty file takes them out\n"
            "  --json              write the rules taken apart, for programs\n"
            "  <package_path>      try the rules on these packages alone and write one JSON\n"
            "                      line for each; - reads the paths from standard input\n"
            "  -o                  where to write (default: standard output, and with --set\n"
            "                      the model itself)\n",
            RULE_POINTS_LIMIT);
}

/* Prints a formatted warning to stderr and, with opt->jobs, as a line for the program that sends the jobs. */
static void warn(const options *opt, const char *format, ...)
{
    char text[1024];
    va_list args;
    va_start(args, format);
    vsnprintf(text, sizeof text, format, args);
    va_end(args);
    if (opt->jobs)
        job_warning(text);
    else
        fprintf(stderr, "packguard: warning: %s\n", text);
}

/*
 * Appends the path made of folder (which may be NULL), a '/' and name to list.
 * Returns 0 on success, -1 (with a message) if memory runs out.
 */
static int push_zip(zip_list *list, const char *folder, const char *name)
{
    if (list->count == list->cap) {
        size_t cap = list->cap ? list->cap * 2 : 16;
        char **bigger = realloc(list->paths, cap * sizeof *bigger);
        if (bigger == NULL) {
            complain("out of memory");
            return -1;
        }
        list->paths = bigger;
        list->cap = cap;
    }
    size_t len = (folder != NULL ? strlen(folder) + 1 : 0) + strlen(name) + 1;
    char *path = malloc(len);
    if (path == NULL) {
        complain("out of memory");
        return -1;
    }
    snprintf(path, len, "%s%s%s", folder != NULL ? folder : "", folder != NULL ? "/" : "", name);
    list->paths[list->count++] = path;
    return 0;
}

/*
 * Adds the zip file at path, or every .zip of the folder there, to list.
 * Returns 0 on success, -1 (with a message) otherwise.
 */
static int add_zips(zip_list *list, const char *path)
{
    if (path_type(path) != PATH_DIR)
        return push_zip(list, NULL, path);
    char **names;
    size_t n;
    if (list_dir(path, &names, &n) != 0) {
        complain("%s: %s", path, strerror(errno));
        return -1;
    }
    size_t before = list->count;
    int rc = 0;
    for (size_t i = 0; i < n && rc == 0; i++)
        if (ends_with(names[i], ".zip"))
            rc = push_zip(list, path, names[i]);
    free_names(names, n);
    if (rc == 0 && list->count == before) {
        complain("%s: the folder holds no .zip file", path);
        rc = -1;
    }
    return rc;
}

/*
 * Reads --ref-zip, --benign-zip or --zip-password at argv[*i], with its value
 * after a '=' or in the next argument, which *i then moves to, into zips.
 * Returns 1 when it was one of them, 0 when it was not, and -1 (with a
 * message) when its value is missing or cannot be used.
 */
static int parse_zip_option(int argc, char **argv, int *i, zip_options *zips)
{
    static const char *const names[] = {"--ref-zip", "--benign-zip", "--zip-password"};
    const char *a = argv[*i];
    for (size_t k = 0; k < sizeof names / sizeof names[0]; k++) {
        size_t len = strlen(names[k]);
        if (strncmp(a, names[k], len) != 0 || (a[len] != '\0' && a[len] != '='))
            continue;
        const char *value = a[len] == '=' ? a + len + 1 : (*i + 1 < argc ? argv[++*i] : NULL);
        if (value == NULL || (k < 2 && *value == '\0')) {
            fprintf(stderr, "packguard: %s needs a value\n", names[k]);
            return -1;
        }
        if (k == 2) {
            zips->password = value;
            return 1;
        }
        return add_zips(k == 0 ? &zips->malware : &zips->benign, value) == 0 ? 1 : -1;
    }
    return 0;
}

/* Opens the zips that zips names. Returns 0 on success, -1 (with a message) otherwise. */
static int open_zips(zip_options *zips)
{
    if (zips->malware.count > 0
        && archive_open_zips(&zips->malware_files, zips->malware.paths, zips->malware.count, zips->password) != 0)
        return -1;
    if (zips->benign.count > 0
        && archive_open_zips(&zips->benign_files, zips->benign.paths, zips->benign.count, zips->password) != 0)
        return -1;
    return 0;
}

/* Closes what open_zips() opened and frees the paths of zips. */
static void close_zips(zip_options *zips)
{
    zip_list *lists[] = {&zips->malware, &zips->benign};
    archive_free(&zips->malware_files);
    archive_free(&zips->benign_files);
    for (size_t k = 0; k < 2; k++) {
        for (size_t i = 0; i < lists[k]->count; i++)
            free(lists[k]->paths[i]);
        free(lists[k]->paths);
        *lists[k] = (zip_list){0};
    }
}

/*
 * Sets opt to what --mode known stands for: v6, with the short-chunk minimum
 * of v11, the script rule of v16, the JavaScript count model of v17 and, when
 * its KNOWN_ constant is 1, the grammar of v18, the install tracing and the
 * count model of install scripts of v19, and the fixed names and the points
 * for telling words of v20.
 */
static void set_known_mode(options *opt)
{
    opt->use_cdc = 2;
    opt->normalised = 1;
    opt->decode = 2;
    opt->collapse = 1;
    opt->drop_boilerplate = 1;
    opt->primitives = 0;
    opt->threshold = 0.70;
    opt->norm_threshold = 0.65;
    opt->script_threshold = 0.50;
    opt->margin = 0.10;
    opt->norm_margin = 0.07;
    opt->benign_candidates = 64;
    opt->min_norm_bytes = 256;
    opt->script_rule = 1;
    opt->count_model = 1;
    opt->grammar = KNOWN_GRAMMAR;
    opt->grammar_given = 0;
    opt->trace = KNOWN_TRACE;
    opt->script_model = KNOWN_SCRIPT_MODEL;
    opt->fixed_names = KNOWN_FIXED_NAMES;
    opt->word_points = KNOWN_WORD_POINTS;
    opt->known_mode = 1;
}

/* Returns the options a scan starts from before any argument is read. */
static options default_options(void)
{
    return (options){.nthreads = cpu_count(), .candidates = DEFAULT_CANDIDATES,
                     .min_js_bytes = 256, .min_norm_bytes = 0, .drop_boilerplate = 1, .use_cdc = 0,
                     .normalised = 0, .decode = 1, .primitives = 0, .threshold = -1.0,
                     .script_threshold = 0.45, .norm_threshold = -1.0, .benign_candidates = -1,
                     .ast_threshold = -1.0, .alarms = -1.0, .rule = &decision_rules[0],
                     .zips = {.password = DEFAULT_PASSWORD}};
}

/* Returns 1 when arg is --clean or starts with --clean=, otherwise 0. */
static int is_clean_option(const char *arg)
{
    return strcmp(arg, "--clean") == 0 || strncmp(arg, "--clean=", 8) == 0;
}

/*
 * Reads the value of the --clean option at argv[*i], after its '=' or in the
 * next argument, which *i then moves to, into *out.
 * Returns 0 on success, -1 (with a message) otherwise.
 */
static int parse_clean(int argc, char **argv, int *i, int *out)
{
    const char *a = argv[*i];
    const char *mode = a[7] == '=' ? a + 8 : (*i + 1 < argc ? argv[++*i] : NULL);
    for (int m = CLEAN_OFF; mode != NULL && m <= CLEAN_BOTH; m++)
        if (strcmp(mode, clean_names[m]) == 0) {
            *out = m;
            return 0;
        }
    fprintf(stderr, "packguard: --clean needs off, only or both\n");
    return -1;
}

/*
 * Reads --script-rule, --count-model, --grammar, --trace, --script-model,
 * --fixed-names or --word-points at argv[*i], with its value after a '=' or in
 * the next argument, which *i then moves to, into opt. Returns 1 when it was
 * one of them, 0 when it was not, and -1 (with a message) when its value is
 * not 0 or 1.
 */
static int parse_switch(int argc, char **argv, int *i, options *opt)
{
    static const char *const names[] = {"--script-rule", "--count-model", "--grammar", "--trace", "--script-model",
                                        "--fixed-names", "--word-points"};
    int *const out[] = {&opt->script_rule, &opt->count_model, &opt->grammar, &opt->trace, &opt->script_model,
                        &opt->fixed_names, &opt->word_points};
    const char *a = argv[*i];
    for (size_t k = 0; k < sizeof names / sizeof names[0]; k++) {
        size_t len = strlen(names[k]);
        if (strncmp(a, names[k], len) != 0 || (a[len] != '\0' && a[len] != '='))
            continue;
        const char *value = a[len] == '=' ? a + len + 1 : (*i + 1 < argc ? argv[++*i] : NULL);
        if (value != NULL && (strcmp(value, "0") == 0 || strcmp(value, "1") == 0)) {
            *out[k] = value[0] == '1';
            opt->grammar_given |= out[k] == &opt->grammar;
            return 1;
        }
        fprintf(stderr, "packguard: %s needs 0 or 1\n", names[k]);
        return -1;
    }
    return 0;
}

/*
 * Reads the whole of value as a number of percentage points from 0 to 100
 * into *out. Returns 0 on success, -1 (with a message naming option)
 * otherwise.
 */
static int parse_points(const char *option, const char *value, double *out)
{
    char *end;
    *out = strtod(value, &end);
    if (end != value && *end == '\0' && *out >= 0.0 && *out <= 100.0)
        return 0;
    fprintf(stderr, "packguard: %s needs a number from 0 to 100\n", option);
    return -1;
}

/*
 * Parses argv into opt. Options may come in any order before the
 * positional arguments; "--" ends them. opt->ast_overrides is left set when
 * -a was given after the last -C, so that it wins over that file. A grammar
 * that --mode known switched on goes off with the count model; one that was
 * asked for without the count model is a usage error.
 * Returns 0 on success, 1 after -h, -1 on a usage error.
 */
static int parse_args(int argc, char **argv, options *opt)
{
    *opt = default_options();
    int i = 1;
    for (; i < argc && argv[i][0] == '-' && argv[i][1] != '\0'; i++) {
        const char *a = argv[i];
        if (strcmp(a, "--") == 0) {
            i++;
            break;
        }
        if (strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0)
            return 1;
        if (strcmp(a, "--mode") == 0 || strncmp(a, "--mode=", 7) == 0) {
            const char *mode = a[6] == '=' ? a + 7 : (i + 1 < argc ? argv[++i] : NULL);
            if (mode == NULL) {
                fprintf(stderr, "packguard: --mode needs known, new or light\n");
                return -1;
            }
            opt->light = strcmp(mode, "light") == 0;
            if (opt->light)
                continue;
            if (strcmp(mode, "known") == 0) {
                set_known_mode(opt);
            } else if (strcmp(mode, "new") == 0) {
                opt->use_cdc = 0;
                opt->normalised = 0;
                opt->decode = 0;
                opt->drop_boilerplate = 1;
                opt->primitives = 1;
                opt->threshold = 0.50;
                opt->script_threshold = 0.50;
            } else {
                fprintf(stderr, "packguard: --mode needs known, new or light\n");
                return -1;
            }
            continue;
        }
        if (strcmp(a, "--model") == 0 || strncmp(a, "--model=", 8) == 0) {
            const char *value = a[7] == '=' ? a + 8 : (i + 1 < argc ? argv[++i] : NULL);
            if (value == NULL || value[0] == '\0' || opt->model_count == LIGHT_MODELS) {
                fprintf(stderr, "packguard: --model needs a model file, and at most %d can be given\n", LIGHT_MODELS);
                return -1;
            }
            opt->models[opt->model_count++] = value;
            continue;
        }
        if (strcmp(a, "--false-alarms") == 0) {
            if (i + 1 >= argc || parse_points(a, argv[++i], &opt->alarms) != 0)
                return -1;
            continue;
        }
        if (is_clean_option(a)) {
            if (parse_clean(argc, argv, &i, &opt->clean) != 0)
                return -1;
            continue;
        }
        int is_switch = parse_switch(argc, argv, &i, opt);
        if (is_switch < 0)
            return -1;
        if (is_switch)
            continue;
        if (strcmp(a, "--jobs") == 0) {
            opt->jobs = 1;
            continue;
        }
        if (strcmp(a, "--all-code") == 0) {
            opt->all_code = 1;
            continue;
        }
        int is_zip = parse_zip_option(argc, argv, &i, &opt->zips);
        if (is_zip < 0)
            return -1;
        if (is_zip)
            continue;
        if (a[2] != '\0' || i + 1 >= argc || strchr("jtodkpqmMbscneBuxgGCa", a[1]) == NULL) {
            fprintf(stderr, "packguard: bad option %s\n", a);
            return -1;
        }
        const char *value = argv[++i];
        char *end;
        if (a[1] == 'j') {
            long n = strtol(value, &end, 10);
            if (*end != '\0' || n < 1 || n > MAX_THREADS) {
                fprintf(stderr, "packguard: -j needs 1 to %d\n", MAX_THREADS);
                return -1;
            }
            opt->nthreads = (size_t)n;
        } else if (a[1] == 'k') {
            long n = strtol(value, &end, 10);
            if (*end != '\0' || n < 0 || n > MAX_NEAR) {
                fprintf(stderr, "packguard: -k needs 0 to %d\n", MAX_NEAR);
                return -1;
            }
            opt->near_k = (size_t)n;
        } else if (a[1] == 'p' || a[1] == 'q') {
            long n = strtol(value, &end, 10);
            if (*end != '\0' || n < 0 || n > MAX_CANDIDATES) {
                fprintf(stderr, "packguard: -%c needs 0 to %d\n", a[1], MAX_CANDIDATES);
                return -1;
            }
            if (a[1] == 'p')
                opt->candidates = (size_t)n;
            else
                opt->benign_candidates = (long)n;
        } else if (a[1] == 'm' || a[1] == 'M') {
            long n = strtol(value, &end, 10);
            if (*end != '\0' || n < 0 || n > (long)SPLIT_THRESHOLD) {
                fprintf(stderr, "packguard: -%c needs 0 to %u\n", a[1], SPLIT_THRESHOLD);
                return -1;
            }
            if (a[1] == 'm')
                opt->min_js_bytes = (size_t)n;
            else
                opt->min_norm_bytes = (size_t)n;
        } else if (a[1] == 'b') {
            long n = strtol(value, &end, 10);
            if (*end != '\0' || (n != 0 && n != 1)) {
                fprintf(stderr, "packguard: -b needs 0 or 1\n");
                return -1;
            }
            opt->drop_boilerplate = (int)n;
        } else if (a[1] == 'c') {
            long n = strtol(value, &end, 10);
            if (*end != '\0' || n < 0 || n > 2) {
                fprintf(stderr, "packguard: -c needs 0, 1 or 2\n");
                return -1;
            }
            opt->use_cdc = (int)n;
        } else if (a[1] == 'n' || a[1] == 'x') {
            long n = strtol(value, &end, 10);
            if (*end != '\0' || (n != 0 && n != 1)) {
                fprintf(stderr, "packguard: -%c needs 0 or 1\n", a[1]);
                return -1;
            }
            if (a[1] == 'n')
                opt->normalised = (int)n;
            else
                opt->collapse = (int)n;
        } else if (a[1] == 'e') {
            long n = strtol(value, &end, 10);
            if (*end != '\0' || n < 0 || n > 2) {
                fprintf(stderr, "packguard: -e needs 0, 1 or 2\n");
                return -1;
            }
            opt->decode = (int)n;
        } else if (a[1] == 'u' || a[1] == 'g' || a[1] == 'G') {
            double x = strtod(value, &end);
            if (*end != '\0' || x < 0.0) {
                fprintf(stderr, "packguard: -%c needs a number of 0 or more\n", a[1]);
                return -1;
            }
            if (a[1] == 'u')
                opt->norm_threshold = x;
            else if (a[1] == 'g')
                opt->margin = x;
            else
                opt->norm_margin = x;
        } else if (a[1] == 'a') {
            double x = strtod(value, &end);
            if (end == value || *end != '\0' || !(x >= 0.0)) {
                fprintf(stderr, "packguard: -a needs a number of 0 or more\n");
                return -1;
            }
            opt->ast_threshold = x;
            opt->ast_overrides = 1;
        } else if (a[1] == 'B') {
            opt->benign_dir = value;
        } else if (a[1] == 'C') {
            opt->calibration_file = value;
            opt->ast_overrides = 0;
        } else if (a[1] == 't') {
            opt->threshold = strtod(value, &end);
            if (*end != '\0' || opt->threshold < 0.0) {
                fprintf(stderr, "packguard: -t needs a number of 0 or more\n");
                return -1;
            }
        } else if (a[1] == 's') {
            opt->script_threshold = strtod(value, &end);
            if (*end != '\0' || opt->script_threshold < 0.0) {
                fprintf(stderr, "packguard: -s needs a number of 0 or more\n");
                return -1;
            }
        } else if (a[1] == 'o') {
            opt->out_file = value;
        } else {
            opt->out_dir = value;
        }
    }
    int has_zips = opt->zips.malware.count > 0;
    if (opt->model_count > 0 && !opt->light && !opt->count_model && !opt->script_model && !opt->word_points) {
        fprintf(stderr, "packguard: --model needs --mode light, --mode known or one of the count models\n");
        return -1;
    }
    if (!opt->light && (opt->model_count > 1 || opt->alarms >= 0.0 || opt->all_code)) {
        fprintf(stderr, "packguard: two model files, --false-alarms and --all-code need --mode light\n");
        return -1;
    }
    if (opt->light && (has_zips || opt->zips.benign.count > 0 || opt->benign_dir != NULL || opt->calibration_file != NULL)) {
        fprintf(stderr, "packguard: --mode light reads no references, so it takes no -B, -C, --ref-zip or --benign-zip\n");
        return -1;
    }
    if (argc - i < !(has_zips || opt->light) + !opt->jobs)
        return -1;
    if (opt->norm_threshold < 0.0)
        opt->norm_threshold = opt->threshold;
    opt->ref_dir = has_zips || opt->light ? MALWARE_ROOT : argv[i++];
    opt->packages = argv + i;
    opt->package_count = (size_t)(argc - i);
    if (opt->zips.benign.count > 0) {
        if (opt->benign_dir != NULL) {
            fprintf(stderr, "packguard: use -B or --benign-zip, not both\n");
            return -1;
        }
        opt->benign_dir = BENIGN_ROOT;
    }
    if (opt->jobs && (opt->package_count > 0 || opt->out_file != NULL || opt->out_dir != NULL)) {
        fprintf(stderr, "packguard: --jobs reads package paths from standard input and writes to standard output, "
                "so it takes no package_path, -o or -d\n");
        return -1;
    }
    if (opt->out_file != NULL && opt->out_dir != NULL) {
        fprintf(stderr, "packguard: use -o or -d, not both\n");
        return -1;
    }
    if (opt->package_count > 1 && opt->out_dir == NULL) {
        fprintf(stderr, "packguard: more than one package needs -d report_dir\n");
        return -1;
    }
    if (opt->ast_threshold >= 0.0 && (!opt->normalised || opt->threshold < 0.0)) {
        fprintf(stderr, "packguard: -a needs --mode known or -n 1 -t\n");
        return -1;
    }
    if (opt->calibration_file != NULL && opt->threshold < 0.0) {
        fprintf(stderr, "packguard: -C needs --mode known or -t\n");
        return -1;
    }
    if (opt->script_rule && opt->threshold < 0.0) {
        fprintf(stderr, "packguard: --script-rule 1 needs --mode known or -t\n");
        return -1;
    }
    if (opt->count_model && opt->threshold < 0.0) {
        fprintf(stderr, "packguard: --count-model 1 needs --mode known or -t\n");
        return -1;
    }
    if (opt->trace && opt->threshold < 0.0) {
        fprintf(stderr, "packguard: --trace 1 needs --mode known or -t\n");
        return -1;
    }
    if (opt->script_model && opt->threshold < 0.0) {
        fprintf(stderr, "packguard: --script-model 1 needs --mode known or -t\n");
        return -1;
    }
    if (opt->word_points && opt->threshold < 0.0) {
        fprintf(stderr, "packguard: --word-points 1 needs --mode known or -t\n");
        return -1;
    }
    if (opt->grammar && !opt->count_model && opt->grammar_given) {
        fprintf(stderr, "packguard: --grammar 1 needs --count-model 1\n");
        return -1;
    }
    opt->grammar = opt->grammar && opt->count_model;
    return 0;
}

/*
 * Reads the whole of value as a whole number from low to high into *out.
 * Returns 0 on success, -1 (with a message naming option) otherwise.
 */
static int parse_count(const char *option, const char *value, unsigned long long low, unsigned long long high,
                       unsigned long long *out)
{
    char *end;
    errno = 0;
    *out = strtoull(value, &end, 10);
    if (*value >= '0' && *value <= '9' && *end == '\0' && errno == 0 && *out >= low && *out <= high)
        return 0;
    fprintf(stderr, "packguard: %s needs a whole number from %llu to %llu\n", option, low, high);
    return -1;
}

/*
 * Parses the arguments after "calibrate" into opt and zips.
 * Returns 0 on success, 1 after -h, -1 on a usage error.
 */
static int parse_calibrate_args(int argc, char **argv, calibrate_options *opt, zip_options *zips)
{
    *opt = (calibrate_options){.out_file = DEFAULT_OUT, .nthreads = cpu_count(), .sample = DEFAULT_SAMPLE,
                               .seed = DEFAULT_SEED, .tolerance = DEFAULT_TOLERANCE,
                               .alarm_tolerance = DEFAULT_ALARM, .fixed_names = KNOWN_FIXED_NAMES};
    int i = 2;
    for (; i < argc && argv[i][0] == '-'; i++) {
        const char *a = argv[i];
        if (strcmp(a, "--") == 0) {
            i++;
            break;
        }
        if (strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0)
            return 1;
        if (is_clean_option(a)) {
            if (parse_clean(argc, argv, &i, &opt->clean) != 0)
                return -1;
            continue;
        }
        int is_zip = parse_zip_option(argc, argv, &i, zips);
        if (is_zip < 0)
            return -1;
        if (is_zip)
            continue;
        if (i + 1 >= argc) {
            fprintf(stderr, "packguard: bad option %s\n", a);
            return -1;
        }
        const char *value = argv[++i];
        unsigned long long n;
        if (strcmp(a, "-B") == 0) {
            opt->benign_dir = value;
        } else if (strcmp(a, "-o") == 0) {
            opt->out_file = value;
        } else if (strcmp(a, "--packages") == 0) {
            opt->packages_file = value;
        } else if (strcmp(a, "-j") == 0) {
            if (parse_count(a, value, 1, MAX_THREADS, &n) != 0)
                return -1;
            opt->nthreads = (size_t)n;
        } else if (strcmp(a, "--sample") == 0) {
            if (parse_count(a, value, 1, UINT32_MAX, &n) != 0)
                return -1;
            opt->sample = (size_t)n;
        } else if (strcmp(a, "--seed") == 0) {
            if (parse_count(a, value, 0, UINT64_MAX, &n) != 0)
                return -1;
            opt->seed = n;
        } else if (strcmp(a, "--ast") == 0) {
            if (parse_count(a, value, 0, 1, &n) != 0)
                return -1;
            opt->ast = (int)n;
        } else if (strcmp(a, "--fixed-names") == 0) {
            if (parse_count(a, value, 0, 1, &n) != 0)
                return -1;
            opt->fixed_names = (int)n;
        } else if (strcmp(a, "--recall-tolerance") == 0) {
            if (parse_points(a, value, &opt->tolerance) != 0)
                return -1;
        } else if (strcmp(a, "--alarm-tolerance") == 0) {
            if (parse_points(a, value, &opt->alarm_tolerance) != 0)
                return -1;
        } else {
            fprintf(stderr, "packguard: bad option %s\n", a);
            return -1;
        }
    }
    int has_zips = zips->malware.count > 0;
    if (argc - i != !has_zips)
        return -1;
    opt->ref_dir = has_zips ? MALWARE_ROOT : argv[i];
    if (zips->benign.count > 0) {
        if (opt->benign_dir != NULL) {
            fprintf(stderr, "packguard: use -B or --benign-zip, not both\n");
            return -1;
        }
        opt->benign_dir = BENIGN_ROOT;
    }
    return 0;
}

/*
 * Fills near with up to k groups (at most MAX_NEAR) from
 * group_best[0..group_count) with the lowest NCD, closest first (see
 * nearest_groups()). Group names are borrowed from names. Returns how many
 * entries were written.
 */
static size_t closest_groups(const double *group_best, char *const *names, size_t group_count,
                             size_t k, report_near *near)
{
    size_t groups[MAX_NEAR];
    size_t n = nearest_groups(group_best, group_count, k, groups);
    for (size_t i = 0; i < n; i++)
        near[i] = (report_near){names[groups[i]], group_best[groups[i]]};
    return n;
}

/*
 * Returns the distance rule judges a chunk by: ncd, its distance to the
 * closest reference, for a rule that reads one group, otherwise what
 * rule_distance() makes of its near_count nearest groups.
 */
static double judged_distance(const decision_rule *rule, double ncd, const report_near *near, size_t near_count)
{
    if (rule->k == 1)
        return ncd;
    double nearest[NEAR_GROUPS];
    size_t n = near_count < NEAR_GROUPS ? near_count : NEAR_GROUPS;
    for (size_t i = 0; i < n; i++)
        nearest[i] = near[i].ncd;
    return rule_distance(rule, nearest, n);
}

/* qsort() comparator for report_matches: lowest NCD first, then most chunks, then name. */
static int compare_matches(const void *pa, const void *pb)
{
    const report_match *a = pa, *b = pb;
    if (a->ncd != b->ncd)
        return a->ncd < b->ncd ? -1 : 1;
    if (a->chunks != b->chunks)
        return a->chunks > b->chunks ? -1 : 1;
    return strcmp(a->package, b->package);
}

/*
 * Fills matched with one entry per distinct reference package that was the
 * closest match of at least one of the count chunks, with its group, its
 * lowest NCD and how many chunks it matched, sorted by compare_matches().
 * Names are borrowed from refs. Returns how many entries were written.
 */
static size_t matched_packages(const reference_set *refs, const chunk_score *scores, size_t count,
                               report_match *matched)
{
    size_t n = 0;
    for (size_t s = 0; s < count; s++) {
        const ref_chunk *m = &refs->refs[scores[s].ref];
        const char *pkg = refs->package_names[refs->file_package[m->file]];
        size_t j = 0;
        while (j < n && matched[j].package != pkg)
            j++;
        if (j == n)
            matched[n++] = (report_match){pkg, refs->group_names[m->holder.group], scores[s].ncd, 0};
        if (scores[s].ncd < matched[j].ncd)
            matched[j].ncd = scores[s].ncd;
        matched[j].chunks++;
    }
    if (n > 1)
        qsort(matched, n, sizeof *matched, compare_matches);
    return n;
}

/*
 * Reads the value of --view at value into *out.
 * Returns 0 on success, -1 (with a message) otherwise.
 */
static int parse_view(const char *value, int *out)
{
    for (int v = 0; v < 3; v++)
        if (strcmp(value, light_views[v]) == 0) {
            *out = v;
            return 0;
        }
    fprintf(stderr, "packguard: --view needs raw, normalised or ast\n");
    return -1;
}

/* Settings of "packguard light": what to count, where to write, the two files to measure limits for, and files to merge. */
typedef struct {
    light_build_options build;
    const char *out_file;
    char *made_names[SIDES];
    int limits;
    int merge;
    int side;
    const char *models[LIGHT_MODELS];
    size_t model_count;
    char **parts;
    size_t part_count;
} light_options;

/*
 * Checks which packages opt was given and puts them on their sides: opt->side
 * names the only one, or is SIDES for both. rest[0..count) are the arguments
 * after the options. Returns 0 on success, -1 on a usage error.
 */
static int place_packages(light_options *opt, const zip_options *zips, char **rest, int count)
{
    light_build_options *build = &opt->build;
    int has_zips = zips->malware.count > 0, has_benign_zips = zips->benign.count > 0;
    if (opt->side == HARMLESS) {
        if (build->dirs[HARMLESS] != NULL || has_zips || count != !has_benign_zips)
            return -1;
        build->dirs[HARMLESS] = has_benign_zips ? BENIGN_ROOT : rest[0];
        return 0;
    }
    if (count != !has_zips)
        return -1;
    build->dirs[MALWARE] = has_zips ? MALWARE_ROOT : rest[0];
    if (opt->side == MALWARE)
        return build->dirs[HARMLESS] != NULL || has_benign_zips ? -1 : 0;
    if (has_benign_zips == (build->dirs[HARMLESS] != NULL)) {
        fprintf(stderr, "packguard: light needs harmless packages: use -B or --benign-zip%s, or --side to make one file\n",
                has_benign_zips ? ", not both" : "");
        return -1;
    }
    if (has_benign_zips)
        build->dirs[HARMLESS] = BENIGN_ROOT;
    return 0;
}

/*
 * Reads the options --side, --limits, --merge and --model of "light" at
 * argv[*i], with their values in the next argument, which *i then moves to.
 * Returns 1 when it was one of them, 0 when it was not, -1 (with a message)
 * on a usage error.
 */
static int parse_light_job(int argc, char **argv, int *i, light_options *opt)
{
    const char *a = argv[*i];
    if (strcmp(a, "--limits") == 0 || strcmp(a, "--merge") == 0) {
        *(a[2] == 'l' ? &opt->limits : &opt->merge) = 1;
        return 1;
    }
    int is_side = strcmp(a, "--side") == 0;
    if (!is_side && strcmp(a, "--model") != 0)
        return 0;
    const char *value = *i + 1 < argc ? argv[++*i] : "";
    if (!is_side && value[0] != '\0' && opt->model_count < LIGHT_MODELS) {
        opt->models[opt->model_count++] = value;
        return 1;
    }
    for (int side = 0; side < SIDES && is_side; side++)
        if (strcmp(value, light_sides[side]) == 0) {
            opt->side = side;
            return 1;
        }
    fprintf(stderr, is_side ? "packguard: --side needs malware or harmless\n"
                            : "packguard: --model needs a model file, and light takes two of them\n");
    return -1;
}

/*
 * Parses the arguments after "light" into opt and zips. An order and a window
 * that are not given follow from the view.
 * Returns 0 on success, 1 after -h, -1 on a usage error.
 */
static int parse_light_args(int argc, char **argv, light_options *out, zip_options *zips)
{
    *out = (light_options){.side = SIDES, .build = {.nthreads = cpu_count(), .least_count = 1, .most_runs = DEFAULT_RUNS,
                                                    .alarms = LIGHT_ALARMS, .view = {.normalise = 2, .fixed_names = 1}}};
    light_build_options *opt = &out->build;
    unsigned long long n, order = 0, window = 0;
    int i = 2;
    for (; i < argc && argv[i][0] == '-'; i++) {
        const char *a = argv[i];
        if (strcmp(a, "--") == 0) {
            i++;
            break;
        }
        if (strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0)
            return 1;
        if (is_clean_option(a)) {
            if (parse_clean(argc, argv, &i, &opt->view.clean) != 0)
                return -1;
            continue;
        }
        int is_known = parse_zip_option(argc, argv, &i, zips);
        if (is_known == 0)
            is_known = parse_light_job(argc, argv, &i, out);
        if (is_known < 0)
            return -1;
        if (is_known)
            continue;
        if (i + 1 >= argc) {
            fprintf(stderr, "packguard: bad option %s\n", a);
            return -1;
        }
        const char *value = argv[++i];
        int rc = 0;
        if (strcmp(a, "-B") == 0) {
            opt->dirs[HARMLESS] = value;
        } else if (strcmp(a, "-o") == 0) {
            out->out_file = value;
        } else if (strcmp(a, "-j") == 0) {
            rc = parse_count(a, value, 1, MAX_THREADS, &n);
            opt->nthreads = (size_t)n;
        } else if (strcmp(a, "--view") == 0) {
            rc = parse_view(value, &opt->view.normalise);
        } else if (strcmp(a, "--fixed-names") == 0) {
            rc = parse_count(a, value, 0, 1, &n);
            opt->view.fixed_names = (int)n;
        } else if (strcmp(a, "--false-alarms") == 0) {
            rc = parse_points(a, value, &opt->alarms);
        } else if (strcmp(a, "--order") == 0) {
            rc = parse_count(a, value, 1, COUNT_MODEL_MAX_ORDER, &order);
        } else if (strcmp(a, "--window") == 0) {
            rc = parse_count(a, value, 1, MAX_WINDOW, &window);
        } else if (strcmp(a, "--least-count") == 0) {
            rc = parse_count(a, value, 1, UINT32_MAX, &n);
            opt->least_count = (size_t)n;
        } else if (strcmp(a, "--max-runs") == 0) {
            rc = parse_count(a, value, LEAST_RUNS, MOST_RUNS, &n);
            opt->most_runs = (size_t)n;
        } else {
            fprintf(stderr, "packguard: bad option %s\n", a);
            rc = -1;
        }
        if (rc != 0)
            return -1;
    }
    int is_raw = opt->view.normalise == 0;
    if (out->merge) {
        out->parts = argv + i;
        out->part_count = (size_t)(argc - i);
        if (out->part_count > 0 && out->out_file != NULL && !out->limits && out->side == SIDES && out->model_count == 0)
            return 0;
        fprintf(stderr, "packguard: --merge needs -o and the files to add up, and nothing else\n");
        return -1;
    }
    if (out->limits != (out->model_count == LIGHT_MODELS) || (out->limits && out->side != SIDES)) {
        fprintf(stderr, "packguard: --limits needs --model twice, for the malware file and the harmless file, and no --side\n");
        return -1;
    }
    if (place_packages(out, zips, argv + i, argc - i) != 0)
        return -1;
    if (!is_raw && order > TOKEN_ORDER) {
        fprintf(stderr, "packguard: --order above %d needs --view raw\n", TOKEN_ORDER);
        return -1;
    }
    opt->order = order > 0 ? (int)order : is_raw ? BYTE_ORDER_DEFAULT : TOKEN_ORDER;
    opt->window = window > 0 ? (size_t)window : is_raw ? BYTE_WINDOW : TOKEN_WINDOW;
    opt->view.decode = is_raw ? 2 : 1;
    opt->view.collapse = !is_raw;
    opt->view.fixed_names = opt->view.fixed_names && !is_raw;
    return 0;
}

/* One view of a scan: how it reads files, and its malware and benign references, NULL when not in use. */
typedef struct {
    view_options options;
    reference_set *refs;
    reference_set *ben_refs;
} scan_view;

/* One package of a batch: its path, its files in every view, where their chunks start, its time and any problem. */
typedef struct {
    const char *path;
    size_t ending;
    size_t bundled;
    char *problem;
    install_trace trace;
    file_list targets[VIEWS];
    size_t first[VIEWS];
    size_t count[VIEWS];
    count_window habit;
    char *habit_file;
    unsigned char *words;
    int has_javascript;
    count_window commands;
    size_t commands_at;
    double seconds;
    int loaded;
} package_job;

/* The nearest groups of a run of chunks in one view: up to k entries per chunk, and how many each has. */
typedef struct {
    report_near *entries;
    size_t *counts;
    size_t k;
} near_lists;

/* One view's chunks of a batch with their scores, times and near lists; empty when the view is off. */
typedef struct {
    const file_chunk **chunks;
    chunk_score *scores;
    double *seconds;
    chunk_score *ben_scores;
    double *ben_seconds;
    near_lists near;
    size_t total;
} view_scores;

/* What one token view adds to a package's report: its chunk rows, their totals and its closest match. */
typedef struct {
    report_view_chunk *rows;
    size_t count;
    double best;
    const char *match_file;
    const char *match_package;
    size_t match_start;
    double match_ncd;
    size_t ignored;
    size_t vetoed;
    int flagged;
} view_report;

/* Returns how the raw view reads files: fixed or CDC chunks, with payload files when -e 2. */
static view_options raw_view_options(const options *opt)
{
    return (view_options){.use_cdc = opt->use_cdc == 1, .decode = opt->decode == 2 ? 2 : 0, .clean = opt->clean};
}

/* Returns how the normalised view reads files, as -c, -e, -x and --fixed-names ask. */
static view_options norm_view_options(const options *opt)
{
    return (view_options){.use_cdc = opt->use_cdc >= 1, .normalise = 1, .decode = opt->decode,
                          .collapse = opt->collapse, .clean = opt->clean, .fixed_names = opt->fixed_names};
}

/* Returns how the AST view reads files: as the normalised view does, but from the syntax tree. */
static view_options ast_view_options(const options *opt)
{
    view_options view = norm_view_options(opt);
    view.normalise = 2;
    return view;
}

/*
 * Scans the package's raw chunks and returns the union of its JavaScript
 * primitives, storing the install-script union in script_hits. With with_js 0
 * only install scripts are read and the result is empty.
 */
static primitive_hits package_primitive_hits(const file_list *targets, int with_js, primitive_hits *script_hits)
{
    primitive_hits js = {0};
    *script_hits = (primitive_hits){0};
    for (size_t i = 0; i < targets->count; i++) {
        const loaded_file *file = &targets->items[i];
        if (file->kind == FILE_OTHER || (file->kind == FILE_JS && !with_js))
            continue;
        for (size_t j = 0; j < file->chunks.count; j++) {
            const file_chunk *chunk = &file->chunks.chunks[j];
            primitive_hits hits = primitives_scan(chunk->data, chunk->length);
            if (file->kind == FILE_INSTALL_SCRIPT)
                *script_hits = primitives_union(*script_hits, hits);
            else
                js = primitives_union(js, hits);
        }
    }
    return js;
}

/* Returns the part of near that starts at chunk first. */
static near_lists near_from(near_lists near, size_t first)
{
    if (near.k == 0)
        return near;
    return (near_lists){near.entries + first * near.k, near.counts + first, near.k};
}

/*
 * Judges one package's chunks of a token view, the normalised or the AST one,
 * flagging them at threshold with opt->norm_margin and leaving out those
 * shorter than opt->min_norm_bytes, in a view with fixed names by their
 * plain_length(). scored holds the batch's results in that
 * view and the package's chunks start at chunk first of it, in the walk order
 * of targets; pkg is the package path. out->rows must have room for
 * out->count entries and receives one report row per chunk; the other fields
 * receive the lowest NCD of a chunk that counts (DBL_MAX when none does) and
 * its reference, how many chunks were ignored or vetoed by the benign check,
 * and whether one that counts is flagged. Everything in out borrows from the
 * arguments.
 */
static void judge_view(const options *opt, const scan_view *view, const view_scores *scored, size_t first,
                       const file_list *targets, const char *pkg, double threshold, view_report *out)
{
    const reference_set *refs = view->refs;
    const chunk_score *scores = scored->scores + first;
    const chunk_score *ben = view->ben_refs != NULL ? scored->ben_scores + first : NULL;
    near_lists near = near_from(scored->near, first);
    int has_threshold = opt->threshold >= 0.0;
    size_t best_at = SIZE_MAX;
    size_t s = 0;
    for (size_t i = 0; i < targets->count && s < out->count; i++) {
        const loaded_file *target = &targets->items[i];
        const char *file = relative_to(target->path, pkg);
        for (size_t j = 0; j < target->chunks.count && s < out->count; j++, s++) {
            const file_chunk *c = &target->chunks.chunks[j];
            const ref_chunk *m = &refs->refs[scores[s].ref];
            double bncd = ben != NULL ? ben[s].ncd : DBL_MAX;
            size_t length = view->options.fixed_names ? plain_length(c->data, c->length) : c->length;
            int skip = length < opt->min_norm_bytes;
            const report_near *nearest = near.k > 0 ? near.entries + s * near.k : NULL;
            size_t near_count = near.k > 0 ? near.counts[s] : 0;
            double judged = judged_distance(opt->rule, scores[s].ncd, nearest, near_count);
            int flag = has_threshold && chunk_flagged(judged, threshold, ben != NULL, bncd, opt->norm_margin);
            if (!skip && has_threshold && !flag && judged <= threshold)
                out->vetoed++;
            if (!skip)
                out->flagged |= flag;
            const ref_chunk *bm = ben != NULL ? &view->ben_refs->refs[ben[s].ref] : NULL;
            out->rows[s] = (report_view_chunk){
                .file = file,
                .start = c->offset,
                .length = c->length,
                .ncd = scores[s].ncd,
                .match_file = relative_to(refs->files.items[m->file].path, opt->ref_dir),
                .benign_ncd = bncd,
                .has_benign = ben != NULL,
                .benign_match = bm ? relative_to(view->ben_refs->files.items[bm->file].path, opt->benign_dir) : NULL,
                .threshold = threshold,
                .has_threshold = has_threshold,
                .flagged = flag,
                .ignored = skip,
                .near = nearest,
                .near_count = near_count < opt->near_k ? near_count : opt->near_k,
                .rule_ncd = judged,
                .has_rule = opt->calibration_file != NULL,
            };
            if (skip) {
                out->ignored++;
            } else if (scores[s].ncd < out->best) {
                out->best = scores[s].ncd;
                best_at = s;
            }
        }
    }
    if (best_at == SIZE_MAX)
        return;
    const ref_chunk *m = &refs->refs[scores[best_at].ref];
    out->match_file = relative_to(refs->files.items[m->file].path, opt->ref_dir);
    out->match_package = refs->package_names[refs->file_package[m->file]];
    out->match_start = m->chunk->offset;
    out->match_ncd = scores[best_at].ncd;
}

/*
 * Builds the report of a scored package and writes it to
 * opt->out_dir/<package folder>.json, to opt->out_file, to stdout, or with
 * opt->jobs as a line of its own to stdout.
 * scored holds the batch's results per view; the package's chunks in view v
 * start at job->first[v] there. A chunk is judged by the distance
 * opt->rule makes of its nearest groups (see judged_distance()); scores in
 * the report stay the distance to the closest reference. With benign
 * references a JavaScript or token-view chunk only counts as flagged when it
 * is closer to malware than to benign code by the margin (see
 * chunk_flagged()); install scripts are judged on their malware distance
 * alone. JavaScript chunks shorter than opt->min_js_bytes are marked ignored
 * and left out of the package score; when a package has no other chunk, its
 * largest JavaScript chunk sets the score and the report is marked
 * low_confidence. Token-view chunks are judged by judge_view(). The package is
 * flagged when any view flags it, while the score, its view and the veto
 * count come from the raw and normalised views only. With opt->primitives the
 * primitive rule can flag the package too; with opt->script_rule alone it reads
 * only the install scripts, and so do the primitive fields of the report. With
 * opt->counts it is also flagged when job->habit scores above that model's
 * threshold; the benign references have no say in that. The code shapes of
 * job->habit only explain that verdict. With opt->trace the commands that
 * job->trace found count as install scripts, what it followed is listed, and
 * with STARTED_RULE_VOTES the package is also flagged when the primitive rule
 * flags a JavaScript file that a command starts. With opt->script_counts the
 * package is flagged when job->commands scores above that model's threshold,
 * and what the primitive rule says about install scripts is reported as ever
 * but does not flag it. With opt->word_points the package is flagged when the
 * points of the words in job->words add up to more than their threshold, and
 * the words are listed; the benign references have no say in that either.
 * Progress goes to stderr.
 * Returns 0 on success, -1 on failure.
 */
static int write_package(const scan_view *views, const options *opt, const package_job *job,
                         const view_scores *scored)
{
    int status = -1;
    int has_rule = opt->calibration_file != NULL;
    int has_ast = views[VIEW_AST].refs != NULL;
    const reference_set *refs = views[VIEW_RAW].refs;
    const reference_set *ben_refs = views[VIEW_RAW].ben_refs;
    const file_list *targets = &job->targets[VIEW_RAW];
    const chunk_score *scores = scored[VIEW_RAW].scores + job->first[VIEW_RAW];
    const chunk_score *ben = ben_refs != NULL ? scored[VIEW_RAW].ben_scores + job->first[VIEW_RAW] : NULL;
    near_lists near = near_from(scored[VIEW_RAW].near, job->first[VIEW_RAW]);
    view_report token[VIEWS] = {0};
    size_t count = job->count[VIEW_RAW];
    const char *pkg = job->path;
    char *out_path = NULL;
    char *shape_texts[COUNT_MODEL_SHAPES] = {NULL};
    report_shape shapes[COUNT_MODEL_SHAPES];
    size_t shape_count = 0;
    telling_word *words = NULL;
    size_t word_count = 0;
    double word_score = 0;
    const install_trace *trace = &job->trace;
    report_chunk *rows = malloc((count ? count : 1) * sizeof *rows);
    report_match *matched = malloc((count ? count : 1) * sizeof *matched);
    chunk_score *used = malloc((count ? count : 1) * sizeof *used);
    report_started *started = malloc((trace->count ? trace->count : 1) * sizeof *started);
    char *started_hits = malloc((trace->count ? trace->count : 1) * HITS_ROOM);
    if (rows == NULL || matched == NULL || used == NULL || started == NULL || started_hits == NULL)
        goto done;
    for (size_t i = 0; i < trace->count; i++) {
        const trace_item *item = &trace->items[i];
        char *hits = started_hits + i * HITS_ROOM;
        primitives_hits_string(item->hits, hits, HITS_ROOM);
        started[i] = (report_started){
            .name = item->name,
            .kind = trace_kind_name(item->kind),
            .from = item->from != SIZE_MAX ? trace->items[item->from].name : NULL,
            .reason = item->reason,
            .hits = item->kind == TRACE_JS ? hits : NULL,
            .flagged = item->is_flagged,
        };
    }
    for (size_t v = VIEW_NORM; v < VIEWS; v++) {
        token[v].best = DBL_MAX;
        if (views[v].refs == NULL)
            continue;
        token[v].count = job->count[v];
        token[v].rows = malloc((token[v].count ? token[v].count : 1) * sizeof *token[v].rows);
        if (token[v].rows == NULL)
            goto done;
    }
    if (opt->out_dir != NULL) {
        size_t blen;
        const char *base = last_component(pkg, &blen);
        blen -= job->ending;
        size_t len = strlen(opt->out_dir) + blen + 7;
        out_path = malloc(len);
        if (out_path == NULL)
            goto done;
        snprintf(out_path, len, "%s/%.*s.json", opt->out_dir, (int)blen, base);
    }

    double best_raw = DBL_MAX;
    primitive_hits js_hits = {0};
    primitive_hits script_hits = {0};
    primitive_hits all_hits = {0};
    char primitive_hits_text[HITS_ROOM] = "";
    unsigned primitive_score = 0;
    int js_keywords = 0;
    int script_keywords = 0;
    int has_primitive = opt->primitives || opt->script_rule;
    if (has_primitive) {
        js_hits = package_primitive_hits(targets, opt->primitives, &script_hits);
        if (trace->commands_len > trace->own_len)
            script_hits = primitives_union(script_hits, primitives_scan(trace->commands + trace->own_len,
                                                                        trace->commands_len - trace->own_len));
        all_hits = primitives_union(js_hits, script_hits);
        primitive_score = primitives_score(all_hits);
        script_keywords = primitives_flagged(script_hits, 1);
        js_keywords = primitives_flagged(js_hits, 0);
        primitives_hits_string(all_hits, primitive_hits_text, sizeof primitive_hits_text);
    }
    size_t ignored = 0;
    size_t vetoed = 0;
    size_t fallback = SIZE_MAX;
    size_t fallback_len = 0;
    size_t s = 0;
    int has_threshold = opt->threshold >= 0.0;
    for (size_t i = 0; i < targets->count; i++) {
        const loaded_file *target = &targets->items[i];
        const char *file = relative_to(target->path, pkg);
        const char *kind = kind_report_name(target->kind);
        for (size_t j = 0; j < target->chunks.count; j++, s++) {
            const file_chunk *c = &target->chunks.chunks[j];
            const ref_chunk *m = &refs->refs[scores[s].ref];
            int skip = target->kind == FILE_JS && c->length < opt->min_js_bytes;
            double limit = target->kind == FILE_INSTALL_SCRIPT ? opt->script_threshold : opt->threshold;
            int judged_benign = ben != NULL && target->kind != FILE_INSTALL_SCRIPT;
            double bncd = ben != NULL ? ben[s].ncd : DBL_MAX;
            const report_near *nearest = near.k > 0 ? near.entries + s * near.k : NULL;
            size_t near_count = near.k > 0 ? near.counts[s] : 0;
            double judged = judged_distance(opt->rule, scores[s].ncd, nearest, near_count);
            int flag = has_threshold && chunk_flagged(judged, limit, judged_benign, bncd, opt->margin);
            if (!skip && has_threshold && !flag && judged <= limit)
                vetoed++;
            const ref_chunk *bm = ben != NULL ? &ben_refs->refs[ben[s].ref] : NULL;
            rows[s] = (report_chunk){
                .file = file,
                .kind = kind,
                .start = c->offset,
                .ncd = scores[s].ncd,
                .threshold = limit,
                .has_threshold = has_threshold,
                .flagged = flag,
                .match_file = relative_to(refs->files.items[m->file].path, opt->ref_dir),
                .match_package = refs->package_names[refs->file_package[m->file]],
                .match_start = m->chunk->offset,
                .text = c->data,
                .text_len = c->length,
                .ignored = skip,
                .benign_ncd = bncd,
                .has_benign = ben != NULL,
                .benign_match = bm ? relative_to(ben_refs->files.items[bm->file].path, opt->benign_dir) : NULL,
                .near = nearest,
                .near_count = near_count < opt->near_k ? near_count : opt->near_k,
                .rule_ncd = judged,
                .has_rule = has_rule,
            };
            if (skip) {
                ignored++;
                if (c->length > fallback_len) {
                    fallback_len = c->length;
                    fallback = s;
                }
            } else if (scores[s].ncd < best_raw) {
                best_raw = scores[s].ncd;
            }
            if (!opt->jobs)
                fprintf(stderr, "packguard:   %s @%zu: ncd %.4f\n", file, c->offset, scores[s].ncd);
        }
    }

    int low_confidence = 0;
    if (best_raw == DBL_MAX && fallback != SIZE_MAX) {
        best_raw = scores[fallback].ncd;
        rows[fallback].ignored = 0;
        ignored--;
        low_confidence = 1;
    }

    if (views[VIEW_NORM].refs != NULL)
        judge_view(opt, &views[VIEW_NORM], &scored[VIEW_NORM], job->first[VIEW_NORM], &job->targets[VIEW_NORM], pkg,
                   opt->norm_threshold, &token[VIEW_NORM]);
    if (has_ast)
        judge_view(opt, &views[VIEW_AST], &scored[VIEW_AST], job->first[VIEW_AST], &job->targets[VIEW_AST], pkg,
                   opt->ast_threshold, &token[VIEW_AST]);
    const view_report *norm = &token[VIEW_NORM];
    const view_report *ast = &token[VIEW_AST];
    double best_norm = norm->best;
    vetoed += norm->vetoed;
    if (best_norm < best_raw)
        low_confidence = 0;

    double best = best_raw < best_norm ? best_raw : best_norm;
    int has_score = count > 0 && best != DBL_MAX;
    const char *score_view = NULL;
    if (best_norm < best_raw)
        score_view = "normalized";
    else if (best_raw < DBL_MAX)
        score_view = "raw";
    int flagged = 0;
    for (size_t i = 0; i < count; i++)
        if (!rows[i].ignored && rows[i].flagged)
            flagged = 1;
    if (norm->flagged || ast->flagged)
        flagged = 1;
    double script_limit = opt->script_counts != NULL ? count_model_limit(opt->script_counts, job->commands.total) : 0.0;
    int script_flagged = opt->script_counts != NULL && job->commands.score > script_limit;
    if (js_keywords || (opt->script_counts != NULL ? script_flagged : script_keywords)
        || (STARTED_RULE_VOTES && trace->is_flagged))
        flagged = 1;
    double count_limit = opt->counts != NULL ? count_model_limit(opt->counts, job->habit.total) : 0.0;
    int count_flagged = opt->counts != NULL && job->habit.score > count_limit;
    if (count_flagged)
        flagged = 1;
    for (; count_flagged && shape_count < job->habit.shape_count; shape_count++) {
        const count_shape *shape = &job->habit.shapes[shape_count];
        shape_texts[shape_count] = count_model_shape_text(opt->counts, shape);
        if (shape_texts[shape_count] == NULL)
            goto done;
        shapes[shape_count] = (report_shape){shape_texts[shape_count], shape->bits, shape->times};
    }
    if (job->words != NULL) {
        words = malloc((opt->points->count + 1) * sizeof *words);
        if (words == NULL)
            goto done;
        word_count = word_points_list(opt->points, job->words, words);
        word_score = word_points_sum(opt->points, job->words);
    }
    double word_limit = model_points_limit(&opt->model, job->habit.total);
    int word_flagged = word_count > 0 && word_score > word_limit;
    if (word_flagged)
        flagged = 1;

    char name[512], version[512];
    package_id(pkg, job->ending, name, version, sizeof name);
    size_t used_count = 0;
    for (size_t i = 0; i < count; i++)
        if (!rows[i].ignored)
            used[used_count++] = scores[i];
    size_t matched_count = matched_packages(refs, used, used_count, matched);
    package_report report = {
        .package = name,
        .version = version,
        .score = best,
        .has_score = has_score,
        .score_raw = best_raw,
        .has_score_raw = opt->normalised && best_raw != DBL_MAX,
        .score_normalized = best_norm,
        .has_score_normalized = views[VIEW_NORM].refs != NULL && best_norm != DBL_MAX,
        .score_view = opt->normalised ? score_view : NULL,
        .normalized_match_file = norm->match_file,
        .normalized_match_package = norm->match_package,
        .normalized_match_start = norm->match_start,
        .normalized_match_ncd = norm->match_ncd,
        .ignored_small_chunks = ignored,
        .ignored_small_norm_chunks = norm->ignored,
        .low_confidence = low_confidence,
        .threshold = opt->threshold,
        .has_threshold = opt->threshold >= 0.0,
        .flagged = flagged,
        .rule = has_rule ? opt->rule->name : NULL,
        .clean_mode = opt->clean != CLEAN_OFF ? clean_names[opt->clean] : NULL,
        .clean_changed = targets->changed,
        .clean_solved = targets->solved,
        .clean_unsolved = targets->unsolved,
        .fixed_names = opt->fixed_names
                       && (opt->normalised || (opt->counts != NULL && count_model_has_fixed_names(opt->counts))),
        .primitive_score = primitive_score,
        .has_primitive = has_primitive,
        .primitive_flagged = js_keywords || script_keywords,
        .primitive_hits = has_primitive ? primitive_hits_text : NULL,
        .has_count = opt->counts != NULL,
        .count_score = job->habit.score,
        .count_threshold = count_limit,
        .count_flagged = count_flagged,
        .count_file = job->habit_file,
        .count_first = job->habit.first,
        .count_tokens = job->habit.tokens,
        .count_grammar = opt->counts != NULL && count_model_has_grammar(opt->counts),
        .count_shapes = shapes,
        .count_shape_count = shape_count,
        .has_word_points = opt->word_points,
        .has_words = job->has_javascript,
        .word_score = word_score,
        .word_threshold = word_limit,
        .word_flagged = word_flagged,
        .words = words,
        .word_count = word_count,
        .has_script_model = opt->script_counts != NULL,
        .script_score = job->commands.score,
        .script_threshold = script_limit,
        .script_flagged = script_flagged,
        .script_keywords = script_keywords,
        .script_text = job->commands.tokens > 0 ? trace->commands + job->commands_at : NULL,
        .script_text_len = job->commands.tokens,
        .has_trace = opt->trace,
        .trace_flagged = trace->is_flagged,
        .trace_votes = STARTED_RULE_VOTES,
        .started = started,
        .started_count = trace->count,
        .has_benign = ben != NULL,
        .benign_vetoed = vetoed,
        .seconds = job->seconds,
        .has_seconds = 1,
        .matched = matched,
        .matched_count = matched_count,
        .chunks = rows,
        .count = count,
        .norm_chunks = norm->rows,
        .norm_count = norm->count,
        .has_ast = has_ast,
        .score_ast = ast->best,
        .has_score_ast = has_ast && ast->best != DBL_MAX,
        .ast_threshold = opt->ast_threshold,
        .ast_flagged = ast->flagged,
        .ast_match_file = ast->match_file,
        .ast_match_package = ast->match_package,
        .ast_match_start = ast->match_start,
        .ast_match_ncd = ast->match_ncd,
        .ignored_small_ast_chunks = ast->ignored,
        .ast_chunks = ast->rows,
        .ast_count = ast->count,
    };
    const char *dest = out_path ? out_path : opt->out_file;
    if (opt->jobs) {
        if (job_report(pkg, &report) != 0) {
            fprintf(stderr, "packguard: writing the report failed\n");
            goto done;
        }
    } else if (dest != NULL) {
        if (write_report_file(dest, &report) != 0) {
            fprintf(stderr, "packguard: %s: %s\n", dest, strerror(errno));
            goto done;
        }
    } else if (write_report(stdout, &report) != 0 || fflush(stdout) != 0) {
        fprintf(stderr, "packguard: writing the report failed\n");
        goto done;
    }
    if (has_score && opt->normalised)
        fprintf(stderr, "packguard: %s: %zu files, %zu chunks, score %.4f%s, raw %.4f, normalised %.4f, %.1f s\n",
                pkg, targets->count, count, best, low_confidence ? " (low confidence)" : "",
                best_raw, best_norm, job->seconds);
    else if (has_score)
        fprintf(stderr, "packguard: %s: %zu files, %zu chunks, score %.4f%s, raw %.4f, %.1f s\n",
                pkg, targets->count, count, best, low_confidence ? " (low confidence)" : "",
                best_raw, job->seconds);
    else
        fprintf(stderr, "packguard: %s: no JavaScript or install scripts, score null, %.1f s\n", pkg,
                job->seconds);
    if (has_primitive)
        fprintf(stderr, "packguard: %s: primitive score %u%s%s%s\n", pkg, primitive_score,
                js_keywords || (script_keywords && opt->script_counts == NULL) ? " (flagged)" : "",
                primitive_hits_text[0] != '\0' ? ", hits " : "", primitive_hits_text);
    if (job->habit_file != NULL)
        fprintf(stderr, "packguard: %s: count model %.4f%s in %s\n", pkg, job->habit.score,
                count_flagged ? " (flagged)" : "", job->habit_file);
    if (opt->word_points && job->has_javascript)
        fprintf(stderr, "packguard: %s: %zu telling words, %.4f points%s\n", pkg, word_count, word_score,
                word_flagged ? " (flagged)" : "");
    if (opt->script_counts != NULL && job->commands.tokens > 0)
        fprintf(stderr, "packguard: %s: count model of install scripts %.4f%s\n", pkg, job->commands.score,
                script_flagged ? " (flagged)" : "");
    if (trace->count > 0)
        fprintf(stderr, "packguard: %s: install scripts lead to %zu files and scripts%s\n", pkg, trace->count,
                trace->is_flagged ? ", at least one with keywords of malware" : "");
    status = 0;

done:
    for (size_t v = VIEW_NORM; v < VIEWS; v++)
        free(token[v].rows);
    for (size_t i = 0; i < COUNT_MODEL_SHAPES; i++)
        free(shape_texts[i]);
    free(words);
    free(started_hits);
    free(started);
    free(used);
    free(out_path);
    free(matched);
    free(rows);
    return status;
}

/*
 * Scores chunks[0..count) against set into out, timing each in seconds, and
 * prints what failed. Returns 0 on success, -1 on failure.
 */
static int score_against(reference_set *set, const file_chunk **chunks, size_t count, chunk_score *out,
                      double *seconds, const char *what)
{
    if (count == 0)
        return 0;
    if (score_chunks(set, chunks, count, out, NULL, seconds) != 0) {
        fprintf(stderr, "packguard: scoring the %s failed\n", what);
        return -1;
    }
    return 0;
}

/*
 * Allocates near for count chunks of a view scored against set, with room
 * for as many groups per chunk as -k and the decision rule need (none when
 * neither reads more than the closest reference).
 * Returns 0 on success, -1 if memory runs out.
 */
static int init_near(near_lists *near, const reference_set *set, const options *opt, size_t count)
{
    size_t k = opt->rule->k > 1 && opt->rule->k > opt->near_k ? opt->rule->k : opt->near_k;
    near->k = k < set->group_count ? k : set->group_count;
    if (near->k == 0)
        return 0;
    near->entries = malloc((count ? count : 1) * near->k * sizeof *near->entries);
    near->counts = malloc((count ? count : 1) * sizeof *near->counts);
    return near->entries == NULL || near->counts == NULL ? -1 : 0;
}

/* Frees what init_near() allocated. */
static void free_near(near_lists *near)
{
    free(near->entries);
    free(near->counts);
}

/*
 * Scores chunks[0..count) against the malware references set into out,
 * timing each in seconds, and fills near when it has room for groups. Then
 * the chunks are scored BATCH_CHUNKS at a time, which bounds the per-group
 * results held at once. Returns 0 on success, -1 on failure.
 */
static int score_malware(reference_set *set, const file_chunk **chunks, size_t count, chunk_score *out,
                         double *seconds, near_lists near, const char *what)
{
    if (near.k == 0)
        return score_against(set, chunks, count, out, seconds, what);
    double *rows = malloc(BATCH_CHUNKS * set->group_count * sizeof *rows);
    int rc = rows == NULL ? -1 : 0;
    for (size_t at = 0; at < count && rc == 0; at += BATCH_CHUNKS) {
        size_t m = count - at < BATCH_CHUNKS ? count - at : BATCH_CHUNKS;
        rc = score_chunks(set, chunks + at, m, out + at, rows, seconds + at);
        for (size_t i = 0; i < m && rc == 0; i++)
            near.counts[at + i] = closest_groups(rows + i * set->group_count, set->group_names, set->group_count,
                                                 near.k, near.entries + (at + i) * near.k);
    }
    free(rows);
    if (rc != 0)
        fprintf(stderr, "packguard: scoring the %s failed\n", what);
    return rc;
}

/*
 * Allocates out for the out->total chunks of one view of a batch, with room
 * for benign scores when the view has benign references.
 * Returns 0 on success, -1 if memory runs out.
 */
static int init_scores(view_scores *out, const scan_view *view, const options *opt)
{
    size_t n = out->total ? out->total : 1;
    out->chunks = malloc(n * sizeof *out->chunks);
    out->scores = malloc(n * sizeof *out->scores);
    out->seconds = calloc(n, sizeof *out->seconds);
    if (out->chunks == NULL || out->scores == NULL || out->seconds == NULL)
        return -1;
    if (view->ben_refs != NULL) {
        out->ben_scores = malloc(n * sizeof *out->ben_scores);
        out->ben_seconds = calloc(n, sizeof *out->ben_seconds);
        if (out->ben_scores == NULL || out->ben_seconds == NULL)
            return -1;
    }
    return init_near(&out->near, view->refs, opt, out->total);
}

/* Frees what init_scores() allocated. */
static void free_scores(view_scores *s)
{
    free_near(&s->near);
    free(s->ben_seconds);
    free(s->ben_scores);
    free(s->seconds);
    free(s->scores);
    free(s->chunks);
}

/*
 * Scores the commands in job->trace with model, those of the install scripts
 * themselves and those found behind them each on their own, and stores the
 * best window in job->commands and where its text starts in job->commands_at.
 * Returns 0 on success, -1 (with a message) when memory runs out.
 */
static int score_commands(package_job *job, const count_model *model)
{
    const install_trace *trace = &job->trace;
    const size_t starts[] = {0, trace->own_len}, ends[] = {trace->own_len, trace->commands_len};
    for (size_t i = 0; i < 2; i++) {
        int better = count_model_score(model, trace->commands + starts[i], ends[i] - starts[i], &job->commands);
        if (better < 0) {
            complain("out of memory");
            return -1;
        }
        if (better)
            job->commands_at = starts[i] + job->commands.first;
    }
    return 0;
}

/*
 * Finds the telling words of one file in its syntax tree with fixed names,
 * stream[0..len), and marks those of points in job->words. Then turns the
 * stream into what model reads, unless that is NULL: names hidden when it was
 * counted without them, and repeats dropped. Returns the new length.
 */
static size_t read_words(package_job *job, unsigned char *stream, size_t len, const word_points_data *points,
                         const count_model *model)
{
    word_points_find(points, stream, len, job->words);
    if (model == NULL)
        return len;
    int fixed_names = count_model_has_fixed_names(model);
    return collapse_repeats_ex(stream, fixed_names ? len : hide_fixed_names(stream, len), fixed_names);
}

/*
 * Scores every JavaScript file of job->path, read from files when it is an
 * npm package file, and every file in job->trace.started with opt->counts,
 * unless that is NULL, and stores the best window of the
 * package in job->habit and its file in job->habit_file, which stays NULL
 * when there is no JavaScript. The files are read as the model's references
 * were, as whole syntax trees with payloads decoded in place and repeats
 * dropped. With opt->word_points the same reading also fills job->words, one
 * mark per word of opt->points, from before repeats are dropped. raw holds
 * the options of the raw view: files are cleaned as it
 * asks, and when they are, the payloads it finds are scored as files too,
 * because only cleaning brings some of them to light.
 * Returns 0 on success, -1 (with a message) on failure.
 */
static int score_javascript(package_job *job, const archive *files, const options *opt, const view_options *raw)
{
    const count_model *model = opt->counts;
    const view_options view = {.normalise = 2, .decode = raw->clean != CLEAN_OFF && raw->decode == 2 ? 2 : 1,
                               .collapse = !opt->word_points, .clean = raw->clean,
                               .fixed_names = opt->word_points || count_model_has_fixed_names(model)};
    file_list list = {0};
    const char *path = NULL;
    if (opt->word_points && (job->words = calloc(opt->points->count + 1, 1)) == NULL) {
        complain("out of memory");
        return -1;
    }
    int rc = job->ending > 0 ? collect_archive(&list, files, job->path, &view)
                             : collect_files_ex(&list, job->path, &view);
    if (rc == 0)
        rc = collect_started(&list, &job->trace.started, job->path, &view);
    for (size_t i = 0; i < list.count && rc == 0; i++) {
        const loaded_file *file = &list.items[i];
        size_t len = file->chunks.file_size;
        job->has_javascript |= len > 0;
        if (opt->word_points && len > 0)
            len = read_words(job, file->chunks.buffer, len, opt->points, model);
        int better = model != NULL ? count_model_score(model, file->chunks.buffer, len, &job->habit) : 0;
        if (better < 0) {
            complain("out of memory");
            rc = -1;
        } else if (better) {
            path = relative_to(file->path, job->path);
        }
    }
    if (rc == 0 && path != NULL) {
        size_t len = strlen(path) + 1;
        job->habit_file = malloc(len);
        if (job->habit_file != NULL) {
            memcpy(job->habit_file, path, len);
        } else {
            complain("out of memory");
            rc = -1;
        }
    }
    free_files(&list);
    return rc;
}

/*
 * Reads job->path, a folder, a file or an npm package file, in every view
 * that is in use, with opt->trace also what its install scripts start, scores
 * its JavaScript with opt->counts and its install commands with
 * opt->script_counts unless that is NULL, finds its telling words with
 * opt->word_points, and counts in job->bundled the
 * files of packages bundled inside a package file, which are not read. On
 * failure job->problem receives a copy of the message.
 * Returns 0 on success, -1 on failure; the files read so far stay in job.
 */
static int load_package(package_job *job, const scan_view *views, const options *opt)
{
    archive files = {0};
    name_list names = {0};
    int rc = 0;
    forget_complaint();
    job->ending = path_type(job->path) == PATH_FILE ? package_file_ending(job->path) : 0;
    if (job->ending > 0)
        rc = open_package_file(&files, job->path, opt->trace ? &names : NULL, &job->bundled);
    for (size_t v = 0; v < VIEWS && rc == 0; v++) {
        if (views[v].refs == NULL)
            continue;
        rc = job->ending > 0 ? collect_archive(&job->targets[v], &files, job->path, &views[v].options)
                             : collect_files_ex(&job->targets[v], job->path, &views[v].options);
        if (rc == 0 && v == VIEW_RAW && (opt->trace || opt->script_counts != NULL))
            rc = follow_scripts(&job->trace, &job->targets[VIEW_RAW], job->path, job->ending > 0 ? &files : NULL, &names,
                                opt->trace);
        if (rc == 0)
            rc = collect_started(&job->targets[v], &job->trace.started, job->path, &views[v].options);
        for (size_t i = 0; i < job->targets[v].count; i++)
            job->count[v] += job->targets[v].items[i].chunks.count;
    }
    job->habit.score = -INFINITY;
    job->commands.score = -INFINITY;
    if (rc == 0 && opt->script_counts != NULL)
        rc = score_commands(job, opt->script_counts);
    if (rc == 0 && (opt->counts != NULL || opt->word_points))
        rc = score_javascript(job, &files, opt, &views[VIEW_RAW].options);
    archive_free(&files);
    free_name_list(&names);
    if (rc != 0) {
        const char *text = last_complaint();
        size_t len = strlen(text) + 1;
        job->problem = len > 1 ? malloc(len) : NULL;
        if (job->problem != NULL)
            memcpy(job->problem, text, len);
    }
    return rc;
}

/*
 * Scans packages[0..n) as one batch: loads every package, scores all their
 * chunks together with score_chunks() (so with enough chunks each thread
 * takes whole chunks and no thread waits on another), then writes each
 * package's report in order. A package's seconds are its load time plus the
 * scoring time of its chunks in every view in use. With opt->jobs a package
 * that fails gets a line on stdout that says why.
 * Returns the number of packages that failed.
 */
static int scan_batch(const scan_view *views, const options *opt, char **packages, size_t n)
{
    static const char *const what[VIEWS] = {"malware references", "normalised view", "AST view"};
    static const char *const ben_what[VIEWS] = {"benign references", "normalised benign references",
                                                "AST benign references"};
    int failures = 0;
    package_job *jobs = calloc(n, sizeof *jobs);
    view_scores scored[VIEWS] = {0};
    int ok = 0;
    if (jobs == NULL)
        goto report;

    for (size_t j = 0; j < n; j++) {
        double t0 = now_seconds();
        jobs[j].path = packages[j];
        jobs[j].loaded = load_package(&jobs[j], views, opt) == 0;
        for (size_t v = 0; jobs[j].loaded && v < VIEWS; v++) {
            jobs[j].first[v] = scored[v].total;
            scored[v].total += jobs[j].count[v];
        }
        jobs[j].seconds = now_seconds() - t0;
    }

    for (size_t v = 0; v < VIEWS; v++)
        if (views[v].refs != NULL && init_scores(&scored[v], &views[v], opt) != 0)
            goto report;

    for (size_t v = 0; v < VIEWS; v++) {
        size_t s = 0;
        for (size_t j = 0; views[v].refs != NULL && j < n; j++)
            for (size_t i = 0; jobs[j].loaded && i < jobs[j].targets[v].count; i++)
                for (size_t c = 0; c < jobs[j].targets[v].items[i].chunks.count; c++)
                    scored[v].chunks[s++] = &jobs[j].targets[v].items[i].chunks.chunks[c];
    }

    ok = 1;
    for (size_t v = 0; ok && v < VIEWS; v++)
        if (views[v].refs != NULL)
            ok = score_malware(views[v].refs, scored[v].chunks, scored[v].total, scored[v].scores,
                               scored[v].seconds, scored[v].near, what[v]) == 0;
    for (size_t v = 0; ok && v < VIEWS; v++)
        if (views[v].ben_refs != NULL)
            ok = score_against(views[v].ben_refs, scored[v].chunks, scored[v].total, scored[v].ben_scores,
                               scored[v].ben_seconds, ben_what[v]) == 0;

report:
    for (size_t j = 0; j < n; j++) {
        if (jobs == NULL || !jobs[j].loaded || !ok) {
            const char *problem = jobs != NULL ? jobs[j].problem : NULL;
            fprintf(stderr, "packguard: %s: scan failed\n", packages[j]);
            if (opt->jobs)
                job_failed(packages[j], problem != NULL ? problem : "the scan ran out of memory");
            failures++;
            continue;
        }
        for (size_t v = 0; v < VIEWS; v++)
            for (size_t c = 0; views[v].refs != NULL && c < jobs[j].count[v]; c++) {
                size_t at = jobs[j].first[v] + c;
                jobs[j].seconds += scored[v].seconds[at]
                                   + (views[v].ben_refs != NULL ? scored[v].ben_seconds[at] : 0.0);
            }
        if (jobs[j].bundled > 0) {
            fprintf(stderr, "packguard: warning: %s: %zu files of packages bundled inside it were not judged\n",
                    packages[j], jobs[j].bundled);
            if (opt->jobs)
                job_unscanned(packages[j], jobs[j].bundled);
        }
        if (write_package(views, opt, &jobs[j], scored) != 0) {
            fprintf(stderr, "packguard: %s: scan failed\n", packages[j]);
            if (opt->jobs)
                job_failed(packages[j], "the report could not be made or written");
            failures++;
        }
    }
    for (size_t j = 0; jobs != NULL && j < n; j++) {
        free(jobs[j].problem);
        free(jobs[j].habit_file);
        free(jobs[j].words);
        free_trace(&jobs[j].trace);
        for (size_t v = 0; v < VIEWS; v++)
            free_files(&jobs[j].targets[v]);
    }
    for (size_t v = 0; v < VIEWS; v++)
        free_scores(&scored[v]);
    free(jobs);
    return failures;
}

/* Returns the limits opt judges chunks with. */
static verdict_limits option_limits(const options *opt)
{
    return (verdict_limits){.threshold = opt->threshold, .norm_threshold = opt->norm_threshold,
                            .script_threshold = opt->script_threshold, .margin = opt->margin,
                            .norm_margin = opt->norm_margin, .min_js_bytes = opt->min_js_bytes,
                            .min_norm_bytes = opt->min_norm_bytes};
}

/* Returns how many prefilter candidates opt asks for in the benign references: -q, or -p without it. */
static size_t benign_candidates(const options *opt)
{
    return opt->benign_candidates < 0 ? opt->candidates : (size_t)opt->benign_candidates;
}

/*
 * Runs "packguard calibrate" on argv with the views, prefilter and limits of
 * --mode known. Returns the exit status: 0 on success, 1 on failure, 2 on a
 * usage error.
 */
static int run_calibrate(int argc, char **argv)
{
    calibrate_options cal;
    zip_options zips = {.password = DEFAULT_PASSWORD};
    int rc = parse_calibrate_args(argc, argv, &cal, &zips);
    if (rc != 0) {
        close_zips(&zips);
        usage();
        return rc > 0 ? 0 : 2;
    }
    if (open_zips(&zips) != 0) {
        close_zips(&zips);
        return 1;
    }
    cal.ref_files = zips.malware.count > 0 ? &zips.malware_files : NULL;
    cal.benign_files = zips.benign.count > 0 ? &zips.benign_files : NULL;
    options opt = default_options();
    set_known_mode(&opt);
    opt.clean = cal.clean;
    opt.fixed_names = cal.fixed_names;
    if (cal.benign_dir == NULL)
        fprintf(stderr, "packguard: warning: calibrate without -B cannot measure false alarms, so it keeps R1\n");
    scan_settings settings = {
        .raw_view = raw_view_options(&opt),
        .norm_view = norm_view_options(&opt),
        .ast_view = ast_view_options(&opt),
        .candidates = opt.candidates,
        .benign_candidates = benign_candidates(&opt),
        .drop_boilerplate = opt.drop_boilerplate,
        .limits = option_limits(&opt),
    };
    rc = calibrate(&cal, &settings);
    close_zips(&zips);
    return rc == 0 ? 0 : 1;
}

/*
 * Names the files that opt writes: the one given with -o as it is for one
 * side, otherwise that name with the side before its ending.
 * Returns 0 on success, -1 (with a message) when memory runs out.
 */
static int name_sides(light_options *opt)
{
    const char *base = opt->out_file != NULL ? opt->out_file : LIGHT_OUT;
    size_t len = strlen(base), ending = strlen(MODEL_ENDING);
    size_t stem = len > ending && strcmp(base + len - ending, MODEL_ENDING) == 0 ? len - ending : len;
    for (int side = 0; side < SIDES; side++) {
        if (opt->side != SIDES && opt->out_file != NULL) {
            opt->build.out_files[side] = opt->out_file;
            continue;
        }
        size_t room = stem + strlen(light_sides[side]) + ending + 2;
        opt->made_names[side] = malloc(room);
        if (opt->made_names[side] == NULL) {
            complain("out of memory");
            return -1;
        }
        snprintf(opt->made_names[side], room, "%.*s-%s" MODEL_ENDING, (int)stem, base, light_sides[side]);
        opt->build.out_files[side] = opt->made_names[side];
    }
    return 0;
}

/*
 * Measures the limits for the two files of opt and writes them into the
 * malware file, or a copy of it when -o was given. Returns 0 or -1.
 */
static int run_light_limits(const light_options *opt)
{
    side_file first;
    if (side_file_read(opt->models[0], &first) != 0)
        return -1;
    const char *malware = opt->models[first.side == MALWARE ? 0 : 1];
    side_file_free(&first);
    const light_limits_options limits = {
        .models = {opt->models[0], opt->models[1]},
        .dirs = {opt->build.dirs[MALWARE], opt->build.dirs[HARMLESS]},
        .files = {opt->build.files[MALWARE], opt->build.files[HARMLESS]},
        .out_file = opt->out_file != NULL ? opt->out_file : malware,
        .nthreads = opt->build.nthreads,
        .alarms = opt->build.alarms,
    };
    return measure_light(&limits);
}

/*
 * Runs "packguard light" on argv: counts reference sets and writes a malware
 * file, a harmless file or both (see build_light()), measures the limits of
 * two files, or merges files of one side. Returns the exit status: 0 on
 * success, 1 on failure, 2 on a usage error.
 */
static int run_light(int argc, char **argv)
{
    light_options opt;
    zip_options zips = {.password = DEFAULT_PASSWORD};
    int rc = parse_light_args(argc, argv, &opt, &zips);
    if (rc != 0) {
        close_zips(&zips);
        usage();
        return rc > 0 ? 0 : 2;
    }
    if (open_zips(&zips) != 0) {
        close_zips(&zips);
        return 1;
    }
    opt.build.files[MALWARE] = zips.malware.count > 0 ? &zips.malware_files : NULL;
    opt.build.files[HARMLESS] = zips.benign.count > 0 ? &zips.benign_files : NULL;
    if (opt.merge)
        rc = merge_light(opt.parts, opt.part_count, opt.out_file);
    else if (opt.limits)
        rc = run_light_limits(&opt);
    else if ((rc = name_sides(&opt)) == 0)
        rc = build_light(&opt.build);
    free(opt.made_names[MALWARE]);
    free(opt.made_names[HARMLESS]);
    close_zips(&zips);
    return rc == 0 ? 0 : 1;
}

/*
 * Reads the paths of packages, one per line, from the standard input into opt.
 * Returns 0, or -1 (with a message); free opt->packages and each path in both
 * cases.
 */
static int read_package_list(rule_tool_options *opt)
{
    char **paths = NULL;
    size_t count = 0, cap = 0, n = 0;
    line_reader *reader = line_reader_start(stdin);
    int rc = reader == NULL ? -1 : 0;
    while (rc == 0) {
        if (count + JOB_BATCH > cap) {
            cap = cap ? cap * 2 : 1024;
            char **more = realloc(paths, cap * sizeof *more);
            if (more == NULL) {
                rc = -1;
                break;
            }
            paths = more;
        }
        n = line_reader_take(reader, paths + count, JOB_BATCH);
        count += n;
        if (n == 0)
            break;
    }
    if (line_reader_free(reader) != 0 || rc != 0) {
        complain("out of memory");
        rc = -1;
    }
    opt->packages = paths;
    opt->package_count = count;
    return rc;
}

/*
 * Runs "packguard rules" on argv: shows, checks or sets the rules of a malware
 * file, or tries them on packages (see run_rule_tool()). Returns the exit
 * status: 0 on success, 1 on failure, 2 on a usage error.
 */
static int run_rules(int argc, char **argv)
{
    rule_tool_options opt = {.nthreads = cpu_count()};
    unsigned long long n;
    int i = 2, is_help = 0, is_bad = 0;
    for (; i < argc && argv[i][0] == '-' && argv[i][1] != '\0' && !is_help && !is_bad; i++) {
        const char *a = argv[i];
        if (strcmp(a, "--") == 0) {
            i++;
            break;
        }
        is_help = strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0;
        if (is_help || strcmp(a, "--json") == 0) {
            opt.is_json = 1;
            continue;
        }
        const char *value = i + 1 < argc ? argv[++i] : NULL;
        int is_set = strcmp(a, "--set") == 0;
        if (value != NULL && strcmp(a, "--model") == 0) {
            opt.model = value;
        } else if (value != NULL && (is_set || strcmp(a, "--check") == 0) && opt.rules_file == NULL) {
            opt.rules_file = value;
            opt.is_set = is_set;
        } else if (value != NULL && strcmp(a, "-o") == 0) {
            opt.out_file = value;
        } else if (value != NULL && strcmp(a, "-j") == 0) {
            is_bad = parse_count(a, value, 1, MAX_THREADS, &n) != 0;
            opt.nthreads = is_bad ? 1 : (size_t)n;
        } else {
            fprintf(stderr, "packguard: bad option %s\n", a);
            is_bad = 1;
        }
    }
    int has_packages = i < argc;
    if (!is_help && !is_bad && (opt.is_set ? opt.model == NULL || has_packages || opt.is_json : !opt.model == !opt.rules_file)) {
        fprintf(stderr, "packguard: rules needs either --model or --check, or --model with --set and nothing to show or try\n");
        is_bad = 1;
    }
    if (is_help || is_bad) {
        usage();
        return is_help ? 0 : 2;
    }
    int is_listed = has_packages && strcmp(argv[i], "-") == 0, rc = 0;
    opt.packages = argv + i;
    opt.package_count = (size_t)(argc - i);
    if (is_listed)
        rc = read_package_list(&opt);
    stdout_binary();
    if (rc == 0 && (!is_listed || opt.package_count > 0))
        rc = run_rule_tool(&opt);
    for (size_t k = 0; is_listed && k < opt.package_count; k++)
        free(opt.packages[k]);
    if (is_listed)
        free((void *)opt.packages);
    return rc == 0 ? 0 : 1;
}

/*
 * Prints to stderr one line on what cleaning did to the file at path: whether
 * it changed, whether a tool's output was solved and if not why, and the
 * counts of stats.
 */
static void print_clean_summary(const char *path, const clean_stats *stats)
{
    const char *result = "no tool output found";
    const char *reason = "";
    if (stats->unsolved) {
        result = stats->solved ? "solved in part, unsolved: " : "unsolved: ";
        reason = clean_reason_text(stats->reason);
    } else if (stats->solved) {
        result = "solved";
    } else if (stats->reason != CLEAN_FINE) {
        result = "not cleaned: ";
        reason = clean_reason_text(stats->reason);
    }
    fprintf(stderr, "packguard: %s: %s, %s%s; tables %zu, strings %zu, lookups %zu, joins %zu, calls left %zu\n",
            path, stats->changed ? "changed" : "unchanged", result, reason, stats->tables, stats->strings,
            stats->lookups, stats->joins, stats->calls_left);
}

/*
 * Runs "packguard clean <file>": writes the cleaned code of the file to stdout
 * and one summary line to stderr. Returns the exit status: 0 on success, 1
 * when the file cannot be read, cleaned or written out, 2 on a usage error.
 */
static int run_clean(int argc, char **argv)
{
    int i = 2;
    if (argc > i && (strcmp(argv[i], "-h") == 0 || strcmp(argv[i], "--help") == 0)) {
        usage();
        return 0;
    }
    int ended = argc > i && strcmp(argv[i], "--") == 0;
    i += ended;
    if (argc - i != 1 || (!ended && argv[i][0] == '-' && argv[i][1] != '\0')) {
        usage();
        return 2;
    }
    const char *path = argv[i];
    size_t len = 0;
    unsigned char *raw = read_file(path, &len);
    if (raw == NULL) {
        fprintf(stderr, "packguard: %s: %s\n", path, strerror(errno));
        return 1;
    }
    clean_stats stats = {0};
    size_t cleaned_len = 0;
    unsigned char *cleaned = clean_js(raw, len, &stats, &cleaned_len);
    free(raw);
    if (cleaned == NULL) {
        fprintf(stderr, "packguard: %s: cleaning failed\n", path);
        return 1;
    }
    stdout_binary();
    int failed = fwrite(cleaned, 1, cleaned_len, stdout) != cleaned_len || fflush(stdout) != 0;
    free(cleaned);
    if (failed) {
        fprintf(stderr, "packguard: writing the cleaned code failed\n");
        return 1;
    }
    print_clean_summary(path, &stats);
    return 0;
}

/* Warns when the loaded references or the limits are not the ones opt's calibration file was made with. */
static void check_calibration(const options *opt, const scan_view *views)
{
    reference_print benign = {0};
    verdict_limits limits = option_limits(opt);
    if (views[VIEW_RAW].ben_refs != NULL)
        benign = fingerprint_references(views[VIEW_RAW].ben_refs, opt->benign_dir);
    if (!same_references(opt->calibrated.malware, fingerprint_references(views[VIEW_RAW].refs, opt->ref_dir)))
        warn(opt, "the malware references changed since %s was made; run packguard calibrate again",
             opt->calibration_file);
    if (!same_references(opt->calibrated.benign, benign))
        warn(opt, "the benign references changed since %s was made; run packguard calibrate again",
             opt->calibration_file);
    if (!opt->known_mode)
        warn(opt, "%s was made for --mode known", opt->calibration_file);
    else if (!same_limits(&opt->calibrated, &limits, opt->candidates, benign_candidates(opt)))
        warn(opt, "%s was made with other thresholds, margins, minimum lengths or prefilter sizes than this scan "
             "uses", opt->calibration_file);
    if (opt->calibrated.clean != opt->clean)
        warn(opt, "%s was made with --clean %s, this scan uses --clean %s", opt->calibration_file,
             clean_names[opt->calibrated.clean], clean_names[opt->clean]);
    if (opt->calibrated.fixed_names != opt->fixed_names)
        warn(opt, "%s was made with --fixed-names %d, this scan uses --fixed-names %d", opt->calibration_file,
             opt->calibrated.fixed_names, opt->fixed_names);
    fprintf(stderr, "packguard: judging chunks by rule %s from %s\n", opt->rule->name, opt->calibration_file);
}

/* Returns where the malware references of opt come from. */
static reference_source malware_source(const options *opt)
{
    return (reference_source){opt->ref_dir, opt->zips.malware.count > 0 ? &opt->zips.malware_files : NULL};
}

/* Returns where the benign references of opt come from. */
static reference_source benign_source(const options *opt)
{
    return (reference_source){opt->benign_dir, opt->zips.benign.count > 0 ? &opt->zips.benign_files : NULL};
}

/* With opt->jobs, starts the progress lines of loading one view of one reference set. */
static void announce_loading(const options *opt, const char *set, size_t view)
{
    static const char *const names[VIEWS] = {"raw", "normalised", "ast"};
    if (opt->jobs)
        job_loading(set, names[view]);
}

/*
 * Loads the malware references of a token view, the normalised or the AST
 * one, into set and reports it on stderr. Nothing is dropped as boilerplate
 * and exact hashes are on. Returns 0 on success, -1 on failure; set is left
 * empty on failure.
 */
static int load_token_references(reference_set *set, const options *opt, const view_options *view,
                                 view_kind kind)
{
    double t0 = now_seconds();
    reference_source source = malware_source(opt);
    announce_loading(opt, "malware", kind);
    if (load_references_from(set, &source, opt->nthreads, opt->candidates, 0, view, 1) != 0) {
        fprintf(stderr, "packguard: loading %s references failed\n", kind == VIEW_AST ? "AST" : "normalised");
        return -1;
    }
    fprintf(stderr, "packguard: %s view: %zu reference files, %zu chunks, %zu distinct, "
            "%zu packages, loaded in %.1f s\n", kind == VIEW_AST ? "AST" : "normalised",
            set->files.count, set->total_chunks, set->count, set->package_count, now_seconds() - t0);
    return 0;
}

/*
 * Loads the benign references of every view whose malware references are in
 * views into sets[view], points the views at them and reports them on stderr.
 * Returns 0 on success, -1 on failure; the sets loaded so far stay in views.
 */
static int load_benign(scan_view *views, reference_set *sets, const options *opt)
{
    static const char *const labels[VIEWS] = {"", "normalised ", "AST "};
    double t0 = now_seconds();
    size_t candidates = benign_candidates(opt);
    reference_source source = benign_source(opt);
    for (size_t v = 0; v < VIEWS; v++) {
        if (v == VIEW_AST)
            fprintf(stderr, "packguard: benign references: %zu files, %zu distinct chunks, %zu normalised, "
                    "%zu packages, loaded in %.1f s\n",
                    sets[VIEW_RAW].files.count, sets[VIEW_RAW].count,
                    views[VIEW_NORM].ben_refs != NULL ? sets[VIEW_NORM].count : 0,
                    sets[VIEW_RAW].package_count, now_seconds() - t0);
        if (views[v].refs == NULL)
            continue;
        double t1 = now_seconds();
        announce_loading(opt, "benign", v);
        if (load_references_from(&sets[v], &source, opt->nthreads, candidates, 0, &views[v].options, 1) != 0) {
            fprintf(stderr, "packguard: loading %sbenign references failed\n", labels[v]);
            return -1;
        }
        views[v].ben_refs = &sets[v];
        if (v == VIEW_AST)
            fprintf(stderr, "packguard: benign references, AST view: %zu distinct chunks, loaded in %.1f s\n",
                    sets[v].count, now_seconds() - t1);
    }
    return 0;
}

/*
 * Scans the packages whose paths come in on stdin, one per line, until it
 * ends. The lines that are there when a batch starts, at most JOB_BATCH, are
 * scanned together, so a single one starts at once.
 * Returns the number of packages that failed, or -1 when stdin cannot be
 * read or nobody reads stdout any more.
 */
static int run_jobs(const scan_view *views, const options *opt)
{
    line_reader *reader = line_reader_start(stdin);
    if (reader == NULL) {
        job_fatal("standard input cannot be read");
        return -1;
    }
    char *lines[JOB_BATCH];
    size_t n;
    int failures = 0;
    while ((n = line_reader_take(reader, lines, JOB_BATCH)) > 0) {
        failures += scan_batch(views, opt, lines, n);
        for (size_t i = 0; i < n; i++)
            free(lines[i]);
        if (ferror(stdout))
            return -1;
    }
    if (line_reader_free(reader) != 0) {
        job_fatal("out of memory while reading standard input");
        return -1;
    }
    return failures;
}

/*
 * Returns the path of the model file called name that is shipped next to the
 * program, to be freed. Returns NULL (with a message) when it is not there or
 * the program's folder is unknown.
 */
static char *shipped_model_file(const char *name)
{
    char *path = path_beside_program(name);
    if (path != NULL && path_type(path) == PATH_FILE)
        return path;
    complain("%s is missing: this model file comes with PackGuard and belongs next to the program; another one can be "
             "named with --model", path != NULL ? path : name);
    free(path);
    return NULL;
}

/*
 * Reads the model file and opens the parts that opt asks for: the counts of
 * JavaScript in opt->counts, those of install commands in opt->script_counts
 * and the points in opt->points. Without any of them no file is read. The
 * counts of JavaScript must come from the AST view, the only one that a scan
 * with references scores with them.
 * Returns 0 on success, -1 (with a message) when the file is missing, damaged
 * or lacks a part; a scan never goes on with fewer checks than asked for.
 */
static int load_models(options *opt)
{
    if (!opt->count_model && !opt->script_model && !opt->word_points)
        return 0;
    char *shipped = opt->model_count > 0 ? NULL : shipped_model_file(MODEL_NAME);
    const char *path = opt->model_count > 0 ? opt->models[0] : shipped;
    int rc = path == NULL ? -1 : model_file_read(path, &opt->model);
    const model_file *m = &opt->model;
    int is_ast = m->view.normalise == 2;
    const count_model_data *code = opt->grammar ? m->grammar : opt->fixed_names ? m->code : m->hidden;
    if (rc == 0 && ((opt->count_model && (code == NULL || !is_ast || (code == m->code && !m->view.fixed_names)))
                    || (opt->script_model && m->commands == NULL) || (opt->word_points && (m->points == NULL || !is_ast)))) {
        complain("%s: this model file has no part for %s", path,
                 opt->count_model && (code == NULL || !is_ast || (code == m->code && !m->view.fixed_names))
                     ? "the JavaScript count model with these options (--fixed-names, --grammar)"
                 : opt->script_model && m->commands == NULL ? "install commands (--script-model)"
                                                            : "telling words (--word-points)");
        rc = -1;
    }
    if (rc == 0 && ((opt->count_model && (opt->counts = count_model_open(code)) == NULL)
                    || (opt->script_model && (opt->script_counts = count_model_open(m->commands)) == NULL))) {
        complain("%s: the counts in this model file make no sense, or memory ran out", path);
        rc = -1;
    }
    if (rc == 0 && opt->word_points)
        opt->points = m->points;
    free(shipped);
    return rc;
}

/* Scans in light mode with the model files opt names, or else with the two shipped ones. Returns the exit status. */
static int run_light_scan(const options *opt)
{
    char *shipped[LIGHT_MODELS] = {NULL};
    const char *paths[LIGHT_MODELS] = {opt->models[0], opt->models[1]};
    size_t count = opt->model_count;
    int failures = 0;
    for (size_t i = 0; opt->model_count == 0 && i < LIGHT_MODELS && failures == 0; i++) {
        paths[i] = shipped[i] = shipped_model_file(light_names[i]);
        failures = paths[i] == NULL ? -1 : 0;
        count = i + 1;
    }
    const light_scan light = {.model_paths = paths, .model_count = count, .alarms = opt->alarms, .packages = opt->packages,
                              .package_count = opt->package_count, .out_file = opt->out_file, .out_dir = opt->out_dir,
                              .jobs = opt->jobs, .all_code = opt->all_code, .nthreads = opt->nthreads};
    if (failures == 0)
        failures = scan_light(&light);
    else if (opt->jobs)
        job_fatal(last_complaint());
    for (size_t i = 0; i < LIGHT_MODELS; i++)
        free(shipped[i]);
    return failures != 0;
}

/*
 * Stage 1 of PackGuard. Loads the known-malware references once, caching
 * C(x) for each distinct chunk on a pool of threads that stays up for the
 * whole run, then scans the packages BATCH_PACKAGES at a time: every chunk
 * is scored by its lowest NCD to any reference and the package score is the
 * lowest chunk score. Reports are written by write_report() in the order the
 * packages were given; with --jobs the packages come from run_jobs() instead.
 * A package that fails is skipped and the exit status
 * is 1; a usage error exits with 2. "calibrate" as the first argument runs
 * run_calibrate() instead, "light" runs run_light(), "rules" runs run_rules(),
 * "clean" runs run_clean(), and "scan" is accepted and skipped. With --mode light no references are
 * loaded and scan_light() does the work. Stage 2 (the
 * AI filter) is not wired in yet.
 */
int main(int argc, char **argv)
{
    keyed_hash_start();
    if (argc > 1 && strcmp(argv[1], "calibrate") == 0)
        return run_calibrate(argc, argv);
    if (argc > 1 && strcmp(argv[1], "light") == 0)
        return run_light(argc, argv);
    if (argc > 1 && strcmp(argv[1], "rules") == 0)
        return run_rules(argc, argv);
    if (argc > 1 && strcmp(argv[1], "clean") == 0)
        return run_clean(argc, argv);
    if (argc > 1 && strcmp(argv[1], "scan") == 0) {
        argv++;
        argc--;
    }
    options opt;
    int rc = parse_args(argc, argv, &opt);
    if (rc != 0) {
        close_zips(&opt.zips);
        usage();
        return rc > 0 ? 0 : 2;
    }
    if (opt.jobs)
        stdout_binary();
    if (opt.light) {
        stdout_binary();
        return run_light_scan(&opt);
    }
    if (opt.calibration_file != NULL) {
        if (read_calibration(opt.calibration_file, &opt.calibrated) != 0) {
            if (opt.jobs)
                job_fatal("the calibration file cannot be used");
            close_zips(&opt.zips);
            return 1;
        }
        opt.rule = opt.calibrated.rule;
        if (!opt.ast_overrides && opt.calibrated.ast_threshold >= 0.0)
            opt.ast_threshold = opt.calibrated.ast_threshold;
    }
    if (opt.ast_threshold >= 0.0 && !opt.normalised) {
        warn(&opt, "%s has an AST threshold, but the AST view needs a normalised view (--mode known or -n 1), so it "
             "stays off", opt.calibration_file);
        opt.ast_threshold = -1.0;
    }
    stdout_binary();

    double t0 = now_seconds();
    reference_set refs[VIEWS];
    reference_set ben_refs[VIEWS];
    scan_view views[VIEWS] = {{.options = raw_view_options(&opt)},
                              {.options = norm_view_options(&opt)},
                              {.options = ast_view_options(&opt)}};
    int failures = 0;
    reference_source source = malware_source(&opt);
    if (load_models(&opt) != 0) {
        failures = -1;
        goto done;
    }
    announce_loading(&opt, "malware", VIEW_RAW);
    if (open_zips(&opt.zips) != 0
        || load_references_from(&refs[VIEW_RAW], &source, opt.nthreads, opt.candidates, opt.drop_boilerplate,
                                &views[VIEW_RAW].options, 0) != 0) {
        fprintf(stderr, "packguard: loading references failed\n");
        failures = -1;
        goto done;
    }
    views[VIEW_RAW].refs = &refs[VIEW_RAW];
    const reference_set *raw = &refs[VIEW_RAW];
    fprintf(stderr, "packguard: %zu reference files, %zu chunks, %zu distinct (%zu boilerplate dropped), "
            "%zu packages, loaded in %.1f s on %zu threads, ",
            raw->files.count, raw->total_chunks, raw->count, raw->boilerplate_chunks,
            raw->package_count, now_seconds() - t0, raw->nthreads);
    if (raw->candidates > 0)
        fprintf(stderr, "LZJD prefilter: NCD on the %zu most similar chunks\n", raw->candidates);
    else
        fprintf(stderr, "no prefilter: NCD on every chunk\n");

    const int wanted[VIEWS] = {1, opt.normalised, opt.ast_threshold >= 0.0};
    for (size_t v = VIEW_NORM; v < VIEWS; v++) {
        if (!wanted[v])
            continue;
        if (load_token_references(&refs[v], &opt, &views[v].options, (view_kind)v) != 0) {
            failures = -1;
            goto done;
        }
        views[v].refs = &refs[v];
    }
    if (opt.known_mode && opt.benign_dir == NULL)
        warn(&opt, "--mode known without -B runs without the benign veto, so expect many more false alarms");
    if (opt.benign_dir != NULL && load_benign(views, ben_refs, &opt) != 0) {
        failures = -1;
        goto done;
    }

    if (opt.calibration_file != NULL)
        check_calibration(&opt, views);
    close_zips(&opt.zips);

    if (opt.jobs) {
        const reference_set *benign = views[VIEW_RAW].ben_refs;
        job_ready(now_seconds() - t0, raw->nthreads, raw->package_count, benign != NULL ? benign->package_count : 0);
        failures = run_jobs(views, &opt);
        goto free_all;
    }
    for (size_t i = 0; i < opt.package_count; i += BATCH_PACKAGES) {
        size_t n = opt.package_count - i < BATCH_PACKAGES ? opt.package_count - i : BATCH_PACKAGES;
        failures += scan_batch(views, &opt, opt.packages + i, n);
    }

done:
    if (opt.jobs)
        job_fatal(last_complaint()[0] != '\0' ? last_complaint() : "the references could not be loaded: not enough memory");
free_all:
    close_zips(&opt.zips);
    count_model_free(opt.counts);
    count_model_free(opt.script_counts);
    model_file_free(&opt.model);
    for (size_t v = VIEWS; v-- > 0;)
        if (views[v].ben_refs != NULL)
            free_references(views[v].ben_refs);
    for (size_t v = VIEWS; v-- > 0;)
        if (views[v].refs != NULL)
            free_references(views[v].refs);
    return failures ? 1 : 0;
}
