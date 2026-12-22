#include "calibrate.h"
#include "decide.h"
#include "platform.h"
#include "primitives.h"
#include "report.h"
#include "scanner.h"

#include <errno.h>
#include <float.h>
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
#define DEFAULT_OUT        "calibration.json"

/* Command-line settings. */
typedef struct {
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
    int known_mode;
    double threshold;
    double script_threshold;
    double norm_threshold;
    double margin;
    double norm_margin;
    const char *calibration_file;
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
            "                 [-k groups] [-C calibration.json]\n"
            "                 [-o report.json | -d report_dir]\n"
            "                 <reference_dir> <package_path>...\n"
            "       packguard calibrate [-B benign_dir] [--sample n] [--seed s]\n"
            "                 [--recall-tolerance points] [-j threads] [--packages file.csv]\n"
            "                 [-o calibration.json] <reference_dir>\n"
            "  Scores every .js/.cjs/.mjs file and the root package.json install scripts\n"
            "  of each package_path against every file of reference_dir by NCD. The\n"
            "  references are loaded once for all packages.\n"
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
            "  -u  with -t, the threshold for normalised-view chunks (default: -t)\n"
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
            "  -k  also list, per chunk of either view, the closest reference groups\n"
            "      (first folder below reference_dir, or the package name when that is\n"
            "      a <package>@<version> folder) and their lowest NCD, up to this many\n"
            "  -C  judge chunks by the rule that packguard calibrate chose (default R1,\n"
            "      the closest group alone)\n"
            "  -o  write the report of a single package to this file (default: stdout)\n"
            "  -d  write one report per package to report_dir/<package dir name>.json\n"
            "\n"
            "  calibrate chooses how many close reference groups a chunk needs, from the\n"
            "  references alone, with the views and limits of --mode known: it holds\n"
            "  sampled packages out, one at a time, and measures recall and false alarms.\n"
            "  --sample            packages drawn from each reference set (default %d)\n"
            "  --seed              seed of that draw (default %d)\n"
            "  --recall-tolerance  recall points a rule may lose against R1 (default %.0f)\n"
            "  --packages          also write every sampled package's verdicts as CSV\n"
            "  -o                  where to write the result (default %s)\n",
            DEFAULT_CANDIDATES, DEFAULT_SAMPLE, DEFAULT_SEED, DEFAULT_TOLERANCE, DEFAULT_OUT);
}

/* Sets opt to what --mode known stands for (v6, with the short-chunk minimum of v11). */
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
    opt->known_mode = 1;
}

/* Returns the options a scan starts from before any argument is read. */
static options default_options(void)
{
    return (options){.nthreads = cpu_count(), .candidates = DEFAULT_CANDIDATES,
                     .min_js_bytes = 256, .min_norm_bytes = 0, .drop_boilerplate = 1, .use_cdc = 0,
                     .normalised = 0, .decode = 1, .primitives = 0, .threshold = -1.0,
                     .script_threshold = 0.45, .norm_threshold = -1.0, .benign_candidates = -1,
                     .rule = &decision_rules[0]};
}

/*
 * Parses argv into opt. Options may come in any order before the
 * positional arguments; "--" ends them.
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
                fprintf(stderr, "packguard: --mode needs known or new\n");
                return -1;
            }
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
                fprintf(stderr, "packguard: --mode needs known or new\n");
                return -1;
            }
            continue;
        }
        if (a[2] != '\0' || i + 1 >= argc || strchr("jtodkpqmMbscneBuxgGC", a[1]) == NULL) {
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
        } else if (a[1] == 'B') {
            opt->benign_dir = value;
        } else if (a[1] == 'C') {
            opt->calibration_file = value;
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
    if (argc - i < 2)
        return -1;
    if (opt->norm_threshold < 0.0)
        opt->norm_threshold = opt->threshold;
    opt->ref_dir = argv[i];
    opt->packages = argv + i + 1;
    opt->package_count = (size_t)(argc - i - 1);
    if (opt->out_file != NULL && opt->out_dir != NULL) {
        fprintf(stderr, "packguard: use -o or -d, not both\n");
        return -1;
    }
    if (opt->package_count > 1 && opt->out_dir == NULL) {
        fprintf(stderr, "packguard: more than one package needs -d report_dir\n");
        return -1;
    }
    if (opt->calibration_file != NULL && opt->threshold < 0.0) {
        fprintf(stderr, "packguard: -C needs --mode known or -t\n");
        return -1;
    }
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
 * Parses the arguments after "calibrate" into opt.
 * Returns 0 on success, 1 after -h, -1 on a usage error.
 */
static int parse_calibrate_args(int argc, char **argv, calibrate_options *opt)
{
    *opt = (calibrate_options){.out_file = DEFAULT_OUT, .nthreads = cpu_count(), .sample = DEFAULT_SAMPLE,
                               .seed = DEFAULT_SEED, .tolerance = DEFAULT_TOLERANCE};
    int i = 2;
    for (; i < argc && argv[i][0] == '-'; i++) {
        const char *a = argv[i];
        if (strcmp(a, "--") == 0) {
            i++;
            break;
        }
        if (strcmp(a, "-h") == 0 || strcmp(a, "--help") == 0)
            return 1;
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
        } else if (strcmp(a, "--recall-tolerance") == 0) {
            char *end;
            opt->tolerance = strtod(value, &end);
            if (end == value || *end != '\0' || !(opt->tolerance >= 0.0 && opt->tolerance <= 100.0)) {
                fprintf(stderr, "packguard: --recall-tolerance needs a number from 0 to 100\n");
                return -1;
            }
        } else {
            fprintf(stderr, "packguard: bad option %s\n", a);
            return -1;
        }
    }
    if (argc - i != 1)
        return -1;
    opt->ref_dir = argv[i];
    return 0;
}

/*
 * Returns where the last component of path starts and stores its length,
 * ignoring trailing separators.
 */
static const char *last_component(const char *path, size_t *len)
{
    size_t end = strlen(path);
    while (end > 1 && is_path_sep(path[end - 1]))
        end--;
    size_t start = end;
    while (start > 0 && !is_path_sep(path[start - 1]))
        start--;
    *len = end - start;
    return path + start;
}

/*
 * Returns path relative to root when it lies under root, its last component
 * when it is root itself, otherwise path unchanged.
 */
static const char *relative_to(const char *path, const char *root)
{
    size_t len = strlen(root);
    if (strncmp(path, root, len) == 0) {
        if (len > 0 && is_path_sep(root[len - 1]))
            return path + len;
        if (is_path_sep(path[len]))
            return path + len + 1;
        if (path[len] == '\0') {
            size_t n;
            return last_component(path, &n);
        }
    }
    return path;
}

/*
 * Splits the last component of path at its last '@' (not counting a leading
 * one) into package name and version. Without one, the whole component is
 * the name and the version is empty. Writes into name and version, each of
 * size bytes.
 */
static void package_id(const char *path, char *name, char *version, size_t size)
{
    size_t blen;
    const char *base = last_component(path, &blen);
    const char *at = NULL;
    for (size_t i = 1; i < blen; i++)
        if (base[i] == '@')
            at = base + i;
    size_t nlen = at ? (size_t)(at - base) : blen;
    snprintf(name, size, "%.*s", (int)nlen, base);
    if (at)
        snprintf(version, size, "%.*s", (int)(blen - nlen - 1), at + 1);
    else
        version[0] = '\0';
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

/* One package of a batch: its path, its raw and normalised files, where their chunks start, and its time. */
typedef struct {
    const char *path;
    file_list targets;
    file_list norm_targets;
    size_t first;
    size_t count;
    size_t norm_first;
    size_t norm_count;
    double seconds;
    int loaded;
} package_job;

/* The loaded reference sets: malware raw and normalised, and the benign ones when -B is given. */
typedef struct {
    reference_set *refs;
    reference_set *norm_refs;
    reference_set *ben_refs;
    reference_set *ben_norm_refs;
} reference_views;

/* The benign reference sets and one package's chunk scores against them, raw and normalised. */
typedef struct {
    const reference_set *refs;
    const reference_set *norm_refs;
    const chunk_score *scores;
    const chunk_score *norm_scores;
} benign_scores;

/* The nearest groups of a run of chunks in one view: up to k entries per chunk, and how many each has. */
typedef struct {
    report_near *entries;
    size_t *counts;
    size_t k;
} near_lists;

/* Returns how the raw view reads files: fixed or CDC chunks, with payload files when -e 2. */
static view_options raw_view_options(const options *opt)
{
    return (view_options){.use_cdc = opt->use_cdc == 1, .decode = opt->decode == 2 ? 2 : 0};
}

/* Returns how the normalised view reads files, as -c, -e and -x ask. */
static view_options norm_view_options(const options *opt)
{
    return (view_options){.use_cdc = opt->use_cdc >= 1, .normalise = 1, .decode = opt->decode,
                          .collapse = opt->collapse};
}

/* Returns the report name of one file kind. */
static const char *kind_report_name(file_kind kind)
{
    if (kind == FILE_JS)
        return "js";
    if (kind == FILE_INSTALL_SCRIPT)
        return "install_script";
    return "other";
}

/*
 * Scans the package's raw chunks and returns the union of its JavaScript
 * primitives, storing the install-script union in script_hits.
 */
static primitive_hits package_primitive_hits(const package_job *job, primitive_hits *script_hits)
{
    primitive_hits js = {0};
    *script_hits = (primitive_hits){0};
    for (size_t i = 0; i < job->targets.count; i++) {
        const loaded_file *file = &job->targets.items[i];
        if (file->kind == FILE_OTHER)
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

/*
 * Builds the report of a scored package and writes it to
 * opt->out_dir/<package folder>.json, to opt->out_file, or to stdout.
 * scores and near hold the package's own chunks in walk order; norm_scores
 * and norm_near its normalised chunks. A chunk is judged by the distance
 * opt->rule makes of its nearest groups (see judged_distance()); scores in
 * the report stay the distance to the closest reference. With benign
 * references, ben holds both views' benign scores for the same chunks, and a
 * JavaScript or normalised chunk only counts as flagged when it is closer to
 * malware than to benign code by the margin (see chunk_flagged()); install
 * scripts are judged on their malware distance alone. JavaScript chunks
 * shorter than opt->min_js_bytes are marked ignored and left out of the
 * package score; when a package has no other chunk, its largest JavaScript
 * chunk sets the score and the report is marked low_confidence. Normalised
 * chunks shorter than opt->min_norm_bytes are marked ignored and left out of
 * the verdict, the normalised score and the veto count, with no such
 * fallback. Progress goes to stderr.
 * Returns 0 on success, -1 on failure.
 */
static int write_package(const reference_set *refs, const reference_set *norm_refs,
                         const options *opt, const package_job *job,
                         const chunk_score *scores, const chunk_score *norm_scores,
                         const benign_scores *ben, near_lists near, near_lists norm_near)
{
    int status = -1;
    int has_rule = opt->calibration_file != NULL;
    size_t count = job->count;
    size_t norm_count = norm_scores != NULL ? job->norm_count : 0;
    const char *pkg = job->path;
    char *out_path = NULL;
    report_chunk *rows = malloc((count ? count : 1) * sizeof *rows);
    report_match *matched = malloc((count ? count : 1) * sizeof *matched);
    chunk_score *used = malloc((count ? count : 1) * sizeof *used);
    report_view_chunk *norm_rows = malloc((norm_count ? norm_count : 1) * sizeof *norm_rows);
    if (rows == NULL || matched == NULL || used == NULL || norm_rows == NULL)
        goto done;
    if (opt->out_dir != NULL) {
        size_t blen;
        const char *base = last_component(pkg, &blen);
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
    char primitive_hits_text[128] = "";
    unsigned primitive_score = 0;
    int primitive_flagged = 0;
    if (opt->primitives) {
        js_hits = package_primitive_hits(job, &script_hits);
        all_hits = primitives_union(js_hits, script_hits);
        primitive_score = primitives_score(all_hits);
        primitive_flagged = primitives_flagged(js_hits, 0) || primitives_flagged(script_hits, 1);
        primitives_hits_string(all_hits, primitive_hits_text, sizeof primitive_hits_text);
    }
    size_t ignored = 0;
    size_t vetoed = 0;
    size_t fallback = SIZE_MAX;
    size_t fallback_len = 0;
    size_t s = 0;
    int has_threshold = opt->threshold >= 0.0;
    for (size_t i = 0; i < job->targets.count; i++) {
        const loaded_file *target = &job->targets.items[i];
        const char *file = relative_to(target->path, pkg);
        const char *kind = kind_report_name(target->kind);
        for (size_t j = 0; j < target->chunks.count; j++, s++) {
            const file_chunk *c = &target->chunks.chunks[j];
            const ref_chunk *m = &refs->refs[scores[s].ref];
            int skip = target->kind == FILE_JS && c->length < opt->min_js_bytes;
            double limit = target->kind == FILE_INSTALL_SCRIPT ? opt->script_threshold : opt->threshold;
            int judged_benign = ben != NULL && target->kind != FILE_INSTALL_SCRIPT;
            double bncd = ben != NULL ? ben->scores[s].ncd : DBL_MAX;
            const report_near *nearest = near.k > 0 ? near.entries + s * near.k : NULL;
            size_t near_count = near.k > 0 ? near.counts[s] : 0;
            double judged = judged_distance(opt->rule, scores[s].ncd, nearest, near_count);
            int flag = has_threshold && chunk_flagged(judged, limit, judged_benign, bncd, opt->margin);
            if (!skip && has_threshold && !flag && judged <= limit)
                vetoed++;
            const ref_chunk *bm = ben != NULL ? &ben->refs->refs[ben->scores[s].ref] : NULL;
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
                .benign_match = bm ? relative_to(ben->refs->files.items[bm->file].path, opt->benign_dir) : NULL,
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

    double best_norm = DBL_MAX;
    size_t norm_best = SIZE_MAX;
    int norm_flagged = 0;
    size_t norm_ignored = 0;
    size_t ns = 0;
    for (size_t i = 0; i < job->norm_targets.count && ns < norm_count; i++) {
        const loaded_file *target = &job->norm_targets.items[i];
        const char *file = relative_to(target->path, pkg);
        for (size_t j = 0; j < target->chunks.count && ns < norm_count; j++, ns++) {
            const file_chunk *c = &target->chunks.chunks[j];
            const ref_chunk *m = &norm_refs->refs[norm_scores[ns].ref];
            double bncd = ben != NULL ? ben->norm_scores[ns].ncd : DBL_MAX;
            int skip = c->length < opt->min_norm_bytes;
            const report_near *nearest = norm_near.k > 0 ? norm_near.entries + ns * norm_near.k : NULL;
            size_t near_count = norm_near.k > 0 ? norm_near.counts[ns] : 0;
            double judged = judged_distance(opt->rule, norm_scores[ns].ncd, nearest, near_count);
            int flag = has_threshold
                       && chunk_flagged(judged, opt->norm_threshold, ben != NULL, bncd, opt->norm_margin);
            if (!skip && has_threshold && !flag && judged <= opt->norm_threshold)
                vetoed++;
            if (!skip)
                norm_flagged |= flag;
            const ref_chunk *bm = ben != NULL ? &ben->norm_refs->refs[ben->norm_scores[ns].ref] : NULL;
            norm_rows[ns] = (report_view_chunk){
                .file = file,
                .start = c->offset,
                .length = c->length,
                .ncd = norm_scores[ns].ncd,
                .match_file = relative_to(norm_refs->files.items[m->file].path, opt->ref_dir),
                .benign_ncd = bncd,
                .has_benign = ben != NULL,
                .benign_match = bm ? relative_to(ben->norm_refs->files.items[bm->file].path, opt->benign_dir)
                                   : NULL,
                .threshold = opt->norm_threshold,
                .has_threshold = has_threshold,
                .flagged = flag,
                .ignored = skip,
                .near = nearest,
                .near_count = near_count < opt->near_k ? near_count : opt->near_k,
                .rule_ncd = judged,
                .has_rule = has_rule,
            };
            if (skip) {
                norm_ignored++;
            } else if (norm_scores[ns].ncd < best_norm) {
                best_norm = norm_scores[ns].ncd;
                norm_best = ns;
            }
        }
    }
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
    if (norm_flagged)
        flagged = 1;
    if (primitive_flagged)
        flagged = 1;

    char name[512], version[512];
    package_id(pkg, name, version, sizeof name);
    size_t used_count = 0;
    for (size_t i = 0; i < count; i++)
        if (!rows[i].ignored)
            used[used_count++] = scores[i];
    size_t matched_count = matched_packages(refs, used, used_count, matched);
    const ref_chunk *nm = norm_best != SIZE_MAX ? &norm_refs->refs[norm_scores[norm_best].ref] : NULL;
    package_report report = {
        .package = name,
        .version = version,
        .score = best,
        .has_score = has_score,
        .score_raw = best_raw,
        .has_score_raw = opt->normalised && best_raw != DBL_MAX,
        .score_normalized = best_norm,
        .has_score_normalized = norm_scores != NULL && best_norm != DBL_MAX,
        .score_view = opt->normalised ? score_view : NULL,
        .normalized_match_file = nm ? relative_to(norm_refs->files.items[nm->file].path, opt->ref_dir) : NULL,
        .normalized_match_package = nm ? norm_refs->package_names[norm_refs->file_package[nm->file]] : NULL,
        .normalized_match_start = nm ? nm->chunk->offset : 0,
        .normalized_match_ncd = nm ? norm_scores[norm_best].ncd : 0.0,
        .ignored_small_chunks = ignored,
        .ignored_small_norm_chunks = norm_ignored,
        .low_confidence = low_confidence,
        .threshold = opt->threshold,
        .has_threshold = opt->threshold >= 0.0,
        .flagged = flagged,
        .rule = has_rule ? opt->rule->name : NULL,
        .primitive_score = primitive_score,
        .has_primitive = opt->primitives,
        .primitive_flagged = primitive_flagged,
        .primitive_hits = opt->primitives ? primitive_hits_text : NULL,
        .has_benign = ben != NULL,
        .benign_vetoed = vetoed,
        .seconds = job->seconds,
        .has_seconds = 1,
        .matched = matched,
        .matched_count = matched_count,
        .chunks = rows,
        .count = count,
        .norm_chunks = norm_scores != NULL ? norm_rows : NULL,
        .norm_count = norm_count,
    };
    const char *dest = out_path ? out_path : opt->out_file;
    if (dest != NULL) {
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
                pkg, job->targets.count, count, best, low_confidence ? " (low confidence)" : "",
                best_raw, best_norm, job->seconds);
    else if (has_score)
        fprintf(stderr, "packguard: %s: %zu files, %zu chunks, score %.4f%s, raw %.4f, %.1f s\n",
                pkg, job->targets.count, count, best, low_confidence ? " (low confidence)" : "",
                best_raw, job->seconds);
    else
        fprintf(stderr, "packguard: %s: no JavaScript or install scripts, score null, %.1f s\n", pkg,
                job->seconds);
    if (opt->primitives)
        fprintf(stderr, "packguard: %s: primitive score %u%s%s%s\n", pkg, primitive_score,
                primitive_flagged ? " (flagged)" : "",
                primitive_hits_text[0] != '\0' ? ", hits " : "", primitive_hits_text);
    status = 0;

done:
    free(norm_rows);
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

/* Returns the part of near that starts at chunk first. */
static near_lists near_from(near_lists near, size_t first)
{
    if (near.k == 0)
        return near;
    return (near_lists){near.entries + first * near.k, near.counts + first, near.k};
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
 * Scans packages[0..n) as one batch: loads every package, scores all their
 * chunks together with score_chunks() (so with enough chunks each thread
 * takes whole chunks and no thread waits on another), then writes each
 * package's report in order. A package's seconds are its load time plus the
 * scoring time of its chunks.
 * Returns the number of packages that failed.
 */
static int scan_batch(const reference_views *views, const options *opt, char **packages, size_t n)
{
    int failures = 0;
    reference_set *refs = views->refs;
    reference_set *norm_refs = views->norm_refs;
    package_job *jobs = calloc(n, sizeof *jobs);
    const file_chunk **chunks = NULL;
    const file_chunk **norm_chunks = NULL;
    chunk_score *scores = NULL;
    chunk_score *norm_scores = NULL;
    chunk_score *ben_scores = NULL;
    chunk_score *ben_norm_scores = NULL;
    double *seconds = NULL;
    double *norm_seconds = NULL;
    double *ben_seconds = NULL;
    double *ben_norm_seconds = NULL;
    near_lists near = {0};
    near_lists norm_near = {0};
    int scored = 0;
    int has_benign = views->ben_refs != NULL;
    view_options raw_view = raw_view_options(opt);
    view_options norm_view = norm_view_options(opt);
    if (jobs == NULL)
        goto report;

    size_t total = 0;
    size_t norm_total = 0;
    for (size_t j = 0; j < n; j++) {
        double t0 = now_seconds();
        jobs[j].path = packages[j];
        if (collect_files_ex(&jobs[j].targets, packages[j], &raw_view) == 0) {
            jobs[j].loaded = 1;
            jobs[j].first = total;
            for (size_t i = 0; i < jobs[j].targets.count; i++)
                jobs[j].count += jobs[j].targets.items[i].chunks.count;
            total += jobs[j].count;
            if (norm_refs != NULL) {
                if (collect_files_ex(&jobs[j].norm_targets, packages[j], &norm_view) != 0) {
                    jobs[j].loaded = 0;
                } else {
                    jobs[j].norm_first = norm_total;
                    for (size_t i = 0; i < jobs[j].norm_targets.count; i++)
                        jobs[j].norm_count += jobs[j].norm_targets.items[i].chunks.count;
                    norm_total += jobs[j].norm_count;
                }
            }
        }
        jobs[j].seconds = now_seconds() - t0;
    }

    chunks = malloc((total ? total : 1) * sizeof *chunks);
    scores = malloc((total ? total : 1) * sizeof *scores);
    seconds = calloc(total ? total : 1, sizeof *seconds);
    if (norm_refs != NULL) {
        norm_chunks = malloc((norm_total ? norm_total : 1) * sizeof *norm_chunks);
        norm_scores = malloc((norm_total ? norm_total : 1) * sizeof *norm_scores);
        norm_seconds = calloc(norm_total ? norm_total : 1, sizeof *norm_seconds);
    }
    if (has_benign) {
        ben_scores = malloc((total ? total : 1) * sizeof *ben_scores);
        ben_seconds = calloc(total ? total : 1, sizeof *ben_seconds);
        ben_norm_scores = malloc((norm_total ? norm_total : 1) * sizeof *ben_norm_scores);
        ben_norm_seconds = calloc(norm_total ? norm_total : 1, sizeof *ben_norm_seconds);
    }
    if (chunks == NULL || scores == NULL || seconds == NULL
        || (norm_refs != NULL && (norm_chunks == NULL || norm_scores == NULL || norm_seconds == NULL))
        || (has_benign && (ben_scores == NULL || ben_seconds == NULL || ben_norm_scores == NULL
                           || ben_norm_seconds == NULL))
        || init_near(&near, refs, opt, total) != 0
        || (norm_refs != NULL && init_near(&norm_near, norm_refs, opt, norm_total) != 0))
        goto report;

    size_t s = 0;
    size_t ns = 0;
    for (size_t j = 0; j < n; j++) {
        for (size_t i = 0; jobs[j].loaded && i < jobs[j].targets.count; i++)
            for (size_t c = 0; c < jobs[j].targets.items[i].chunks.count; c++)
                chunks[s++] = &jobs[j].targets.items[i].chunks.chunks[c];
        for (size_t i = 0; jobs[j].loaded && norm_refs != NULL && i < jobs[j].norm_targets.count; i++)
            for (size_t c = 0; c < jobs[j].norm_targets.items[i].chunks.count; c++)
                norm_chunks[ns++] = &jobs[j].norm_targets.items[i].chunks.chunks[c];
    }

    scored = score_malware(refs, chunks, total, scores, seconds, near, "malware references") == 0;
    if (scored && norm_refs != NULL)
        scored = score_malware(norm_refs, norm_chunks, norm_total, norm_scores, norm_seconds, norm_near,
                               "normalised view") == 0;
    if (scored && has_benign)
        scored = score_against(views->ben_refs, chunks, total, ben_scores, ben_seconds, "benign references") == 0;
    if (scored && has_benign && norm_refs != NULL)
        scored = score_against(views->ben_norm_refs, norm_chunks, norm_total, ben_norm_scores, ben_norm_seconds,
                               "normalised benign references") == 0;

report:
    for (size_t j = 0; j < n; j++) {
        if (jobs == NULL || !jobs[j].loaded || !scored) {
            fprintf(stderr, "packguard: %s: scan failed\n", packages[j]);
            failures++;
            continue;
        }
        for (size_t c = 0; c < jobs[j].count; c++)
            jobs[j].seconds += seconds[jobs[j].first + c] + (has_benign ? ben_seconds[jobs[j].first + c] : 0.0);
        for (size_t c = 0; norm_refs != NULL && c < jobs[j].norm_count; c++)
            jobs[j].seconds += norm_seconds[jobs[j].norm_first + c]
                               + (has_benign ? ben_norm_seconds[jobs[j].norm_first + c] : 0.0);
        benign_scores ben = {
            views->ben_refs, views->ben_norm_refs,
            has_benign ? ben_scores + jobs[j].first : NULL,
            has_benign && norm_refs != NULL ? ben_norm_scores + jobs[j].norm_first : NULL,
        };
        if (write_package(refs, norm_refs, opt, &jobs[j], scores + jobs[j].first,
                          norm_refs != NULL ? norm_scores + jobs[j].norm_first : NULL,
                          has_benign ? &ben : NULL, near_from(near, jobs[j].first),
                          near_from(norm_near, jobs[j].norm_first)) != 0) {
            fprintf(stderr, "packguard: %s: scan failed\n", packages[j]);
            failures++;
        }
    }
    for (size_t j = 0; jobs != NULL && j < n; j++) {
        free_files(&jobs[j].targets);
        free_files(&jobs[j].norm_targets);
    }
    free_near(&norm_near);
    free_near(&near);
    free(ben_norm_seconds);
    free(ben_norm_scores);
    free(ben_seconds);
    free(ben_scores);
    free(norm_seconds);
    free(norm_scores);
    free(norm_chunks);
    free(seconds);
    free(scores);
    free(chunks);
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
    int rc = parse_calibrate_args(argc, argv, &cal);
    if (rc != 0) {
        usage();
        return rc > 0 ? 0 : 2;
    }
    options opt = default_options();
    set_known_mode(&opt);
    if (cal.benign_dir == NULL)
        fprintf(stderr, "packguard: warning: calibrate without -B cannot measure false alarms, so it keeps R1\n");
    scan_settings settings = {
        .raw_view = raw_view_options(&opt),
        .norm_view = norm_view_options(&opt),
        .candidates = opt.candidates,
        .benign_candidates = benign_candidates(&opt),
        .drop_boilerplate = opt.drop_boilerplate,
        .limits = option_limits(&opt),
    };
    return calibrate(&cal, &settings) == 0 ? 0 : 1;
}

/* Warns when the loaded references or the limits are not the ones opt's calibration file was made with. */
static void check_calibration(const options *opt, const reference_views *views)
{
    reference_print benign = {0};
    verdict_limits limits = option_limits(opt);
    if (views->ben_refs != NULL)
        benign = fingerprint_references(views->ben_refs, opt->benign_dir);
    if (!same_references(opt->calibrated.malware, fingerprint_references(views->refs, opt->ref_dir)))
        fprintf(stderr, "packguard: warning: the malware references changed since %s was made; "
                "run packguard calibrate again\n", opt->calibration_file);
    if (!same_references(opt->calibrated.benign, benign))
        fprintf(stderr, "packguard: warning: the benign references changed since %s was made; "
                "run packguard calibrate again\n", opt->calibration_file);
    if (!opt->known_mode)
        fprintf(stderr, "packguard: warning: %s was made for --mode known\n", opt->calibration_file);
    else if (!same_limits(&opt->calibrated, &limits, opt->candidates, benign_candidates(opt)))
        fprintf(stderr, "packguard: warning: %s was made with other thresholds, margins, minimum lengths or "
                "prefilter sizes than this scan uses\n", opt->calibration_file);
    fprintf(stderr, "packguard: judging chunks by rule %s from %s\n", opt->rule->name, opt->calibration_file);
}

/*
 * Stage 1 of PackGuard. Loads the known-malware references once, caching
 * C(x) for each distinct chunk on a pool of threads that stays up for the
 * whole run, then scans the packages BATCH_PACKAGES at a time: every chunk
 * is scored by its lowest NCD to any reference and the package score is the
 * lowest chunk score. Reports are written by write_report() in the order the
 * packages were given. A package that fails is skipped and the exit status
 * is 1; a usage error exits with 2. "calibrate" as the first argument runs
 * run_calibrate() instead, and "scan" is accepted and skipped. Stage 2 (the
 * AI filter) is not wired in yet.
 */
int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "calibrate") == 0)
        return run_calibrate(argc, argv);
    if (argc > 1 && strcmp(argv[1], "scan") == 0) {
        argv++;
        argc--;
    }
    options opt;
    int rc = parse_args(argc, argv, &opt);
    if (rc != 0) {
        usage();
        return rc > 0 ? 0 : 2;
    }
    if (opt.calibration_file != NULL) {
        if (read_calibration(opt.calibration_file, &opt.calibrated) != 0)
            return 1;
        opt.rule = opt.calibrated.rule;
    }
    stdout_binary();

    double t0 = now_seconds();
    reference_set refs;
    reference_set norm_refs;
    reference_set ben_refs;
    reference_set ben_norm_refs;
    reference_views views = {&refs, NULL, NULL, NULL};
    view_options raw_view = raw_view_options(&opt);
    view_options norm_view = norm_view_options(&opt);
    int failures = 0;
    if (load_references_ex(&refs, opt.ref_dir, opt.nthreads, opt.candidates, opt.drop_boilerplate,
                           &raw_view, 0) != 0) {
        fprintf(stderr, "packguard: loading references failed\n");
        return 1;
    }
    fprintf(stderr, "packguard: %zu reference files, %zu chunks, %zu distinct (%zu boilerplate dropped), "
            "%zu packages, loaded in %.1f s on %zu threads, ",
            refs.files.count, refs.total_chunks, refs.count, refs.boilerplate_chunks,
            refs.package_count, now_seconds() - t0, refs.nthreads);
    if (refs.candidates > 0)
        fprintf(stderr, "LZJD prefilter: NCD on the %zu most similar chunks\n", refs.candidates);
    else
        fprintf(stderr, "no prefilter: NCD on every chunk\n");

    if (opt.normalised) {
        double t1 = now_seconds();
        if (load_references_ex(&norm_refs, opt.ref_dir, opt.nthreads, opt.candidates, 0, &norm_view, 1) != 0) {
            fprintf(stderr, "packguard: loading normalised references failed\n");
            failures = -1;
            goto done;
        }
        views.norm_refs = &norm_refs;
        fprintf(stderr, "packguard: normalised view: %zu reference files, %zu chunks, %zu distinct, "
                "%zu packages, loaded in %.1f s\n",
                norm_refs.files.count, norm_refs.total_chunks, norm_refs.count,
                norm_refs.package_count, now_seconds() - t1);
    }
    if (opt.known_mode && opt.benign_dir == NULL)
        fprintf(stderr, "packguard: warning: --mode known without -B runs without the benign veto, "
                "so expect many more false alarms\n");
    if (opt.benign_dir != NULL) {
        double t1 = now_seconds();
        size_t ben_candidates = benign_candidates(&opt);
        if (load_references_ex(&ben_refs, opt.benign_dir, opt.nthreads, ben_candidates, 0, &raw_view, 1) != 0) {
            fprintf(stderr, "packguard: loading benign references failed\n");
            failures = -1;
            goto done;
        }
        views.ben_refs = &ben_refs;
        if (opt.normalised) {
            if (load_references_ex(&ben_norm_refs, opt.benign_dir, opt.nthreads, ben_candidates, 0, &norm_view,
                                   1) != 0) {
                fprintf(stderr, "packguard: loading normalised benign references failed\n");
                failures = -1;
                goto done;
            }
            views.ben_norm_refs = &ben_norm_refs;
        }
        fprintf(stderr, "packguard: benign references: %zu files, %zu distinct chunks, %zu normalised, "
                "%zu packages, loaded in %.1f s\n",
                ben_refs.files.count, ben_refs.count, views.ben_norm_refs ? ben_norm_refs.count : 0,
                ben_refs.package_count, now_seconds() - t1);
    }

    if (opt.calibration_file != NULL)
        check_calibration(&opt, &views);

    for (size_t i = 0; i < opt.package_count; i += BATCH_PACKAGES) {
        size_t n = opt.package_count - i < BATCH_PACKAGES ? opt.package_count - i : BATCH_PACKAGES;
        failures += scan_batch(&views, &opt, opt.packages + i, n);
    }

done:
    if (views.ben_norm_refs != NULL)
        free_references(&ben_norm_refs);
    if (views.ben_refs != NULL)
        free_references(&ben_refs);
    if (views.norm_refs != NULL)
        free_references(&norm_refs);
    free_references(&refs);
    return failures ? 1 : 0;
}
