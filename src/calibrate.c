#include "calibrate.h"

#include "chunker.h"
#include "platform.h"

#include <errno.h>
#include <float.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PACKAGE_BATCH 64u
#define CHUNK_SLICE   256u
#define PAYLOAD_MARK  "#payload"
#define VIEWS         2u
#define SAMPLES       2u

typedef enum {
    HOLD_NAME,
    HOLD_GROUP,
    HOLD_BENIGN
} hold_kind;

/* One chunk of a sampled package with what every rule needs to judge it. */
typedef struct {
    double near[NEAR_GROUPS];
    size_t near_count;
    double benign;
    size_t length;
    file_kind kind;
} judged_chunk;

/* The files of one reference package, as ranges into the raw and the normalised set of its side. */
typedef struct {
    size_t raw_first;
    size_t raw_count;
    size_t norm_first;
    size_t norm_count;
} package_files;

/* The malware or the benign references in both views, with the files of each package. */
typedef struct {
    reference_set raw;
    reference_set norm;
    int raw_loaded;
    int norm_loaded;
    package_files *packages;
} reference_side;

/* The chunks of one batch in one view, with what each hides on either side and how it was judged. */
typedef struct {
    const file_chunk **chunks;
    ref_holder *hide_malware;
    ref_holder *hide_benign;
    judged_chunk *judged;
    size_t count;
    size_t cap;
} view_batch;

/* How many judged chunks of one sample and view there were, and how many had fewer than 1..NEAR_GROUPS groups. */
typedef struct {
    size_t judged;
    size_t missing[NEAR_GROUPS];
} group_shortage;

/* Everything one calibration run measures. */
typedef struct {
    size_t malware;
    size_t benign;
    rule_counts counts[RULE_COUNT];
    group_shortage shortage[SAMPLES][VIEWS];
    int same_holdouts;
    size_t chosen;
    double seconds;
} calibration_result;

/* The loaded references, the settings and the open CSV of a calibration run. */
typedef struct {
    reference_side malware;
    reference_side benign;
    int has_benign;
    const scan_settings *settings;
    FILE *csv;
    double *group_rows;
    chunk_score *scores;
} calibration_run;

/* Returns the next value of the splitmix64 generator with the given state. */
static uint64_t next_random(uint64_t *state)
{
    uint64_t z = (*state += UINT64_C(0x9E3779B97F4A7C15));
    z = (z ^ (z >> 30)) * UINT64_C(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94D049BB133111EB);
    return z ^ (z >> 31);
}

/* qsort() comparator for size_t in ascending order. */
static int compare_sizes(const void *pa, const void *pb)
{
    size_t a = *(const size_t *)pa, b = *(const size_t *)pb;
    return a < b ? -1 : a > b;
}

/*
 * Draws min(want, total) distinct numbers below total with a partial
 * Fisher-Yates shuffle driven by *state, in ascending order, and stores how
 * many in *count. Returns them (freed by the caller), or NULL if memory runs
 * out.
 */
static size_t *draw_sample(size_t total, size_t want, uint64_t *state, size_t *count)
{
    size_t *all = malloc((total ? total : 1) * sizeof *all);
    if (all == NULL)
        return NULL;
    for (size_t i = 0; i < total; i++)
        all[i] = i;
    size_t n = want < total ? want : total;
    for (size_t i = 0; i < n; i++) {
        size_t j = i + (size_t)(next_random(state) % (total - i));
        size_t t = all[i];
        all[i] = all[j];
        all[j] = t;
    }
    qsort(all, n, sizeof *all, compare_sizes);
    *count = n;
    return all;
}

/*
 * Fills side->packages with the raw and normalised files of every package.
 * Both views walk the same folders in the same order, so the normalised
 * files are a subsequence of the raw ones.
 * Returns 0 on success, -1 if memory runs out or the views do not match.
 */
static int map_packages(reference_side *side)
{
    const reference_set *raw = &side->raw;
    const reference_set *norm = &side->norm;
    side->packages = calloc(raw->package_count, sizeof *side->packages);
    if (side->packages == NULL)
        return -1;
    size_t n = 0;
    for (size_t i = 0; i < raw->files.count; i++) {
        package_files *p = &side->packages[raw->file_package[i]];
        if (p->raw_count++ == 0)
            p->raw_first = i;
        if (n < norm->files.count && strcmp(norm->files.items[n].path, raw->files.items[i].path) == 0) {
            if (p->norm_count++ == 0)
                p->norm_first = n;
            n++;
        }
    }
    if (n == norm->files.count)
        return 0;
    fprintf(stderr, "packguard: %s is in the normalised view only\n", norm->files.items[n].path);
    return -1;
}

/*
 * Loads the references below dir in both views as a scan would and maps
 * their packages. Exact hashes are used where the scan uses them: always
 * for benign references, and only in the normalised view for malware.
 * Returns 0 on success, -1 on failure.
 */
static int load_side(reference_side *side, const char *dir, const scan_settings *s, size_t nthreads, int benign)
{
    double t0 = now_seconds();
    size_t candidates = benign ? s->benign_candidates : s->candidates;
    const char *what = benign ? "benign" : "malware";
    if (load_references_ex(&side->raw, dir, nthreads, candidates, benign ? 0 : s->drop_boilerplate, &s->raw_view,
                           benign) != 0) {
        fprintf(stderr, "packguard: loading the %s references failed\n", what);
        return -1;
    }
    side->raw_loaded = 1;
    if (load_references_ex(&side->norm, dir, nthreads, candidates, 0, &s->norm_view, 1) != 0) {
        fprintf(stderr, "packguard: loading the normalised %s references failed\n", what);
        return -1;
    }
    side->norm_loaded = 1;
    if (map_packages(side) != 0)
        return -1;
    fprintf(stderr, "packguard: %s references: %zu packages in %zu groups, %zu names, %zu raw and %zu normalised "
            "chunks, loaded in %.1f s\n", what, side->raw.package_count, side->raw.group_count,
            side->raw.name_count, side->raw.count, side->norm.count, now_seconds() - t0);
    return 0;
}

/* Frees what load_side() loaded. */
static void free_side(reference_side *side)
{
    free(side->packages);
    if (side->norm_loaded)
        free_references(&side->norm);
    if (side->raw_loaded)
        free_references(&side->raw);
}

/* Returns 1 when every group of set holds files of one package name only, otherwise 0; -1 if memory runs out. */
static int groups_are_names(const reference_set *set)
{
    size_t *name = malloc(set->group_count * sizeof *name);
    if (name == NULL)
        return -1;
    for (size_t g = 0; g < set->group_count; g++)
        name[g] = SIZE_MAX;
    int same = 1;
    for (size_t i = 0; i < set->files.count && same; i++) {
        ref_holder h = set->file_holder[i];
        if (name[h.group] == SIZE_MAX)
            name[h.group] = h.name;
        same = name[h.group] == h.name;
    }
    free(name);
    return same;
}

/* Makes room for one more chunk in b. Returns 0 on success, -1 if memory runs out. */
static int grow_batch(view_batch *b)
{
    if (b->count < b->cap)
        return 0;
    size_t cap = b->cap ? b->cap * 2 : 1024;
    void *chunks = realloc(b->chunks, cap * sizeof *b->chunks);
    if (chunks != NULL)
        b->chunks = chunks;
    void *malware = realloc(b->hide_malware, cap * sizeof *b->hide_malware);
    if (malware != NULL)
        b->hide_malware = malware;
    void *benign = realloc(b->hide_benign, cap * sizeof *b->hide_benign);
    if (benign != NULL)
        b->hide_benign = benign;
    void *judged = realloc(b->judged, cap * sizeof *b->judged);
    if (judged != NULL)
        b->judged = judged;
    if (chunks == NULL || malware == NULL || benign == NULL || judged == NULL)
        return -1;
    b->cap = cap;
    return 0;
}

/* Frees the arrays of b. */
static void free_batch(view_batch *b)
{
    free(b->chunks);
    free(b->hide_malware);
    free(b->hide_benign);
    free(b->judged);
}

/*
 * Appends to b every chunk of files first..first+count of set, the set the
 * sampled package comes from, hiding what hold asks for.
 * Returns 0 on success, -1 if memory runs out.
 */
static int add_files(view_batch *b, const reference_set *set, size_t first, size_t count, hold_kind hold)
{
    const ref_holder nothing = {SIZE_MAX, SIZE_MAX};
    for (size_t f = first; f < first + count; f++) {
        const loaded_file *file = &set->files.items[f];
        ref_holder own = {hold == HOLD_GROUP ? set->file_holder[f].group : SIZE_MAX, set->file_holder[f].name};
        for (size_t c = 0; c < file->chunks.count; c++) {
            if (grow_batch(b) != 0)
                return -1;
            const file_chunk *chunk = &file->chunks.chunks[c];
            b->chunks[b->count] = chunk;
            b->hide_malware[b->count] = hold == HOLD_BENIGN ? nothing : own;
            b->hide_benign[b->count] = hold == HOLD_BENIGN ? own : nothing;
            b->judged[b->count] = (judged_chunk){.benign = DBL_MAX, .length = chunk->length, .kind = file->kind};
            b->count++;
        }
    }
    return 0;
}

/*
 * Scores every chunk of b against malware, keeping its NEAR_GROUPS nearest
 * groups, and against benign when it is not NULL, keeping its nearest
 * distance. Returns 0 on success, -1 on failure.
 */
static int score_batch(calibration_run *run, view_batch *b, reference_set *malware, reference_set *benign)
{
    for (size_t at = 0; at < b->count; at += CHUNK_SLICE) {
        size_t m = b->count - at < CHUNK_SLICE ? b->count - at : CHUNK_SLICE;
        if (score_chunks_without(malware, b->chunks + at, m, b->hide_malware + at, run->scores, run->group_rows,
                                 NULL) != 0)
            return -1;
        for (size_t i = 0; i < m; i++) {
            size_t groups[NEAR_GROUPS];
            const double *row = run->group_rows + i * malware->group_count;
            judged_chunk *j = &b->judged[at + i];
            j->near_count = nearest_groups(row, malware->group_count, NEAR_GROUPS, groups);
            for (size_t k = 0; k < j->near_count; k++)
                j->near[k] = row[groups[k]];
        }
        if (benign == NULL)
            continue;
        if (score_chunks_without(benign, b->chunks + at, m, b->hide_benign + at, run->scores, NULL, NULL) != 0)
            return -1;
        for (size_t i = 0; i < m; i++)
            b->judged[at + i].benign = run->scores[i].ncd;
    }
    return 0;
}

/* Returns 1 when a raw chunk is a JavaScript chunk too short to count, otherwise 0. */
static int is_short_js(const judged_chunk *c, const verdict_limits *lim)
{
    return c->kind == FILE_JS && c->length < lim->min_js_bytes;
}

/*
 * Returns the index of the raw chunk that is judged although it is short:
 * the largest JavaScript chunk of a package whose raw chunks are all short
 * JavaScript ones, or SIZE_MAX when there is no such chunk.
 */
static size_t short_fallback(const judged_chunk *raw, size_t count, const verdict_limits *lim)
{
    size_t pick = SIZE_MAX;
    size_t length = 0;
    for (size_t i = 0; i < count; i++) {
        if (!is_short_js(&raw[i], lim))
            return SIZE_MAX;
        if (raw[i].length > length) {
            length = raw[i].length;
            pick = i;
        }
    }
    return pick;
}

/*
 * Returns whether rule flags a package from its raw and normalised chunks,
 * by the package verdict of a scan: any chunk that is not left out for being
 * short is flagged by its own limit, with the benign check on every chunk
 * except install scripts.
 */
static int package_flagged(const decision_rule *rule, const judged_chunk *raw, size_t raw_count,
                           const judged_chunk *norm, size_t norm_count, int has_benign, const verdict_limits *lim)
{
    size_t fallback = short_fallback(raw, raw_count, lim);
    for (size_t i = 0; i < raw_count; i++) {
        const judged_chunk *c = &raw[i];
        int script = c->kind == FILE_INSTALL_SCRIPT;
        if (is_short_js(c, lim) && i != fallback)
            continue;
        if (chunk_flagged(rule_distance(rule, c->near, c->near_count), script ? lim->script_threshold : lim->threshold,
                          has_benign && !script, c->benign, lim->margin))
            return 1;
    }
    for (size_t i = 0; i < norm_count; i++) {
        const judged_chunk *c = &norm[i];
        if (c->length >= lim->min_norm_bytes
            && chunk_flagged(rule_distance(rule, c->near, c->near_count), lim->norm_threshold, has_benign, c->benign,
                             lim->norm_margin))
            return 1;
    }
    return 0;
}

/* Adds one judged chunk with near_count groups to s. */
static void count_shortage(group_shortage *s, size_t near_count)
{
    s->judged++;
    for (size_t k = near_count; k < NEAR_GROUPS; k++)
        s->missing[k]++;
}

/*
 * Adds one package's verdicts to result under every rule, and to the CSV.
 * raw and norm are its judged chunks.
 */
static void judge_package(calibration_run *run, hold_kind hold, const char *package, const judged_chunk *raw,
                          size_t raw_count, const judged_chunk *norm, size_t norm_count, calibration_result *result)
{
    static const char *const labels[] = {"malware,name", "malware,group", "benign,name"};
    const verdict_limits *lim = &run->settings->limits;
    if (run->csv != NULL)
        fprintf(run->csv, "%s,%s", labels[hold], package);
    for (size_t r = 0; r < RULE_COUNT; r++) {
        int flagged = package_flagged(&decision_rules[r], raw, raw_count, norm, norm_count, run->has_benign, lim);
        rule_counts *c = &result->counts[r];
        size_t *count = hold == HOLD_NAME ? &c->caught : hold == HOLD_GROUP ? &c->group_caught : &c->benign_flagged;
        *count += (size_t)flagged;
        if (run->csv != NULL)
            fprintf(run->csv, ",%d", flagged);
    }
    if (run->csv != NULL)
        fputc('\n', run->csv);
    if (hold == HOLD_GROUP)
        return;
    group_shortage *shortage = result->shortage[hold == HOLD_BENIGN];
    for (size_t i = 0; i < raw_count; i++)
        if (!is_short_js(&raw[i], lim))
            count_shortage(&shortage[0], raw[i].near_count);
    for (size_t i = 0; i < norm_count; i++)
        if (norm[i].length >= lim->min_norm_bytes)
            count_shortage(&shortage[1], norm[i].near_count);
}

/*
 * Scans packages sample[0..count) of side with what hold asks for left out,
 * PACKAGE_BATCH at a time, and adds their verdicts to result.
 * Returns 0 on success, -1 on failure.
 */
static int scan_sample(calibration_run *run, const reference_side *side, const size_t *sample, size_t count,
                       hold_kind hold, calibration_result *result)
{
    static const char *const what[] = {"malware, name held out", "malware, group held out", "benign"};
    int rc = -1;
    double t0 = now_seconds();
    view_batch raw = {0};
    view_batch norm = {0};
    for (size_t at = 0; at < count; at += PACKAGE_BATCH) {
        size_t end = count - at < PACKAGE_BATCH ? count : at + PACKAGE_BATCH;
        size_t raw_first[PACKAGE_BATCH + 1];
        size_t norm_first[PACKAGE_BATCH + 1];
        raw.count = 0;
        norm.count = 0;
        for (size_t i = at; i < end; i++) {
            const package_files *p = &side->packages[sample[i]];
            raw_first[i - at] = raw.count;
            norm_first[i - at] = norm.count;
            if (add_files(&raw, &side->raw, p->raw_first, p->raw_count, hold) != 0
                || add_files(&norm, &side->norm, p->norm_first, p->norm_count, hold) != 0)
                goto done;
        }
        raw_first[end - at] = raw.count;
        norm_first[end - at] = norm.count;
        if (score_batch(run, &raw, &run->malware.raw, run->has_benign ? &run->benign.raw : NULL) != 0
            || score_batch(run, &norm, &run->malware.norm, run->has_benign ? &run->benign.norm : NULL) != 0)
            goto done;
        for (size_t i = 0; i < end - at; i++)
            judge_package(run, hold, side->raw.package_names[sample[at + i]], raw.judged + raw_first[i],
                          raw_first[i + 1] - raw_first[i], norm.judged + norm_first[i],
                          norm_first[i + 1] - norm_first[i], result);
        fprintf(stderr, "packguard: %s: %zu of %zu packages, %.0f s\n", what[hold], end, count, now_seconds() - t0);
    }
    rc = 0;

done:
    if (rc != 0)
        fprintf(stderr, "packguard: scanning the sample (%s) failed\n", what[hold]);
    free_batch(&raw);
    free_batch(&norm);
    return rc;
}

/* Writes {"<label>": hits, "total", "percent", "interval"} for hits out of total to out. */
static void write_rate(FILE *out, const char *label, size_t hits, size_t total)
{
    double low, high;
    wilson_interval(hits, total, &low, &high);
    fprintf(out, "{\"%s\": %zu, \"total\": %zu, \"percent\": %.3f, \"interval\": [%.3f, %.3f]}", label, hits, total,
            total ? 100.0 * (double)hits / (double)total : 0.0, low, high);
}

/* Writes a reference folder's fingerprint to out, or null when it was not used. */
static void write_print(FILE *out, reference_print p)
{
    if (p.used)
        fprintf(out, "{\"files\": %zu, \"hash\": \"%016" PRIx64 "\"}", p.files, p.hash);
    else
        fputs("null", out);
}

/* Writes how often judged chunks of one sample had fewer than k groups, in both views, to out. */
static void write_shortage(FILE *out, const group_shortage *shortage)
{
    static const char *const views[VIEWS] = {"raw", "normalized"};
    fputc('{', out);
    for (size_t v = 0; v < VIEWS; v++) {
        fprintf(out, "%s\"%s\": {\"chunks\": %zu", v ? ", " : "", views[v], shortage[v].judged);
        for (size_t k = 0; k < NEAR_GROUPS; k++)
            fprintf(out, ", \"%zu\": %zu", k + 1, shortage[v].missing[k]);
        fputc('}', out);
    }
    fputc('}', out);
}

/*
 * Writes the calibration to path: the chosen rule first, then how it was
 * chosen, the reference fingerprints, every rule's measurements and how
 * often the k-th group was missing. Returns 0 on success, -1 on failure.
 */
static int write_calibration(const char *path, const calibrate_options *opt, const scan_settings *s,
                             const calibration_result *r, reference_print malware, reference_print benign)
{
    FILE *out = fopen(path, "wb");
    if (out == NULL)
        return -1;
    const decision_rule *chosen = &decision_rules[r->chosen];
    fprintf(out, "{\n  \"rule\": \"%s\",\n  \"k\": %zu,\n  \"statistic\": \"%s\",\n", chosen->name, chosen->k,
            chosen->mean ? "mean" : "kth");
    fprintf(out, "  \"recall_tolerance\": %.4f,\n  \"seed\": %" PRIu64 ",\n", opt->tolerance, opt->seed);
    fprintf(out, "  \"sample\": {\"requested\": %zu, \"malware\": %zu, \"benign\": %zu},\n", opt->sample, r->malware,
            r->benign);
    fputs("  \"malware_references\": ", out);
    write_print(out, malware);
    fputs(",\n  \"benign_references\": ", out);
    write_print(out, benign);
    fprintf(out, ",\n  \"limits\": {\"threshold\": %.4f, \"norm_threshold\": %.4f, \"script_threshold\": %.4f, "
            "\"margin\": %.4f, \"norm_margin\": %.4f, \"min_js_bytes\": %zu, \"min_norm_bytes\": %zu, "
            "\"candidates\": %zu, \"benign_candidates\": %zu},\n",
            s->limits.threshold, s->limits.norm_threshold, s->limits.script_threshold, s->limits.margin,
            s->limits.norm_margin, s->limits.min_js_bytes, s->limits.min_norm_bytes, s->candidates,
            s->benign_candidates);
    fprintf(out, "  \"group_holdout_equals_package_holdout\": %s,\n  \"rules\": [", r->same_holdouts ? "true" : "false");
    for (size_t i = 0; i < RULE_COUNT; i++) {
        fprintf(out, "%s\n    {\"rule\": \"%s\", \"k\": %zu,\n     \"package_recall\": ", i ? "," : "",
                decision_rules[i].name, decision_rules[i].k);
        write_rate(out, "caught", r->counts[i].caught, r->malware);
        fputs(",\n     \"group_recall\": ", out);
        write_rate(out, "caught", r->counts[i].group_caught, r->malware);
        fputs(",\n     \"false_alarms\": ", out);
        if (r->benign > 0)
            write_rate(out, "flagged", r->counts[i].benign_flagged, r->benign);
        else
            fputs("null", out);
        fputc('}', out);
    }
    fputs("\n  ],\n  \"chunks_with_fewer_than_k_groups\": {\"malware\": ", out);
    write_shortage(out, r->shortage[0]);
    fputs(", \"benign\": ", out);
    write_shortage(out, r->shortage[1]);
    fprintf(out, "},\n  \"seconds\": %.1f\n}\n", r->seconds);
    int rc = ferror(out) ? -1 : 0;
    if (fclose(out) != 0)
        rc = -1;
    return rc;
}

/* Prints every rule's recall and false alarms, and which one was chosen, to stderr. */
static void print_summary(const calibration_result *r)
{
    fprintf(stderr, "rule  package recall  group recall  false alarms\n");
    for (size_t i = 0; i < RULE_COUNT; i++) {
        const rule_counts *c = &r->counts[i];
        double n = r->malware ? (double)r->malware : 1.0;
        double b = r->benign ? (double)r->benign : 1.0;
        fprintf(stderr, "%-4s  %13.2f%%  %11.2f%%  %11.2f%%%s\n", decision_rules[i].name, 100.0 * (double)c->caught / n,
                100.0 * (double)c->group_caught / n, 100.0 * (double)c->benign_flagged / b,
                i == r->chosen ? "  <- chosen" : "");
    }
}

/*
 * Opens path for appending and closes it again, so that a path that cannot
 * be written fails before the scan and not after it.
 * Returns 0 on success, -1 on failure (with a message on stderr).
 */
static int check_writable(const char *path)
{
    FILE *f = fopen(path, "ab");
    if (f != NULL && fclose(f) == 0)
        return 0;
    fprintf(stderr, "packguard: %s: %s\n", path, strerror(errno));
    return -1;
}

int calibrate(const calibrate_options *opt, const scan_settings *settings)
{
    int rc = -1;
    double t0 = now_seconds();
    calibration_run run = {.settings = settings, .has_benign = opt->benign_dir != NULL};
    calibration_result result = {0};
    size_t *malware_sample = NULL;
    size_t *benign_sample = NULL;
    uint64_t state = opt->seed;
    reference_print benign_print = {0};
    if (check_writable(opt->out_file) != 0)
        return -1;
    if (opt->packages_file != NULL) {
        run.csv = fopen(opt->packages_file, "wb");
        if (run.csv == NULL) {
            fprintf(stderr, "packguard: %s: %s\n", opt->packages_file, strerror(errno));
            return -1;
        }
        fputs("sample,held_out,package", run.csv);
        for (size_t i = 0; i < RULE_COUNT; i++)
            fprintf(run.csv, ",%s", decision_rules[i].name);
        fputc('\n', run.csv);
    }
    if (load_side(&run.malware, opt->ref_dir, settings, opt->nthreads, 0) != 0)
        goto done;
    if (run.has_benign && load_side(&run.benign, opt->benign_dir, settings, opt->nthreads, 1) != 0)
        goto done;

    size_t groups = run.malware.raw.group_count > run.malware.norm.group_count ? run.malware.raw.group_count
                                                                              : run.malware.norm.group_count;
    run.group_rows = malloc(CHUNK_SLICE * groups * sizeof *run.group_rows);
    run.scores = malloc(CHUNK_SLICE * sizeof *run.scores);
    malware_sample = draw_sample(run.malware.raw.package_count, opt->sample, &state, &result.malware);
    if (run.has_benign)
        benign_sample = draw_sample(run.benign.raw.package_count, opt->sample, &state, &result.benign);
    if (run.group_rows == NULL || run.scores == NULL || malware_sample == NULL
        || (run.has_benign && benign_sample == NULL)) {
        fprintf(stderr, "packguard: calibrate ran out of memory\n");
        goto done;
    }

    int raw_same = groups_are_names(&run.malware.raw);
    int norm_same = groups_are_names(&run.malware.norm);
    if (raw_same < 0 || norm_same < 0)
        goto done;
    result.same_holdouts = raw_same && norm_same;
    if (scan_sample(&run, &run.malware, malware_sample, result.malware, HOLD_NAME, &result) != 0)
        goto done;
    if (result.same_holdouts) {
        for (size_t i = 0; i < RULE_COUNT; i++)
            result.counts[i].group_caught = result.counts[i].caught;
    } else if (scan_sample(&run, &run.malware, malware_sample, result.malware, HOLD_GROUP, &result) != 0) {
        goto done;
    }
    if (run.has_benign && scan_sample(&run, &run.benign, benign_sample, result.benign, HOLD_BENIGN, &result) != 0)
        goto done;

    result.chosen = choose_rule(result.counts, result.malware, result.benign, opt->tolerance);
    result.seconds = now_seconds() - t0;
    if (run.has_benign)
        benign_print = fingerprint_references(&run.benign.raw, opt->benign_dir);
    if (write_calibration(opt->out_file, opt, settings, &result,
                          fingerprint_references(&run.malware.raw, opt->ref_dir), benign_print) != 0) {
        fprintf(stderr, "packguard: %s: %s\n", opt->out_file, strerror(errno));
        goto done;
    }
    print_summary(&result);
    rc = 0;

done:
    if (run.csv != NULL && fclose(run.csv) != 0) {
        fprintf(stderr, "packguard: %s: %s\n", opt->packages_file, strerror(errno));
        rc = -1;
    }
    free(benign_sample);
    free(malware_sample);
    free(run.scores);
    free(run.group_rows);
    free_side(&run.benign);
    free_side(&run.malware);
    return rc;
}

/* Continues the 64-bit FNV-1a hash h over len bytes of data. */
static uint64_t hash_bytes(uint64_t h, const char *data, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        h ^= (unsigned char)data[i];
        h *= UINT64_C(1099511628211);
    }
    return h;
}

reference_print fingerprint_references(const reference_set *set, const char *dir)
{
    reference_print p = {1, 0, UINT64_C(14695981039346656037)};
    size_t dir_len = strlen(dir);
    for (size_t i = 0; i < set->files.count; i++) {
        const loaded_file *file = &set->files.items[i];
        if (strstr(file->path, PAYLOAD_MARK) != NULL)
            continue;
        const char *rel = strncmp(file->path, dir, dir_len) == 0 ? file->path + dir_len : file->path;
        while (is_path_sep(*rel))
            rel++;
        char size[32];
        int n = snprintf(size, sizeof size, "%zu", file->chunks.file_size);
        p.hash = hash_bytes(p.hash, rel, strlen(rel) + 1);
        p.hash = hash_bytes(p.hash, size, (size_t)n + 1);
        p.files++;
    }
    return p;
}

int same_references(reference_print a, reference_print b)
{
    return a.used == b.used && (!a.used || (a.files == b.files && a.hash == b.hash));
}

/*
 * Returns where the value of the first "key" after text starts, past the
 * colon and spaces, or NULL when text has no such key.
 */
static const char *value_after(const char *text, const char *key)
{
    size_t len = strlen(key);
    for (const char *p = strchr(text, '"'); p != NULL; p = strchr(p + 1, '"')) {
        if (strncmp(p + 1, key, len) != 0 || p[1 + len] != '"')
            continue;
        const char *v = p + len + 2;
        while (*v == ' ' || *v == '\t' || *v == '\r' || *v == '\n')
            v++;
        if (*v++ != ':')
            continue;
        while (*v == ' ' || *v == '\t' || *v == '\r' || *v == '\n')
            v++;
        return v;
    }
    return NULL;
}

/*
 * Reads the fingerprint under key in text into *out; null means the folder
 * was not used. Returns 0 on success, -1 when it is missing or malformed.
 */
static int read_print(const char *text, const char *key, reference_print *out)
{
    *out = (reference_print){0};
    const char *v = value_after(text, key);
    if (v == NULL)
        return -1;
    if (strncmp(v, "null", 4) == 0)
        return 0;
    const char *files = value_after(v, "files");
    const char *hash = value_after(v, "hash");
    if (*v != '{' || files == NULL || hash == NULL || *hash != '"')
        return -1;
    char *end;
    out->files = (size_t)strtoull(files, &end, 10);
    if (end == files)
        return -1;
    out->hash = strtoull(hash + 1, &end, 16);
    if (end != hash + 17 || *end != '"')
        return -1;
    out->used = 1;
    return 0;
}

/* Reads the number under key in text into *out. Returns 0 on success, -1 when it is missing or no number. */
static int read_number(const char *text, const char *key, double *out)
{
    const char *v = value_after(text, key);
    if (v == NULL)
        return -1;
    char *end;
    *out = strtod(v, &end);
    return end == v ? -1 : 0;
}

/* Reads the limits object of text into *out. Returns 0 on success, -1 when any part is missing. */
static int read_limits(const char *text, calibration *out)
{
    double js, norm, candidates, benign;
    verdict_limits *l = &out->limits;
    const char *v = value_after(text, "limits");
    if (v == NULL || read_number(v, "threshold", &l->threshold) != 0
        || read_number(v, "norm_threshold", &l->norm_threshold) != 0
        || read_number(v, "script_threshold", &l->script_threshold) != 0 || read_number(v, "margin", &l->margin) != 0
        || read_number(v, "norm_margin", &l->norm_margin) != 0 || read_number(v, "min_js_bytes", &js) != 0
        || read_number(v, "min_norm_bytes", &norm) != 0 || read_number(v, "candidates", &candidates) != 0
        || read_number(v, "benign_candidates", &benign) != 0 || js < 0.0 || norm < 0.0 || candidates < 0.0
        || benign < 0.0)
        return -1;
    l->min_js_bytes = (size_t)js;
    l->min_norm_bytes = (size_t)norm;
    out->candidates = (size_t)candidates;
    out->benign_candidates = (size_t)benign;
    return 0;
}

/* Returns 1 when a and b agree to four decimals, otherwise 0. */
static int same_number(double a, double b)
{
    double d = a - b;
    return d < 5e-5 && d > -5e-5;
}

int same_limits(const calibration *cal, const verdict_limits *limits, size_t candidates, size_t benign_candidates)
{
    const verdict_limits *l = &cal->limits;
    return same_number(l->threshold, limits->threshold) && same_number(l->norm_threshold, limits->norm_threshold)
           && same_number(l->script_threshold, limits->script_threshold) && same_number(l->margin, limits->margin)
           && same_number(l->norm_margin, limits->norm_margin) && l->min_js_bytes == limits->min_js_bytes
           && l->min_norm_bytes == limits->min_norm_bytes && cal->candidates == candidates
           && cal->benign_candidates == benign_candidates;
}

int read_calibration(const char *path, calibration *out)
{
    *out = (calibration){0};
    size_t len;
    unsigned char *raw = read_file(path, &len);
    if (raw == NULL) {
        fprintf(stderr, "packguard: %s: %s\n", path, strerror(errno));
        return -1;
    }
    char *text = malloc(len + 1);
    if (text != NULL) {
        memcpy(text, raw, len);
        text[len] = '\0';
        const char *rule = value_after(text, "rule");
        char name[3] = {0};
        if (rule != NULL && rule[0] == '"' && rule[1] != '\0' && rule[2] != '\0' && rule[3] == '"') {
            name[0] = rule[1];
            name[1] = rule[2];
        }
        out->rule = find_rule(name);
        if (read_print(text, "malware_references", &out->malware) != 0
            || read_print(text, "benign_references", &out->benign) != 0 || read_limits(text, out) != 0)
            out->rule = NULL;
    }
    free(text);
    free(raw);
    if (out->rule == NULL) {
        fprintf(stderr, "packguard: %s: not a calibration file\n", path);
        return -1;
    }
    return 0;
}
