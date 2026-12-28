#include "calibrate.h"

#include "chunker.h"
#include "platform.h"
#include "platform_names.h"

#include <errno.h>
#include <float.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PACKAGE_BATCH  64u
#define CHUNK_SLICE    256u
#define PAYLOAD_MARK   "#payload"
#define VIEWS          3u
#define SHORTAGE_VIEWS 2u
#define SAMPLES        2u

typedef enum {
    HOLD_NAME,
    HOLD_GROUP,
    HOLD_BENIGN
} hold_kind;

typedef enum {
    VIEW_RAW,
    VIEW_NORM,
    VIEW_AST
} view_kind;

static const char *const view_names[VIEWS] = {"raw", "normalised", "AST"};

/* One chunk of a sampled package with what every rule needs to judge it. */
typedef struct {
    double near[NEAR_GROUPS];
    size_t near_count;
    double benign;
    size_t length;
    file_kind kind;
} judged_chunk;

/* The files of one reference package, as a range into its side's file order in each view. */
typedef struct {
    size_t first[VIEWS];
    size_t count[VIEWS];
} package_files;

/* The malware or the benign references in every measured view, with the files of each package. */
typedef struct {
    reference_set sets[VIEWS];
    int loaded[VIEWS];
    package_files *packages;
    size_t *order[VIEWS];
} reference_side;

/* The chunks of one batch in one view, what each hides on either side, how it was judged, and if its names are fixed. */
typedef struct {
    const file_chunk **chunks;
    ref_holder *hide_malware;
    ref_holder *hide_benign;
    judged_chunk *judged;
    size_t count;
    size_t cap;
    int fixed_names;
} view_batch;

/* One sampled package's judged chunks in every view; a view that is not measured has none. */
typedef struct {
    const judged_chunk *chunks[VIEWS];
    size_t count[VIEWS];
} sampled_package;

/* One sampled package's verdicts: what was held out, each rule's verdict without AST and where AST flags it. */
typedef struct {
    const char *package;
    hold_kind hold;
    unsigned char flagged[RULE_COUNT];
    unsigned char ast_from[RULE_COUNT];
} package_row;

/* How many judged chunks of one sample and view there were, and how many had fewer than 1..NEAR_GROUPS groups. */
typedef struct {
    size_t judged;
    size_t missing[NEAR_GROUPS];
} group_shortage;

/* The chosen rule's counts without the AST view and at each candidate threshold, and the index chosen. */
typedef struct {
    ast_counts base;
    ast_counts with[AST_CANDIDATES];
    size_t chosen;
} ast_result;

/* Everything one calibration run measures. */
typedef struct {
    size_t malware;
    size_t benign;
    rule_counts counts[RULE_COUNT];
    group_shortage shortage[SAMPLES][SHORTAGE_VIEWS];
    int same_holdouts;
    size_t chosen;
    ast_result ast;
    double seconds;
} calibration_result;

/* The loaded references, the settings and the sampled packages' verdicts of a calibration run. */
typedef struct {
    reference_side malware;
    reference_side benign;
    int has_benign;
    size_t views;
    const scan_settings *settings;
    package_row *rows;
    size_t row_count;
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
 * Stores in side->order[v] the count files of view v sorted by their package,
 * owner[file], keeping the walk order within a package, and in side->packages
 * where each package's run starts and how long it is.
 * Returns 0 on success, -1 if memory runs out.
 */
static int order_files(reference_side *side, size_t v, const size_t *owner, size_t count)
{
    size_t packages = side->sets[VIEW_RAW].package_count;
    side->order[v] = malloc((count ? count : 1) * sizeof *side->order[v]);
    if (side->order[v] == NULL)
        return -1;
    for (size_t i = 0; i < count; i++)
        side->packages[owner[i]].count[v]++;
    size_t first = 0;
    for (size_t p = 0; p < packages; p++) {
        side->packages[p].first[v] = first;
        first += side->packages[p].count[v];
        side->packages[p].count[v] = 0;
    }
    for (size_t i = 0; i < count; i++) {
        package_files *p = &side->packages[owner[i]];
        side->order[v][p->first[v] + p->count[v]++] = i;
    }
    return 0;
}

/*
 * Fills side->packages with the files of every package in each of the first
 * views views. All views walk the same folders in the same order, so the files
 * of a token view are a subsequence of the raw ones.
 * Returns 0 on success, -1 if memory runs out or the views do not match.
 */
static int map_packages(reference_side *side, size_t views)
{
    const reference_set *raw = &side->sets[VIEW_RAW];
    side->packages = calloc(raw->package_count, sizeof *side->packages);
    size_t *owner = malloc((raw->files.count ? raw->files.count : 1) * sizeof *owner);
    int rc = side->packages == NULL || owner == NULL ? -1 : 0;
    if (rc == 0)
        rc = order_files(side, VIEW_RAW, raw->file_package, raw->files.count);
    for (size_t v = VIEW_NORM; rc == 0 && v < views; v++) {
        const reference_set *view = &side->sets[v];
        size_t n = 0;
        for (size_t i = 0; i < raw->files.count; i++)
            if (n < view->files.count && strcmp(view->files.items[n].path, raw->files.items[i].path) == 0)
                owner[n++] = raw->file_package[i];
        if (n != view->files.count) {
            fprintf(stderr, "packguard: %s is in the %s view only\n", view->files.items[n].path, view_names[v]);
            rc = -1;
        } else {
            rc = order_files(side, v, owner, n);
        }
    }
    free(owner);
    return rc;
}

/*
 * Loads the references of source in the first views views as a scan would and
 * maps their packages. Exact hashes are used where the scan uses them: always
 * for benign references, and only in the token views for malware.
 * Returns 0 on success, -1 on failure.
 */
static int load_side(reference_side *side, const reference_source *source, const scan_settings *s, size_t nthreads,
                     int benign, size_t views)
{
    static const char *const labels[VIEWS] = {"", "normalised ", "AST "};
    const view_options *options[VIEWS] = {&s->raw_view, &s->norm_view, &s->ast_view};
    double t0 = now_seconds();
    size_t candidates = benign ? s->benign_candidates : s->candidates;
    const char *what = benign ? "benign" : "malware";
    for (size_t v = 0; v < views; v++) {
        int drop = v == VIEW_RAW && !benign ? s->drop_boilerplate : 0;
        int exact = v == VIEW_RAW ? benign : 1;
        if (load_references_from(&side->sets[v], source, nthreads, candidates, drop, options[v], exact) != 0) {
            fprintf(stderr, "packguard: loading the %s%s references failed\n", labels[v], what);
            return -1;
        }
        side->loaded[v] = 1;
    }
    if (map_packages(side, views) != 0)
        return -1;
    const reference_set *raw = &side->sets[VIEW_RAW];
    fprintf(stderr, "packguard: %s references: %zu packages in %zu groups, %zu names, %zu raw and %zu normalised "
            "chunks, loaded in %.1f s\n", what, raw->package_count, raw->group_count, raw->name_count, raw->count,
            side->sets[VIEW_NORM].count, now_seconds() - t0);
    if (views > VIEW_AST)
        fprintf(stderr, "packguard: %s references, AST view: %zu chunks\n", what, side->sets[VIEW_AST].count);
    return 0;
}

/* Frees what load_side() loaded. */
static void free_side(reference_side *side)
{
    free(side->packages);
    for (size_t v = VIEWS; v-- > 0;) {
        free(side->order[v]);
        if (side->loaded[v])
            free_references(&side->sets[v]);
    }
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
 * Appends to b every chunk of the count files listed in files, which belong to
 * set, the set the sampled package comes from, hiding what hold asks for. A
 * chunk of a view with fixed names counts with its plain_length().
 * Returns 0 on success, -1 if memory runs out.
 */
static int add_files(view_batch *b, const reference_set *set, const size_t *files, size_t count, hold_kind hold)
{
    const ref_holder nothing = {SIZE_MAX, SIZE_MAX};
    for (size_t k = 0; k < count; k++) {
        size_t f = files[k];
        const loaded_file *file = &set->files.items[f];
        ref_holder own = {hold == HOLD_GROUP ? set->file_holder[f].group : SIZE_MAX, set->file_holder[f].name};
        for (size_t c = 0; c < file->chunks.count; c++) {
            if (grow_batch(b) != 0)
                return -1;
            const file_chunk *chunk = &file->chunks.chunks[c];
            b->chunks[b->count] = chunk;
            b->hide_malware[b->count] = hold == HOLD_BENIGN ? nothing : own;
            b->hide_benign[b->count] = hold == HOLD_BENIGN ? own : nothing;
            size_t length = b->fixed_names ? plain_length(chunk->data, chunk->length) : chunk->length;
            b->judged[b->count] = (judged_chunk){.benign = DBL_MAX, .length = length, .kind = file->kind};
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
static int package_flagged(const decision_rule *rule, const sampled_package *p, int has_benign,
                           const verdict_limits *lim)
{
    const judged_chunk *raw = p->chunks[VIEW_RAW];
    size_t fallback = short_fallback(raw, p->count[VIEW_RAW], lim);
    for (size_t i = 0; i < p->count[VIEW_RAW]; i++) {
        const judged_chunk *c = &raw[i];
        int script = c->kind == FILE_INSTALL_SCRIPT;
        if (is_short_js(c, lim) && i != fallback)
            continue;
        if (chunk_flagged(rule_distance(rule, c->near, c->near_count), script ? lim->script_threshold : lim->threshold,
                          has_benign && !script, c->benign, lim->margin))
            return 1;
    }
    for (size_t i = 0; i < p->count[VIEW_NORM]; i++) {
        const judged_chunk *c = &p->chunks[VIEW_NORM][i];
        if (c->length >= lim->min_norm_bytes
            && chunk_flagged(rule_distance(rule, c->near, c->near_count), lim->norm_threshold, has_benign, c->benign,
                             lim->norm_margin))
            return 1;
    }
    return 0;
}

/*
 * Returns the lowest index of an ast_candidate() threshold at which rule flags
 * a package from its AST chunks, each judged as a scan judges it (the margin
 * and minimum length of the normalised view), or AST_CANDIDATES when none
 * does. A chunk flagged at one threshold is flagged at every higher one, so
 * this one index holds the verdict at every threshold.
 */
static size_t ast_flagged_from(const decision_rule *rule, const sampled_package *p, int has_benign,
                               const verdict_limits *lim)
{
    size_t from = AST_CANDIDATES;
    for (size_t i = 0; i < p->count[VIEW_AST]; i++) {
        const judged_chunk *c = &p->chunks[VIEW_AST][i];
        if (c->length < lim->min_norm_bytes)
            continue;
        double distance = rule_distance(rule, c->near, c->near_count);
        for (size_t t = 0; t < from; t++)
            if (chunk_flagged(distance, ast_candidate(t), has_benign, c->benign, lim->norm_margin)) {
                from = t;
                break;
            }
    }
    return from;
}

/* Adds one judged chunk with near_count groups to s. */
static void count_shortage(group_shortage *s, size_t near_count)
{
    s->judged++;
    for (size_t k = near_count; k < NEAR_GROUPS; k++)
        s->missing[k]++;
}

/*
 * Judges one sampled package under every rule, keeps the verdicts as a row of
 * run and adds them to result. package is borrowed by the row.
 */
static void judge_package(calibration_run *run, hold_kind hold, const char *package, const sampled_package *p,
                          calibration_result *result)
{
    const verdict_limits *lim = &run->settings->limits;
    package_row *row = &run->rows[run->row_count++];
    *row = (package_row){.package = package, .hold = hold};
    for (size_t r = 0; r < RULE_COUNT; r++) {
        int flagged = package_flagged(&decision_rules[r], p, run->has_benign, lim);
        rule_counts *c = &result->counts[r];
        size_t *count = hold == HOLD_NAME ? &c->caught : hold == HOLD_GROUP ? &c->group_caught : &c->benign_flagged;
        *count += (size_t)flagged;
        row->flagged[r] = (unsigned char)flagged;
        row->ast_from[r] = (unsigned char)ast_flagged_from(&decision_rules[r], p, run->has_benign, lim);
    }
    if (hold == HOLD_GROUP)
        return;
    group_shortage *shortage = result->shortage[hold == HOLD_BENIGN];
    for (size_t i = 0; i < p->count[VIEW_RAW]; i++)
        if (!is_short_js(&p->chunks[VIEW_RAW][i], lim))
            count_shortage(&shortage[VIEW_RAW], p->chunks[VIEW_RAW][i].near_count);
    for (size_t i = 0; i < p->count[VIEW_NORM]; i++)
        if (p->chunks[VIEW_NORM][i].length >= lim->min_norm_bytes)
            count_shortage(&shortage[VIEW_NORM], p->chunks[VIEW_NORM][i].near_count);
}

/*
 * Scans packages sample[0..count) of side with what hold asks for left out,
 * PACKAGE_BATCH at a time, and adds their verdicts to run and result.
 * Returns 0 on success, -1 on failure.
 */
static int scan_sample(calibration_run *run, const reference_side *side, const size_t *sample, size_t count,
                       hold_kind hold, calibration_result *result)
{
    static const char *const what[] = {"malware, name held out", "malware, group held out", "benign"};
    int rc = -1;
    double t0 = now_seconds();
    view_batch batch[VIEWS] = {0};
    batch[VIEW_NORM].fixed_names = run->settings->norm_view.fixed_names;
    batch[VIEW_AST].fixed_names = run->settings->ast_view.fixed_names;
    for (size_t at = 0; at < count; at += PACKAGE_BATCH) {
        size_t end = count - at < PACKAGE_BATCH ? count : at + PACKAGE_BATCH;
        size_t first[VIEWS][PACKAGE_BATCH + 1];
        for (size_t v = 0; v < run->views; v++)
            batch[v].count = 0;
        for (size_t i = at; i < end; i++) {
            const package_files *p = &side->packages[sample[i]];
            for (size_t v = 0; v < run->views; v++) {
                first[v][i - at] = batch[v].count;
                if (add_files(&batch[v], &side->sets[v], side->order[v] + p->first[v], p->count[v], hold) != 0)
                    goto done;
            }
        }
        for (size_t v = 0; v < run->views; v++) {
            first[v][end - at] = batch[v].count;
            if (score_batch(run, &batch[v], &run->malware.sets[v], run->has_benign ? &run->benign.sets[v] : NULL) != 0)
                goto done;
        }
        for (size_t i = 0; i < end - at; i++) {
            sampled_package package = {0};
            for (size_t v = 0; v < run->views; v++) {
                package.count[v] = first[v][i + 1] - first[v][i];
                package.chunks[v] = package.count[v] > 0 ? batch[v].judged + first[v][i] : NULL;
            }
            judge_package(run, hold, side->sets[VIEW_RAW].package_names[sample[at + i]], &package, result);
        }
        fprintf(stderr, "packguard: %s: %zu of %zu packages, %.0f s\n", what[hold], end, count, now_seconds() - t0);
    }
    rc = 0;

done:
    if (rc != 0)
        fprintf(stderr, "packguard: scanning the sample (%s) failed\n", what[hold]);
    for (size_t v = 0; v < VIEWS; v++)
        free_batch(&batch[v]);
    return rc;
}

/*
 * Counts from the rows of run how many packages the chosen rule flags without
 * the AST view and with it at each candidate threshold, and lets
 * choose_ast_threshold() choose with tolerance points of extra false alarms.
 */
static void choose_ast(const calibration_run *run, double tolerance, calibration_result *result)
{
    size_t rule = result->chosen;
    ast_result *ast = &result->ast;
    ast->base = (ast_counts){result->counts[rule].caught, result->counts[rule].benign_flagged};
    for (size_t i = 0; i < run->row_count; i++) {
        const package_row *row = &run->rows[i];
        if (row->hold == HOLD_GROUP)
            continue;
        for (size_t t = 0; t < AST_CANDIDATES; t++) {
            size_t flagged = row->flagged[rule] || row->ast_from[rule] <= t;
            if (row->hold == HOLD_NAME)
                ast->with[t].caught += flagged;
            else
                ast->with[t].benign_flagged += flagged;
        }
    }
    ast->chosen = choose_ast_threshold(&ast->base, ast->with, AST_CANDIDATES, result->malware, result->benign,
                                       tolerance);
}

/*
 * Writes every row of run to csv: each rule's verdict and, when the AST view
 * was measured, the chosen rule's verdict with it at each candidate threshold.
 */
static void write_rows(FILE *csv, const calibration_run *run, size_t chosen)
{
    static const char *const labels[] = {"malware,name", "malware,group", "benign,name"};
    int ast = run->views > VIEW_AST;
    fputs("sample,held_out,package", csv);
    for (size_t r = 0; r < RULE_COUNT; r++)
        fprintf(csv, ",%s", decision_rules[r].name);
    for (size_t t = 0; ast && t < AST_CANDIDATES; t++)
        fprintf(csv, ",ast_%.2f", ast_candidate(t));
    fputc('\n', csv);
    for (size_t i = 0; i < run->row_count; i++) {
        const package_row *row = &run->rows[i];
        fprintf(csv, "%s,%s", labels[row->hold], row->package);
        for (size_t r = 0; r < RULE_COUNT; r++)
            fprintf(csv, ",%d", row->flagged[r]);
        for (size_t t = 0; ast && t < AST_CANDIDATES; t++)
            fprintf(csv, ",%d", row->flagged[chosen] || row->ast_from[chosen] <= t);
        fputc('\n', csv);
    }
}

/* Writes {"<label>": hits, "total", "percent", "interval"} for hits out of total to out. */
static void write_rate(FILE *out, const char *label, size_t hits, size_t total)
{
    double low, high;
    wilson_interval(hits, total, &low, &high);
    fprintf(out, "{\"%s\": %zu, \"total\": %zu, \"percent\": %.3f, \"interval\": [%.3f, %.3f]}", label, hits, total,
            total ? 100.0 * (double)hits / (double)total : 0.0, low, high);
}

/* Writes the rate of flagged out of benign packages to out, or null when there are none. */
static void write_false_alarms(FILE *out, size_t flagged, size_t benign)
{
    if (benign > 0)
        write_rate(out, "flagged", flagged, benign);
    else
        fputs("null", out);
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
    static const char *const views[SHORTAGE_VIEWS] = {"raw", "normalized"};
    fputc('{', out);
    for (size_t v = 0; v < SHORTAGE_VIEWS; v++) {
        fprintf(out, "%s\"%s\": {\"chunks\": %zu", v ? ", " : "", views[v], shortage[v].judged);
        for (size_t k = 0; k < NEAR_GROUPS; k++)
            fprintf(out, ", \"%zu\": %zu", k + 1, shortage[v].missing[k]);
        fputc('}', out);
    }
    fputc('}', out);
}

/*
 * Writes the "ast" object to out, led by the threshold, which
 * read_calibration() requires to come first: the choice, the limits it was
 * measured with, the counts without the AST view and every candidate's.
 */
static void write_ast(FILE *out, const calibrate_options *opt, const scan_settings *s, const calibration_result *r)
{
    const ast_result *ast = &r->ast;
    fputs(",\n  \"ast\": {\"threshold\": ", out);
    if (ast->chosen < AST_CANDIDATES)
        fprintf(out, "%.2f", ast_candidate(ast->chosen));
    else
        fputs("null", out);
    fprintf(out, ", \"margin\": %.4f, \"min_bytes\": %zu, \"alarm_tolerance\": %.4f,\n    \"base\": "
            "{\"package_recall\": ", s->limits.norm_margin, s->limits.min_norm_bytes, opt->alarm_tolerance);
    write_rate(out, "caught", ast->base.caught, r->malware);
    fputs(", \"false_alarms\": ", out);
    write_false_alarms(out, ast->base.benign_flagged, r->benign);
    fputs("},\n    \"candidates\": [", out);
    for (size_t t = 0; t < AST_CANDIDATES; t++) {
        fprintf(out, "%s\n    {\"threshold\": %.2f,\n     \"package_recall\": ", t ? "," : "", ast_candidate(t));
        write_rate(out, "caught", ast->with[t].caught, r->malware);
        fputs(",\n     \"false_alarms\": ", out);
        write_false_alarms(out, ast->with[t].benign_flagged, r->benign);
        fputc('}', out);
    }
    fputs("\n  ]}", out);
}

/*
 * Writes the calibration to path: the chosen rule first, then how it was
 * chosen, the reference fingerprints, every rule's measurements, how often the
 * k-th group was missing and, with opt->ast, the AST view's measurements.
 * Returns 0 on success, -1 on failure.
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
    if (s->raw_view.clean != CLEAN_OFF)
        fprintf(out, "  \"clean\": \"%s\",\n", s->raw_view.clean == CLEAN_ONLY ? "only" : "both");
    if (s->norm_view.fixed_names)
        fputs("  \"names\": \"fixed\",\n", out);
    fprintf(out, "  \"group_holdout_equals_package_holdout\": %s,\n  \"rules\": [", r->same_holdouts ? "true" : "false");
    for (size_t i = 0; i < RULE_COUNT; i++) {
        fprintf(out, "%s\n    {\"rule\": \"%s\", \"k\": %zu,\n     \"package_recall\": ", i ? "," : "",
                decision_rules[i].name, decision_rules[i].k);
        write_rate(out, "caught", r->counts[i].caught, r->malware);
        fputs(",\n     \"group_recall\": ", out);
        write_rate(out, "caught", r->counts[i].group_caught, r->malware);
        fputs(",\n     \"false_alarms\": ", out);
        write_false_alarms(out, r->counts[i].benign_flagged, r->benign);
        fputc('}', out);
    }
    fputs("\n  ],\n  \"chunks_with_fewer_than_k_groups\": {\"malware\": ", out);
    write_shortage(out, r->shortage[0]);
    fputs(", \"benign\": ", out);
    write_shortage(out, r->shortage[1]);
    fprintf(out, "},\n  \"seconds\": %.1f", r->seconds);
    if (opt->ast)
        write_ast(out, opt, s, r);
    fputs("\n}\n", out);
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
 * Prints the recall and false alarms of the chosen rule without the AST view
 * and with it at each candidate threshold, and which was chosen, to stderr.
 */
static void print_ast_summary(const calibration_result *r)
{
    double n = r->malware ? (double)r->malware : 1.0;
    double b = r->benign ? (double)r->benign : 1.0;
    fprintf(stderr, "AST threshold  package recall  false alarms\n");
    for (size_t i = 0; i <= AST_CANDIDATES; i++) {
        size_t t = i == 0 ? AST_CANDIDATES : i - 1;
        const ast_counts *c = i == 0 ? &r->ast.base : &r->ast.with[t];
        char name[8] = "off";
        if (i > 0)
            snprintf(name, sizeof name, "%.2f", ast_candidate(t));
        fprintf(stderr, "%-13s  %13.2f%%  %11.2f%%%s\n", name, 100.0 * (double)c->caught / n,
                100.0 * (double)c->benign_flagged / b, t == r->ast.chosen ? "  <- chosen" : "");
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
    calibration_run run = {.settings = settings, .has_benign = opt->benign_dir != NULL,
                           .views = opt->ast ? VIEWS : VIEW_AST};
    calibration_result result = {0};
    size_t *malware_sample = NULL;
    size_t *benign_sample = NULL;
    FILE *csv = NULL;
    uint64_t state = opt->seed;
    reference_print benign_print = {0};
    if (check_writable(opt->out_file) != 0)
        return -1;
    if (opt->packages_file != NULL) {
        csv = fopen(opt->packages_file, "wb");
        if (csv == NULL) {
            fprintf(stderr, "packguard: %s: %s\n", opt->packages_file, strerror(errno));
            return -1;
        }
    }
    reference_source malware = {opt->ref_dir, opt->ref_files};
    reference_source benign = {opt->benign_dir, opt->benign_files};
    if (load_side(&run.malware, &malware, settings, opt->nthreads, 0, run.views) != 0)
        goto done;
    if (run.has_benign && load_side(&run.benign, &benign, settings, opt->nthreads, 1, run.views) != 0)
        goto done;

    size_t groups = 0;
    for (size_t v = 0; v < run.views; v++)
        if (run.malware.sets[v].group_count > groups)
            groups = run.malware.sets[v].group_count;
    const reference_set *raw = &run.malware.sets[VIEW_RAW];
    run.group_rows = malloc(CHUNK_SLICE * groups * sizeof *run.group_rows);
    run.scores = malloc(CHUNK_SLICE * sizeof *run.scores);
    malware_sample = draw_sample(raw->package_count, opt->sample, &state, &result.malware);
    if (run.has_benign)
        benign_sample = draw_sample(run.benign.sets[VIEW_RAW].package_count, opt->sample, &state, &result.benign);
    size_t rows = 2 * result.malware + result.benign;
    run.rows = malloc((rows ? rows : 1) * sizeof *run.rows);
    if (run.group_rows == NULL || run.scores == NULL || run.rows == NULL || malware_sample == NULL
        || (run.has_benign && benign_sample == NULL)) {
        fprintf(stderr, "packguard: calibrate ran out of memory\n");
        goto done;
    }

    result.same_holdouts = 1;
    for (size_t v = VIEW_RAW; v < VIEW_AST; v++) {
        int same = groups_are_names(&run.malware.sets[v]);
        if (same < 0)
            goto done;
        result.same_holdouts &= same;
    }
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
    if (opt->ast)
        choose_ast(&run, opt->alarm_tolerance, &result);
    result.seconds = now_seconds() - t0;
    if (csv != NULL)
        write_rows(csv, &run, result.chosen);
    if (run.has_benign)
        benign_print = fingerprint_references(&run.benign.sets[VIEW_RAW], opt->benign_dir);
    if (write_calibration(opt->out_file, opt, settings, &result, fingerprint_references(raw, opt->ref_dir),
                          benign_print) != 0) {
        fprintf(stderr, "packguard: %s: %s\n", opt->out_file, strerror(errno));
        goto done;
    }
    print_summary(&result);
    if (opt->ast)
        print_ast_summary(&result);
    rc = 0;

done:
    if (csv != NULL && fclose(csv) != 0) {
        fprintf(stderr, "packguard: %s: %s\n", opt->packages_file, strerror(errno));
        rc = -1;
    }
    free(run.rows);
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
        if (file->origin != i || strstr(file->path, PAYLOAD_MARK) != NULL)
            continue;
        const char *rel = strncmp(file->path, dir, dir_len) == 0 ? file->path + dir_len : file->path;
        while (is_path_sep(*rel))
            rel++;
        char size[32];
        int n = snprintf(size, sizeof size, "%zu", file->disk_size);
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

/* Returns text past any leading spaces, tabs and line breaks. */
static const char *skip_space(const char *text)
{
    while (*text == ' ' || *text == '\t' || *text == '\r' || *text == '\n')
        text++;
    return text;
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
        const char *v = skip_space(p + len + 2);
        if (*v++ != ':')
            continue;
        return skip_space(v);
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

/*
 * Reads the AST threshold of text into *out, -1 for off: no "ast" key, or a
 * null object or threshold. The threshold must be the object's first key, so
 * that a candidate's is never taken for it.
 * Returns 0 on success, -1 when the object has no readable threshold.
 */
static int read_ast_threshold(const char *text, double *out)
{
    *out = -1.0;
    const char *v = value_after(text, "ast");
    if (v == NULL || strncmp(v, "null", 4) == 0)
        return 0;
    if (*v != '{')
        return -1;
    v = skip_space(v + 1);
    if (strncmp(v, "\"threshold\"", 11) != 0)
        return -1;
    const char *number = value_after(v, "threshold");
    if (number == NULL)
        return -1;
    if (strncmp(number, "null", 4) == 0)
        return 0;
    char *end;
    double x = strtod(number, &end);
    if (end == number || !(x >= 0.0) || *end == '\0' || strchr(",} \t\r\n", *end) == NULL)
        return -1;
    *out = x;
    return 0;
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

/*
 * Reads the clean mode of text into *out: CLEAN_OFF when there is no "clean"
 * key. Returns 0 on success, -1 when its value is not "only" or "both".
 */
static int read_clean(const char *text, int *out)
{
    *out = CLEAN_OFF;
    const char *v = value_after(text, "clean");
    if (v == NULL)
        return 0;
    if (strncmp(v, "\"only\"", 6) == 0)
        *out = CLEAN_ONLY;
    else if (strncmp(v, "\"both\"", 6) == 0)
        *out = CLEAN_BOTH;
    else
        return -1;
    return 0;
}

/*
 * Reads into *out whether text was measured with fixed names: 0 when there is
 * no "names" key. Returns 0 on success, -1 when its value is not "fixed".
 */
static int read_names(const char *text, int *out)
{
    const char *v = value_after(text, "names");
    *out = v != NULL;
    return v == NULL || strncmp(v, "\"fixed\"", 7) == 0 ? 0 : -1;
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
    *out = (calibration){.ast_threshold = -1.0};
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
            || read_print(text, "benign_references", &out->benign) != 0 || read_limits(text, out) != 0
            || read_ast_threshold(text, &out->ast_threshold) != 0 || read_clean(text, &out->clean) != 0
            || read_names(text, &out->fixed_names) != 0)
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
