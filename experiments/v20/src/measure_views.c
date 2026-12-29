#include "../../../src/calibrate.c"

#define VIEW_FIXED     VIEW_AST
#define NOT_MEASURED   (-1)
#define DRAWN_PACKAGES 2000u

/* What an earlier calibrate run said about one package: its sample, its name and whether rule R1 flagged it. */
typedef struct {
    char sample[8];
    char *package;
    int flagged;
} known_verdict;

/* The verdicts of an earlier run in the order of its file. */
typedef struct {
    known_verdict *rows;
    size_t count;
} known_list;

/* Returns the views, prefilter and limits of --mode known, with the fixed names in the place of the AST view. */
static scan_settings known_settings(void)
{
    view_options norm = {.use_cdc = 1, .normalise = 1, .decode = 2, .collapse = 1};
    view_options fixed = norm;
    fixed.fixed_names = 1;
    return (scan_settings){
        .raw_view = {.decode = 2}, .norm_view = norm, .ast_view = fixed, .candidates = 256, .benign_candidates = 64,
        .drop_boilerplate = 1,
        .limits = {.threshold = 0.70, .norm_threshold = 0.65, .script_threshold = 0.50, .margin = 0.10,
                   .norm_margin = 0.07, .min_js_bytes = 256, .min_norm_bytes = 256}};
}

/*
 * Reads the rows "sample,held_out,package,R1,..." of calibrate's CSV file at
 * path that held out the package's name. Returns 0 on success, otherwise -1.
 */
static int read_known(const char *path, known_list *out)
{
    char line[4096];
    FILE *f = fopen(path, "r");
    if (f == NULL)
        return -1;
    size_t cap = 0;
    while (fgets(line, sizeof line, f) != NULL) {
        char *sample = strtok(line, ","), *held = strtok(NULL, ","), *package = strtok(NULL, ","), *r1 = strtok(NULL, ",");
        if (r1 == NULL || strcmp(held, "name") != 0)
            continue;
        if (out->count == cap) {
            cap = cap ? cap * 2 : 1024;
            known_verdict *more = realloc(out->rows, cap * sizeof *more);
            if (more == NULL)
                break;
            out->rows = more;
        }
        known_verdict *row = &out->rows[out->count];
        snprintf(row->sample, sizeof row->sample, "%s", sample);
        row->package = strdup(package);
        row->flagged = r1[0] == '1';
        out->count += row->package != NULL;
    }
    fclose(f);
    return out->count > 0 ? 0 : -1;
}

/* Returns what the earlier run said about a package, or NOT_MEASURED when it did not judge it. */
static int find_known(const known_list *known, const char *sample, const char *package)
{
    for (size_t i = 0; i < known->count; i++)
        if (strcmp(known->rows[i].sample, sample) == 0 && strcmp(known->rows[i].package, package) == 0)
            return known->rows[i].flagged;
    return NOT_MEASURED;
}

/* Returns whether rule R1 flags the chunks of one token view alone. */
static int token_flagged(const calibration_run *run, const judged_chunk *chunks, size_t count)
{
    sampled_package p = {0};
    p.chunks[VIEW_NORM] = chunks;
    p.count[VIEW_NORM] = count;
    return package_flagged(&decision_rules[0], &p, run->has_benign, &run->settings->limits);
}

/* Returns whether rule R1 flags the raw chunks alone. */
static int raw_flagged(const calibration_run *run, const judged_chunk *chunks, size_t count)
{
    sampled_package p = {0};
    p.chunks[VIEW_RAW] = chunks;
    p.count[VIEW_RAW] = count;
    return package_flagged(&decision_rules[0], &p, run->has_benign, &run->settings->limits);
}

/*
 * Fills b with view v of the packages sample[from..to) for which wanted is
 * set (all when it is NULL), scores it and stores in first where each package
 * starts; first has one entry more than there are packages. Adds the time to
 * *seconds. Returns 0 on success, otherwise -1.
 */
static int score_view(calibration_run *run, const reference_side *side, size_t v, const size_t *sample, size_t from,
                      size_t to, const int *wanted, hold_kind hold, view_batch *b, size_t *first, double *seconds)
{
    double t0 = now_seconds();
    b->count = 0;
    for (size_t i = from; i < to; i++) {
        const package_files *p = &side->packages[sample[i]];
        first[i - from] = b->count;
        if ((wanted == NULL || wanted[i - from])
            && add_files(b, &side->sets[v], side->order[v] + p->first[v], p->count[v], hold) != 0)
            return -1;
    }
    first[to - from] = b->count;
    int rc = score_batch(run, b, &run->malware.sets[v], &run->benign.sets[v]);
    *seconds += now_seconds() - t0;
    return rc;
}

/*
 * Judges the packages sample[0..count) of side, each with its own name left
 * out, by the normalised view with hidden and with fixed names. The raw view is
 * scored only where it decides, which is where the old view flags a package
 * and the new one does not, and for about one package in 32 as a check of
 * the earlier run. Writes one line per package. Returns 0 or -1.
 */
static int measure_side(calibration_run *run, const reference_side *side, const size_t *sample, size_t count,
                        const char *label, const known_list *known, uint64_t *state, FILE *out)
{
    hold_kind hold = strcmp(label, "benign") == 0 ? HOLD_BENIGN : HOLD_NAME;
    view_batch batch[VIEWS] = {0};
    double seconds[VIEWS] = {0};
    int rc = 0;
    batch[VIEW_FIXED].fixed_names = 1;
    for (size_t at = 0; at < count && rc == 0; at += PACKAGE_BATCH) {
        size_t end = count - at < PACKAGE_BATCH ? count : at + PACKAGE_BATCH;
        size_t first[VIEWS][PACKAGE_BATCH + 1];
        int old[PACKAGE_BATCH], fixed[PACKAGE_BATCH], wanted[PACKAGE_BATCH];
        for (size_t v = VIEW_NORM; v < VIEWS && rc == 0; v++)
            rc = score_view(run, side, v, sample, at, end, NULL, hold, &batch[v], first[v], &seconds[v]);
        for (size_t i = 0; i < end - at && rc == 0; i++) {
            old[i] = token_flagged(run, batch[VIEW_NORM].judged + first[VIEW_NORM][i],
                                   first[VIEW_NORM][i + 1] - first[VIEW_NORM][i]);
            fixed[i] = token_flagged(run, batch[VIEW_FIXED].judged + first[VIEW_FIXED][i],
                                     first[VIEW_FIXED][i + 1] - first[VIEW_FIXED][i]);
            wanted[i] = (old[i] && !fixed[i]) || next_random(state) % 32 == 0;
        }
        if (rc == 0)
            rc = score_view(run, side, VIEW_RAW, sample, at, end, wanted, hold, &batch[VIEW_RAW], first[VIEW_RAW],
                            &seconds[VIEW_RAW]);
        for (size_t i = 0; i < end - at && rc == 0; i++) {
            const char *package = side->sets[VIEW_RAW].package_names[sample[at + i]];
            int raw = wanted[i] ? raw_flagged(run, batch[VIEW_RAW].judged + first[VIEW_RAW][i],
                                              first[VIEW_RAW][i + 1] - first[VIEW_RAW][i]) : NOT_MEASURED;
            fprintf(out, "%s,%s,%d,%d,%d,%d\n", label, package, find_known(known, label, package), old[i], fixed[i], raw);
        }
        fflush(out);
        fprintf(stderr, "%s: %zu of %zu packages, raw %.0f s, hidden names %.0f s, fixed names %.0f s\n", label, end,
                count, seconds[VIEW_RAW], seconds[VIEW_NORM], seconds[VIEW_FIXED]);
    }
    for (size_t v = 0; v < VIEWS; v++)
        free_batch(&batch[v]);
    return rc;
}

/*
 * measure_views <malware> <benign> <earlier packages.csv> <out.csv> <threads>
 * <packages per side>: draws the packages that calibrate draws with seed 1 and
 * judges them by the old and the new normalised view in one run.
 */
int main(int argc, char **argv)
{
    if (argc != 7) {
        fprintf(stderr, "usage: measure_views <malware> <benign> <earlier.csv> <out.csv> <threads> <packages>\n");
        return 2;
    }
    scan_settings settings = known_settings();
    calibration_run run = {.settings = &settings, .has_benign = 1, .views = VIEWS};
    known_list known = {0};
    size_t nthreads = strtoull(argv[5], NULL, 10), want = strtoull(argv[6], NULL, 10), malware_count, benign_count;
    uint64_t state = 1, check_state = 20;
    FILE *out = fopen(argv[4], "w");
    reference_source malware = {argv[1], NULL}, benign = {argv[2], NULL};
    if (out == NULL || read_known(argv[3], &known) != 0 || load_side(&run.malware, &malware, &settings, nthreads, 0, VIEWS) != 0
        || load_side(&run.benign, &benign, &settings, nthreads, 1, VIEWS) != 0)
        return 1;
    size_t groups = 0;
    for (size_t v = 0; v < VIEWS; v++)
        if (run.malware.sets[v].group_count > groups)
            groups = run.malware.sets[v].group_count;
    run.group_rows = malloc(CHUNK_SLICE * groups * sizeof *run.group_rows);
    run.scores = malloc(CHUNK_SLICE * sizeof *run.scores);
    size_t *malware_sample = draw_sample(run.malware.sets[VIEW_RAW].package_count, DRAWN_PACKAGES, &state, &malware_count);
    size_t *benign_sample = draw_sample(run.benign.sets[VIEW_RAW].package_count, DRAWN_PACKAGES, &state, &benign_count);
    if (run.group_rows == NULL || run.scores == NULL || malware_sample == NULL || benign_sample == NULL)
        return 1;
    fputs("sample,package,earlier,hidden,fixed,raw\n", out);
    int rc = measure_side(&run, &run.benign, benign_sample, want < benign_count ? want : benign_count, "benign", &known,
                          &check_state, out);
    if (rc == 0)
        rc = measure_side(&run, &run.malware, malware_sample, want < malware_count ? want : malware_count, "malware",
                          &known, &check_state, out);
    if (fclose(out) != 0)
        rc = -1;
    fprintf(stderr, "%s\n", rc == 0 ? "ALL MEASURED" : "FAILED");
    return rc == 0 ? 0 : 1;
}
