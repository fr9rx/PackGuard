#include "side_file.h"

#include "byte_io.h"
#include "chunker.h"
#include "message.h"

#include <errno.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAGIC         "PGLIGHT6"
#define HAS_WORDS     (1u << KINDS)
#define HAS_MAPS      (1u << (KINDS + 1))
#define HAS_RULES     (1u << (KINDS + 2))
#define ALL_PARTS     ((1u << (KINDS + 3)) - 1)
#define LIMITS_MOST   64u
#define WORD_PACKAGES 5u
#define NO_MORE_RUNS  UINT64_MAX

/* The runs of one side read in rising order: the next one with its symbols moved to other numbers, and its count. */
typedef struct {
    byte_reader bytes;
    const uint16_t *to;
    size_t word_count;
    size_t left;
    size_t longest;
    unsigned old_bits;
    unsigned bits;
    uint64_t stored;
    uint64_t run;
    uint64_t count;
} run_reader;

/* Two tables being read side by side over one list of words. */
typedef struct {
    const char **words;
    size_t word_count;
    uint16_t *to[2];
    run_reader readers[2];
} run_join;

/* Appends counts to w. */
static void put_side_counts(byte_writer *w, const side_counts *counts)
{
    put_fixed(w, (uint64_t)counts->order, 1);
    put_fixed(w, counts->words != NULL, 1);
    put_fixed(w, counts->window, 4);
    put_fixed(w, counts->word_count, 4);
    if (counts->words != NULL)
        put_words(w, counts->words, counts->word_count);
    put_fixed(w, counts->runs, 8);
    put_fixed(w, counts->table_bytes, 8);
    put_bytes(w, counts->table, counts->table_bytes);
}

/* Appends one set of limits to w. */
static void put_limits(byte_writer *w, const light_limits *limits)
{
    put_double(w, limits->alarms);
    for (int kind = 0; kind < KINDS; kind++) {
        put_double(w, limits->checks[kind].threshold);
        put_double(w, limits->checks[kind].growth);
    }
    put_double(w, limits->points.threshold);
    put_double(w, limits->points.growth);
    put_double(w, limits->least_points);
    put_double(w, limits->started.threshold);
    put_double(w, limits->started.growth);
    put_double(w, limits->map.threshold);
    put_double(w, limits->map.growth);
    put_fixed(w, limits->malware, 4);
    put_fixed(w, limits->caught, 4);
    put_fixed(w, limits->harmless, 4);
    put_fixed(w, limits->flagged, 4);
}

/* Appends maps to w: how many there are, and of each its actions, those at load, its facts, and the flows of its actions. */
static void put_maps(byte_writer *w, const behaviour_list *maps)
{
    put_fixed(w, maps->count, 4);
    for (size_t i = 0; i < maps->count; i++) {
        const behaviour_map *map = &maps->items[i];
        put_fixed(w, map->actions, 8);
        put_fixed(w, map->at_load, 8);
        put_fixed(w, map->facts, 8);
        for (int a = 0; a < BEHAVIOUR_ACTIONS; a++)
            if (map->actions >> a & 1)
                put_number(w, map->flows[a]);
    }
}

int side_file_write(const char *path, side_file *f)
{
    byte_writer w = {0};
    unsigned parts = (f->words != NULL ? HAS_WORDS : 0) | (f->maps.count > 0 ? HAS_MAPS : 0) | (f->rules != NULL ? HAS_RULES : 0);
    for (int kind = 0; kind < KINDS; kind++)
        parts |= f->counts[kind] != NULL ? 1u << kind : 0;
    start_model_file(&w, MAGIC);
    put_fixed(&w, (uint64_t)f->side, 1);
    put_view(&w, &f->view);
    put_text(&w, f->about != NULL ? f->about : "{}");
    put_fixed(&w, f->partner, 8);
    put_fixed(&w, f->limit_count, 1);
    put_fixed(&w, f->usual, 1);
    for (size_t i = 0; i < f->limit_count; i++)
        put_limits(&w, &f->limits[i]);
    put_fixed(&w, parts, 1);
    for (int kind = 0; kind < KINDS; kind++)
        if (f->counts[kind] != NULL)
            put_side_counts(&w, f->counts[kind]);
    if (f->words != NULL) {
        put_fixed(&w, f->words->packages, 8);
        put_fixed(&w, f->words->count, 4);
        put_words(&w, f->words->words, f->words->count);
        for (size_t i = 0; i < f->words->count; i++)
            put_fixed(&w, f->words->users[i], 4);
    }
    if (f->maps.count > 0)
        put_maps(&w, &f->maps);
    if (f->rules != NULL)
        put_text(&w, f->rules);
    return finish_model_file(&w, path, SIDE_FILE_MOST, &f->checksum);
}

/* Returns the counts that come next in r, or NULL, and r has failed. */
static side_counts *take_side_counts(byte_reader *r)
{
    side_counts *counts = calloc(1, sizeof *counts);
    if (counts == NULL) {
        r->failed = 1;
        return NULL;
    }
    counts->order = (int)take_up_to(r, 1, COUNT_MODEL_MAX_ORDER);
    int has_words = (int)take_up_to(r, 1, 1);
    counts->window = (size_t)take_up_to(r, 4, 1u << 20);
    counts->word_count = (size_t)take_up_to(r, 4, SIDE_WORDS_MOST);
    if (has_words)
        counts->words = take_words(r, counts->word_count);
    uint64_t runs = take_fixed(r, 8), bytes = take_fixed(r, 8);
    r->failed |= bytes > r->len - r->at || runs > bytes / 2 || counts->order < 1 || counts->window < 1
                 || (!has_words && counts->word_count != COUNT_MODEL_BYTES);
    const unsigned char *s = r->failed ? NULL : take_bytes(r, (size_t)bytes);
    counts->table = s != NULL ? malloc((size_t)bytes + 1) : NULL;
    if (counts->table == NULL) {
        r->failed = 1;
        free_side_counts(counts);
        return NULL;
    }
    memcpy(counts->table, s, (size_t)bytes);
    counts->table_bytes = (size_t)bytes;
    counts->runs = (size_t)runs;
    return counts;
}

/* Returns one set of limits that comes next in r. */
static light_limits take_limits(byte_reader *r)
{
    light_limits limits = {.alarms = take_double(r)};
    for (int kind = 0; kind < KINDS; kind++) {
        limits.checks[kind].threshold = take_double(r);
        limits.checks[kind].growth = take_double(r);
    }
    limits.points.threshold = take_double(r);
    limits.points.growth = take_double(r);
    limits.least_points = take_double(r);
    limits.started.threshold = take_double(r);
    limits.started.growth = take_double(r);
    limits.map.threshold = take_double(r);
    limits.map.growth = take_double(r);
    limits.malware = (uint32_t)take_fixed(r, 4);
    limits.caught = (uint32_t)take_fixed(r, 4);
    limits.harmless = (uint32_t)take_fixed(r, 4);
    limits.flagged = (uint32_t)take_fixed(r, 4);
    return limits;
}

/* Frees words whose parts are their own; NULL is allowed. */
static void free_side_words(side_words *words)
{
    if (words == NULL)
        return;
    free(words->words);
    free(words->users);
    free(words);
}

/* Returns the telling words that come next in r, or NULL, and r has failed. */
static side_words *take_side_words(byte_reader *r)
{
    side_words *out = calloc(1, sizeof *out);
    if (out == NULL) {
        r->failed = 1;
        return NULL;
    }
    out->packages = (size_t)take_up_to(r, 8, UINT32_MAX);
    out->count = (size_t)take_up_to(r, 4, SIDE_WORDS_MOST);
    out->words = take_words(r, out->count);
    out->users = r->failed ? NULL : malloc((out->count + 1) * sizeof *out->users);
    r->failed |= out->users == NULL;
    for (size_t i = 0; i < out->count && !r->failed; i++)
        out->users[i] = (uint32_t)take_up_to(r, 4, out->packages);
    if (r->failed) {
        free_side_words(out);
        return NULL;
    }
    return out;
}

/* Fills maps with those that come next in r, which has failed when there is none, a map cannot be, or memory runs out. */
static void take_maps(byte_reader *r, behaviour_list *maps)
{
    size_t count = (size_t)take_fixed(r, 4);
    r->failed |= count == 0;
    for (size_t i = 0; i < count && !r->failed; i++) {
        behaviour_map map = {0};
        map.actions = take_fixed(r, 8);
        map.at_load = take_fixed(r, 8);
        map.facts = take_fixed(r, 8);
        for (int a = 0; a < BEHAVIOUR_ACTIONS; a++)
            if (map.actions >> a & 1)
                map.flows[a] = take_number(r);
        r->failed |= (map.actions == 0 && map.facts == 0) || (map.at_load & ~map.actions) != 0;
        if (!r->failed)
            r->failed |= behaviour_push(maps, &map) != 0;
    }
}

/* Fills out from the len bytes at data, the whole file. Returns 0, or -1 when they are no intact file of one side. */
static int parse_side(const unsigned char *data, size_t len, side_file *out)
{
    byte_reader r = {data, len, 0, 0};
    if (open_model_file(&r, MAGIC, &out->checksum) != 0)
        return -1;
    out->side = (model_side)take_up_to(&r, 1, SIDES - 1);
    out->view = take_view(&r);
    out->about = take_text(&r);
    out->partner = take_fixed(&r, 8);
    out->limit_count = (size_t)take_up_to(&r, 1, LIMITS_MOST);
    out->usual = (size_t)take_up_to(&r, 1, LIMITS_MOST);
    r.failed |= out->limit_count > 0 && out->usual >= out->limit_count;
    out->limits = r.failed ? NULL : malloc((out->limit_count + 1) * sizeof *out->limits);
    r.failed |= out->limits == NULL;
    for (size_t i = 0; i < out->limit_count && !r.failed; i++) {
        out->limits[i] = take_limits(&r);
        r.failed |= i > 0 && out->limits[i].alarms <= out->limits[i - 1].alarms;
    }
    unsigned parts = (unsigned)take_up_to(&r, 1, ALL_PARTS);
    for (int kind = 0; kind < KINDS; kind++)
        if (!r.failed && (parts & 1u << kind))
            out->counts[kind] = take_side_counts(&r);
    if (!r.failed && (parts & HAS_WORDS))
        out->words = take_side_words(&r);
    if (!r.failed && (parts & HAS_MAPS))
        take_maps(&r, &out->maps);
    if (!r.failed && (parts & HAS_RULES))
        out->rules = take_text(&r);
    return r.failed || parts == 0 || r.at != r.len ? -1 : 0;
}

int side_file_read(const char *path, side_file *out)
{
    *out = (side_file){0};
    size_t len;
    unsigned char *data = read_file(path, &len);
    if (data == NULL) {
        complain("%s: %s", path, strerror(errno));
        return -1;
    }
    int rc = len > SIDE_FILE_MOST ? -1 : parse_side(data, len, out);
    free(data);
    if (rc != 0) {
        side_file_free(out);
        complain("%s: not a malware or harmless file of packguard light, or damaged", path);
    }
    return rc;
}

int is_side_file(const char *path)
{
    char start[MODEL_MAGIC_BYTES];
    FILE *f = fopen(path, "rb");
    int is_side = f != NULL && fread(start, 1, sizeof start, f) == sizeof start && memcmp(start, MAGIC, sizeof start) == 0;
    if (f != NULL)
        fclose(f);
    return is_side;
}

void free_side_counts(side_counts *counts)
{
    if (counts == NULL)
        return;
    free(counts->words);
    free(counts->table);
    free(counts);
}

void side_file_free(side_file *f)
{
    for (int kind = 0; kind < KINDS; kind++)
        free_side_counts(f->counts[kind]);
    free_side_words(f->words);
    behaviour_free(&f->maps);
    free(f->rules);
    free(f->limits);
    free(f->about);
    *f = (side_file){0};
}

/*
 * Returns the words that a or b holds, both in strcmp() order, in one
 * allocation in the same order, and stores how many there are and, unless they
 * are NULL, the place of each word of a in to_a and of b in to_b. Returns NULL
 * when there are more than SIDE_WORDS_MOST or memory runs out.
 */
static const char **join_words(const char *const *a, size_t a_count, const char *const *b, size_t b_count, uint16_t *to_a,
                               uint16_t *to_b, size_t *count)
{
    size_t text = 0, n = 0;
    for (size_t i = 0; i < a_count; i++)
        text += strlen(a[i]) + 1;
    for (size_t i = 0; i < b_count; i++)
        text += strlen(b[i]) + 1;
    const char **words = malloc((a_count + b_count) * sizeof *words + text + 1);
    if (words == NULL)
        return NULL;
    char *at = (char *)(words + a_count + b_count);
    for (size_t i = 0, j = 0; i < a_count || j < b_count; n++) {
        int order = i == a_count ? 1 : j == b_count ? -1 : strcmp(a[i], b[j]);
        const char *word = order <= 0 ? a[i] : b[j];
        size_t size = strlen(word) + 1;
        if (n >= SIDE_WORDS_MOST) {
            free(words);
            return NULL;
        }
        memcpy(at, word, size);
        words[n] = at;
        at += size;
        if (order <= 0 && to_a != NULL)
            to_a[i] = (uint16_t)n;
        if (order >= 0 && to_b != NULL)
            to_b[j] = (uint16_t)n;
        i += order <= 0;
        j += order >= 0;
    }
    *count = n;
    return words;
}

/* Returns how many bits a symbol takes in the number of a run when a model has this many words. */
static unsigned bits_for(size_t word_count)
{
    return word_count > COUNT_MODEL_BYTE_WORDS ? 16 : 8;
}

/*
 * Moves r to its next run. At the end of the table its run is NO_MORE_RUNS.
 * Its bytes have failed when the table is damaged: it ends early or late, a
 * number is out of range, or the runs do not rise.
 */
static void next_run(run_reader *r)
{
    if (r->left == 0) {
        r->bytes.failed |= r->bytes.at != r->bytes.len;
        r->run = NO_MORE_RUNS;
        return;
    }
    uint64_t step = take_number(&r->bytes), before = r->run;
    r->count = take_number(&r->bytes);
    r->bytes.failed |= step == 0 || step > UINT64_MAX - r->stored || r->count == 0 || r->count > UINT32_MAX;
    r->stored += r->bytes.failed ? 0 : step;
    r->run = 0;
    uint64_t rest = r->stored;
    for (size_t k = 0; rest != 0 && !r->bytes.failed; k++, rest >>= r->old_bits) {
        uint64_t part = rest & (((uint64_t)1 << r->old_bits) - 1);
        r->bytes.failed |= k >= r->longest || part == 0 || part > r->word_count;
        if (!r->bytes.failed)
            r->run |= (r->to != NULL ? (uint64_t)r->to[part - 1] + 1 : part) << (r->bits * k);
    }
    r->bytes.failed |= r->run <= before;
    r->run = r->bytes.failed ? NO_MORE_RUNS : r->run;
    r->left--;
}

/* Frees the places of words that j holds; its words stay. */
static void end_join(run_join *j)
{
    free(j->to[0]);
    free(j->to[1]);
}

/*
 * Starts reading a and b side by side. Returns 0, or -1 when they were not
 * counted in the same way, hold too many words together, or memory runs out;
 * then j holds nothing.
 */
static int start_join(run_join *j, const side_counts *a, const side_counts *b)
{
    const side_counts *const sides[] = {a, b};
    *j = (run_join){.word_count = a->word_count};
    if (a->order != b->order || (a->words == NULL) != (b->words == NULL))
        return -1;
    if (a->words != NULL) {
        for (int k = 0; k < 2; k++)
            j->to[k] = malloc((sides[k]->word_count + 1) * sizeof *j->to[k]);
        if (j->to[0] != NULL && j->to[1] != NULL)
            j->words = join_words(a->words, a->word_count, b->words, b->word_count, j->to[0], j->to[1], &j->word_count);
    }
    unsigned bits = bits_for(j->word_count);
    if ((a->words != NULL && j->words == NULL) || ((unsigned)a->order + 1) * bits > 64) {
        free(j->words);
        end_join(j);
        return -1;
    }
    for (int k = 0; k < 2; k++) {
        j->readers[k] = (run_reader){.bytes = {sides[k]->table, sides[k]->table_bytes, 0, 0}, .to = j->to[k],
                                     .word_count = sides[k]->word_count, .left = sides[k]->runs,
                                     .longest = (size_t)a->order + 1, .old_bits = bits_for(sides[k]->word_count), .bits = bits};
        next_run(&j->readers[k]);
    }
    return 0;
}

/* Moves j to the next run that either table holds and stores it and its counts. Returns 0 when there is none left. */
static int step_join(run_join *j, uint64_t *run, uint64_t count[2])
{
    run_reader *r = j->readers;
    *run = r[0].run < r[1].run ? r[0].run : r[1].run;
    if (*run == NO_MORE_RUNS)
        return 0;
    for (int k = 0; k < 2; k++) {
        int has = r[k].run == *run;
        count[k] = has ? r[k].count : 0;
        if (has)
            next_run(&r[k]);
    }
    return 1;
}

/* Returns the counts of both sides as one count model with limit, or NULL when they do not fit, are damaged, or memory runs out. */
static count_model_data *join_counts(const side_counts *malware, const side_counts *harmless, size_limit limit, int fixed_names)
{
    run_join j;
    if (start_join(&j, malware, harmless) != 0)
        return NULL;
    count_model_data *data = calloc(1, sizeof *data);
    byte_writer w = {.failed = data == NULL};
    uint64_t run, last = 0, count[2];
    size_t runs = 0;
    for (; !w.failed && step_join(&j, &run, count); last = run, runs++) {
        put_number(&w, run - last);
        put_number(&w, count[0]);
        put_number(&w, count[1]);
    }
    uint64_t *table = w.failed ? NULL : calloc(w.len / 8 + 1, sizeof *table);
    int ok = table != NULL && !j.readers[0].bytes.failed && !j.readers[1].bytes.failed;
    for (size_t i = 0; ok && i < w.len; i++)
        table[i / 8] |= (uint64_t)w.data[i] << (i % 8 * 8);
    free(w.data);
    end_join(&j);
    if (!ok) {
        free(table);
        free(j.words);
        free(data);
        return NULL;
    }
    *data = (count_model_data){.words = j.words, .word_count = j.word_count, .table = table, .table_bytes = w.len, .runs = runs,
                               .order = malware->order, .window = malware->window, .threshold = limit.threshold,
                               .growth = limit.growth, .fixed_names = fixed_names};
    return data;
}

double points_between(size_t in_malware, size_t malware, size_t in_harmless, size_t harmless)
{
    if (in_malware + in_harmless < WORD_PACKAGES)
        return 0.0;
    return log2(((double)in_malware + 0.5) / ((double)malware + 1.0))
           - log2(((double)in_harmless + 0.5) / ((double)harmless + 1.0));
}

/* Returns how many packages of both use each word that a or b holds, as words of their own, or NULL without memory. */
static side_words *join_users(const side_words *a, const side_words *b, uint32_t **of_a, uint32_t **of_b)
{
    side_words *out = calloc(1, sizeof *out);
    uint16_t *to_a = malloc((a->count + 1) * sizeof *to_a), *to_b = malloc((b->count + 1) * sizeof *to_b);
    if (out != NULL && to_a != NULL && to_b != NULL)
        out->words = join_words(a->words, a->count, b->words, b->count, to_a, to_b, &out->count);
    *of_a = out != NULL ? calloc(out->count + 1, sizeof **of_a) : NULL;
    *of_b = out != NULL ? calloc(out->count + 1, sizeof **of_b) : NULL;
    int ok = out != NULL && out->words != NULL && *of_a != NULL && *of_b != NULL;
    for (size_t i = 0; ok && i < a->count; i++)
        (*of_a)[to_a[i]] = a->users[i];
    for (size_t i = 0; ok && i < b->count; i++)
        (*of_b)[to_b[i]] = b->users[i];
    free(to_a);
    free(to_b);
    if (!ok) {
        free(*of_a);
        free(*of_b);
        free_side_words(out);
        return NULL;
    }
    return out;
}

/* Returns the points of all words that have more than 0 and at least limits->least_points, or NULL when memory runs out. */
static word_points_data *join_points(const side_words *malware, const side_words *harmless, const light_limits *limits)
{
    uint32_t *bad, *good;
    side_words *all = join_users(malware, harmless, &bad, &good);
    if (all == NULL)
        return NULL;
    word_points_data *data = calloc(1, sizeof *data);
    double *points = malloc((all->count + 1) * sizeof *points);
    size_t n = 0;
    for (size_t i = 0; points != NULL && i < all->count; i++) {
        double x = points_between(bad[i], malware->packages, good[i], harmless->packages);
        if (x <= 0.0 || x < limits->least_points)
            continue;
        all->words[n] = all->words[i];
        points[n++] = x;
    }
    if (data != NULL && points != NULL)
        data->words = join_words(all->words, n, NULL, 0, NULL, NULL, &data->count);
    free(bad);
    free(good);
    free_side_words(all);
    if (data == NULL || data->words == NULL) {
        free(points);
        free(data);
        return NULL;
    }
    data->points = points;
    data->threshold = limits->points.threshold;
    data->growth = limits->points.growth;
    return data;
}

/* Returns 1 when both files read code in the same way, otherwise 0. */
static int is_same_view(const view_options *a, const view_options *b)
{
    return a->normalise == b->normalise && a->decode == b->decode && a->collapse == b->collapse && a->clean == b->clean
           && a->fixed_names == b->fixed_names;
}

int side_files_join(const side_file *malware, const side_file *harmless, const light_limits *limits, model_file *out)
{
    *out = (model_file){.view = malware->view};
    if (!is_same_view(&malware->view, &harmless->view)) {
        complain("the malware file and the harmless file read code in different ways (--view, --fixed-names or --clean)");
        return -1;
    }
    count_model_data **const parts[KINDS] = {&out->code, &out->commands};
    int ok = 1, has_any = 0;
    for (int kind = 0; kind < KINDS && ok; kind++) {
        if (malware->counts[kind] == NULL || harmless->counts[kind] == NULL)
            continue;
        *parts[kind] = join_counts(malware->counts[kind], harmless->counts[kind], limits->checks[kind],
                                   kind == CODE && malware->view.fixed_names);
        ok = *parts[kind] != NULL;
        has_any = 1;
    }
    if (ok && malware->words != NULL && harmless->words != NULL) {
        out->points = join_points(malware->words, harmless->words, limits);
        ok = out->points != NULL;
        has_any = 1;
    }
    if (!ok || !has_any) {
        model_file_free(out);
        complain(ok ? "the malware file and the harmless file have no check in common"
                    : "the malware file and the harmless file do not fit together (--order), are damaged, or memory ran out");
        return -1;
    }
    return 0;
}

side_counts *side_counts_of(const count_model_data *data, model_side side)
{
    side_counts *out = calloc(1, sizeof *out);
    unsigned char *bytes = malloc(data->table_bytes + 1);
    byte_writer w = {0};
    int ok = out != NULL && bytes != NULL && data->rule_count == 0;
    for (size_t i = 0; ok && i < data->table_bytes; i++)
        bytes[i] = (unsigned char)(data->table[i / 8] >> (i % 8 * 8));
    byte_reader r = {bytes, data->table_bytes, 0, !ok};
    uint64_t run = 0, last = 0;
    for (size_t i = 0; i < data->runs && !r.failed; i++) {
        run += take_number(&r);
        uint64_t count[SIDES];
        count[MALWARE] = take_number(&r);
        count[HARMLESS] = take_number(&r);
        if (r.failed || count[side] == 0)
            continue;
        put_number(&w, run - last);
        put_number(&w, count[side]);
        last = run;
        out->runs++;
    }
    ok = ok && !r.failed && r.at == r.len && !w.failed;
    free(bytes);
    if (ok && data->words != NULL) {
        out->words = join_words(data->words, data->word_count, NULL, 0, NULL, NULL, &out->word_count);
        ok = out->words != NULL;
    } else if (ok) {
        out->word_count = data->word_count;
    }
    if (ok && w.data == NULL)
        ok = (w.data = malloc(1)) != NULL;
    if (!ok) {
        free(w.data);
        free_side_counts(out);
        return NULL;
    }
    out->table = w.data;
    out->table_bytes = w.len;
    out->order = data->order;
    out->window = data->window;
    return out;
}

/* Returns a and b added up, or NULL when they do not fit, are damaged, or memory runs out. */
static side_counts *add_counts(const side_counts *a, const side_counts *b)
{
    run_join j;
    if (start_join(&j, a, b) != 0)
        return NULL;
    side_counts *out = calloc(1, sizeof *out);
    byte_writer w = {.failed = out == NULL};
    uint64_t run, last = 0, count[2];
    size_t runs = 0;
    for (; !w.failed && step_join(&j, &run, count); last = run, runs++) {
        uint64_t sum = count[0] + count[1];
        put_number(&w, run - last);
        put_number(&w, sum < UINT32_MAX ? sum : UINT32_MAX);
    }
    int ok = !w.failed && w.data != NULL && !j.readers[0].bytes.failed && !j.readers[1].bytes.failed;
    end_join(&j);
    if (!ok) {
        free(w.data);
        free(j.words);
        free(out);
        return NULL;
    }
    *out = (side_counts){.words = j.words, .word_count = j.word_count, .table = w.data, .table_bytes = w.len, .runs = runs,
                         .order = a->order, .window = a->window};
    return out;
}

/* Returns the users of a and b added up, or NULL when memory runs out. */
static side_words *add_users(const side_words *a, const side_words *b)
{
    uint32_t *of_a, *of_b;
    side_words *out = join_users(a, b, &of_a, &of_b);
    if (out == NULL)
        return NULL;
    for (size_t i = 0; i < out->count; i++)
        of_a[i] += of_b[i];
    free(of_b);
    out->users = of_a;
    out->packages = a->packages + b->packages;
    return out;
}

int side_files_merge(side_file *f, const side_file *more)
{
    if (f->side != more->side || !is_same_view(&f->view, &more->view)) {
        complain("only files of the same side that read code in the same way can be merged");
        return -1;
    }
    for (int kind = 0; kind < KINDS; kind++) {
        if ((f->counts[kind] == NULL) != (more->counts[kind] == NULL)) {
            complain("only files that count the same things can be merged; one of these has no %s",
                     kind == CODE ? "JavaScript" : "install commands");
            return -1;
        }
        if (f->counts[kind] == NULL)
            continue;
        side_counts *sum = add_counts(f->counts[kind], more->counts[kind]);
        if (sum == NULL) {
            complain("the files do not fit together (--order), are damaged, or memory ran out");
            return -1;
        }
        free_side_counts(f->counts[kind]);
        f->counts[kind] = sum;
    }
    if (f->words != NULL && more->words != NULL) {
        side_words *sum = f->words->packages + more->words->packages <= UINT32_MAX ? add_users(f->words, more->words) : NULL;
        if (sum == NULL) {
            complain("the files hold too many packages or telling words, or memory ran out");
            return -1;
        }
        free_side_words(f->words);
        f->words = sum;
    }
    for (size_t i = 0; i < more->maps.count; i++)
        if (behaviour_push(&f->maps, &more->maps.items[i]) != 0) {
            complain("out of memory");
            return -1;
        }
    if (f->rules == NULL && more->rules != NULL) {
        size_t len = strlen(more->rules) + 1;
        f->rules = malloc(len);
        if (f->rules == NULL) {
            complain("out of memory");
            return -1;
        }
        memcpy(f->rules, more->rules, len);
    }
    f->limit_count = f->usual = 0;
    f->partner = 0;
    return 0;
}
