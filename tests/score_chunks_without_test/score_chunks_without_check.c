#include "scanner.h"

#include <float.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_QUERIES 128
#define MAX_GROUPS  32

/* The query chunks and the files that own their bytes. */
typedef struct {
    file_list files;
    const file_chunk *chunks[MAX_QUERIES];
    size_t count;
} query_set;

/* One way of loading the references. */
typedef struct {
    size_t candidates;
    int exact;
    size_t threads;
} config;

/* Scores and per-group rows of every query against one set. */
typedef struct {
    chunk_score out[MAX_QUERIES];
    double rows[MAX_QUERIES * MAX_GROUPS];
} result;

static int checks;
static int failures;

/* Counts one condition and prints it when it does not hold, up to 20 times. */
static void check(int cond, const char *what, const char *detail, config c)
{
    checks++;
    if (cond)
        return;
    if (failures++ < 20)
        printf("FAIL %s: %s (candidates %zu, exact %d, threads %zu)\n", what, detail, c.candidates, c.exact,
               c.threads);
}

/* Loads the references in base/sub as config c says, ending the program when that fails. */
static void load(reference_set *set, const char *base, const char *sub, config c)
{
    char dir[1024];
    view_options view = {0};
    snprintf(dir, sizeof dir, "%s/%s", base, sub);
    if (load_references_ex(set, dir, c.threads, c.candidates, 0, &view, c.exact) != 0
        || set->group_count > MAX_GROUPS) {
        printf("FAIL cannot load %s\n", dir);
        exit(2);
    }
}

/* Returns the index of text in list[0..count), or SIZE_MAX. */
static size_t find_text(char *const *list, size_t count, const char *text)
{
    for (size_t i = 0; i < count; i++)
        if (strcmp(list[i], text) == 0)
            return i;
    return SIZE_MAX;
}

/*
 * Scores the queries against full with hidden applied to every one of them,
 * in slices of step chunks so that step below the thread count takes the
 * split path.
 */
static void score_hidden(reference_set *full, const query_set *q, ref_holder hidden, size_t step, result *r)
{
    ref_holder per_chunk[MAX_QUERIES];
    for (size_t i = 0; i < q->count; i++)
        per_chunk[i] = hidden;
    for (size_t at = 0; at < q->count; at += step) {
        size_t n = q->count - at < step ? q->count - at : step;
        if (score_chunks_without(full, q->chunks + at, n, per_chunk + at, r->out + at,
                                 r->rows + at * full->group_count, NULL) != 0)
            exit(2);
    }
}

/*
 * Checks that scoring full under hidden gives the distances of the set in
 * base/sub, from which those files were physically removed: the same lowest
 * NCD per query and the same distance per group name.
 */
static void compare(reference_set *full, const query_set *q, ref_holder hidden, const char *base, const char *sub,
                    config c)
{
    static result got, one, want;
    reference_set less;
    load(&less, base, sub, c);
    score_hidden(full, q, hidden, q->count, &got);
    score_hidden(full, q, hidden, 1, &one);
    if (score_chunks(&less, q->chunks, q->count, want.out, want.rows, NULL) != 0)
        exit(2);
    for (size_t g = 0; g < less.group_count; g++)
        check(find_text(full->group_names, full->group_count, less.group_names[g]) != SIZE_MAX,
              "every group of the copy is in the full set", less.group_names[g], c);
    for (size_t i = 0; i < q->count; i++) {
        char detail[256];
        snprintf(detail, sizeof detail, "%s, query %zu, full %.6f, copy %.6f", sub, i, got.out[i].ncd,
                 want.out[i].ncd);
        check(got.out[i].ncd == want.out[i].ncd, "lowest NCD equals the physical copy", detail, c);
        check(one.out[i].ncd == got.out[i].ncd && one.out[i].ref == got.out[i].ref,
              "split path equals batch path", detail, c);
        for (size_t g = 0; g < full->group_count; g++) {
            size_t h = find_text(less.group_names, less.group_count, full->group_names[g]);
            double expect = h == SIZE_MAX ? DBL_MAX : want.rows[i * less.group_count + h];
            double have = got.rows[i * full->group_count + g];
            snprintf(detail, sizeof detail, "%s, query %zu, group %s, full %g, copy %g", sub, i,
                     full->group_names[g], have, expect);
            check(have == expect, "group distance equals the physical copy", detail, c);
            check(one.rows[i * full->group_count + g] == have, "split path group equals batch path", detail, c);
        }
    }
    free_references(&less);
}

/* Checks the group and package name every file of the flat and the shape sets is given. */
static void check_labels(const char *base)
{
    static const struct {
        const char *path, *group, *name;
    } flat[] = {
        {"/flat/@scope@tool@1.0.0/", "scope/tool", "scope/tool"},
        {"/flat/@scope_tool@1.1.0/", "scope/tool", "scope/tool"},
        {"/flat/Upper@1.0.0/", "upper", "upper"},
        {"/flat/alpha@2.0.0/", "alpha", "alpha"},
        {"/flat/plainfolder/", "plainfolder", "plainfolder"},
        {"/flat/loose.js", "loose.js", "loose.js"},
        {"/shape/s1/a@1.0.0/", "s1", "a"},
        {"/shape/s2/a@2.0.0/", "s2", "a"},
        {"/shape/s2/c@1.0.0/", "s2", "c"},
    };
    config c = {0, 0, 1};
    reference_set sets[2];
    load(&sets[0], base, "flat", c);
    load(&sets[1], base, "shape", c);
    for (size_t e = 0; e < sizeof flat / sizeof flat[0]; e++) {
        size_t seen = 0;
        for (size_t s = 0; s < 2; s++) {
            for (size_t i = 0; i < sets[s].files.count; i++) {
                if (strstr(sets[s].files.items[i].path, flat[e].path) == NULL)
                    continue;
                seen++;
                ref_holder h = sets[s].file_holder[i];
                check(strcmp(sets[s].group_names[h.group], flat[e].group) == 0, "group label", flat[e].path, c);
                check(strcmp(sets[s].names[h.name], flat[e].name) == 0, "name label", flat[e].path, c);
            }
        }
        check(seen > 0, "labelled file was loaded", flat[e].path, c);
    }
    check(sets[0].name_count == 11 && sets[0].group_count == 11, "the flat set has 11 names and 11 groups", "flat", c);
    check(sets[1].name_count == 4 && sets[1].group_count == 3, "the shape set has 4 names in 3 groups", "shape", c);
    check(sets[0].package_count == 13, "the flat set has 13 packages", "flat", c);
    free_references(&sets[0]);
    free_references(&sets[1]);
}

/* Checks every hidden name of the flat set, and hidden NULL or nothing, under config c. */
static void check_flat(const char *base, const query_set *q, config c)
{
    static result plain, none;
    reference_set full;
    load(&full, base, "flat", c);
    check(full.candidates == c.candidates, "the prefilter is on exactly when asked", "flat", c);
    for (size_t n = 0; n < full.name_count; n++) {
        char sub[512];
        snprintf(sub, sizeof sub, "flat_without/%s", full.names[n]);
        for (char *p = sub + strlen("flat_without/"); *p; p++)
            if (*p == '/')
                *p = '+';
        compare(&full, q, (ref_holder){SIZE_MAX, n}, base, sub, c);
    }
    if (score_chunks(&full, q->chunks, q->count, plain.out, plain.rows, NULL) != 0
        || score_chunks_without(&full, q->chunks, q->count, NULL, none.out, none.rows, NULL) != 0)
        exit(2);
    for (size_t i = 0; i < q->count; i++)
        check(plain.out[i].ncd == none.out[i].ncd && plain.out[i].ref == none.out[i].ref,
              "hidden NULL equals score_chunks", "out", c);
    check(memcmp(plain.rows, none.rows, q->count * full.group_count * sizeof *plain.rows) == 0,
          "hidden NULL equals score_chunks", "rows", c);
    score_hidden(&full, q, (ref_holder){SIZE_MAX, SIZE_MAX}, q->count, &none);
    for (size_t i = 0; i < q->count; i++)
        check(plain.out[i].ncd == none.out[i].ncd && plain.out[i].ref == none.out[i].ref,
              "hiding nothing equals score_chunks", "out", c);
    free_references(&full);
}

/*
 * Checks that the file two packages share stays visible when one of them is
 * hidden and gives only the other package's group its distance.
 */
static void check_shared(const char *base, config c)
{
    reference_set full;
    load(&full, base, "flat", c);
    char path[1024];
    snprintf(path, sizeof path, "%s/flat/shared-a@1.0.0/common.js", base);
    chunk_list chunks;
    if (split_file(path, &chunks) != 0)
        exit(2);
    const file_chunk *chunk = &chunks.chunks[0];
    size_t a = find_text(full.names, full.name_count, "shared-a");
    size_t b = find_text(full.names, full.name_count, "shared-b");
    size_t ga = find_text(full.group_names, full.group_count, "shared-a");
    size_t gb = find_text(full.group_names, full.group_count, "shared-b");
    if (a == SIZE_MAX || b == SIZE_MAX || ga == SIZE_MAX || gb == SIZE_MAX)
        exit(2);
    const size_t hide[2] = {a, b};
    const size_t hidden_group[2] = {ga, gb};
    const size_t left_group[2] = {gb, ga};
    for (int i = 0; i < 2; i++) {
        ref_holder h = {SIZE_MAX, hide[i]};
        chunk_score out;
        double row[MAX_GROUPS];
        if (score_chunks_without(&full, &chunk, 1, &h, &out, row, NULL) != 0)
            exit(2);
        check(out.ncd < 0.2 && (!c.exact || out.ncd == 0.0), "the shared chunk stays visible", "common.js", c);
        check(row[left_group[i]] == out.ncd, "the other holder's group gets the distance", "common.js", c);
        check(row[hidden_group[i]] == DBL_MAX, "the hidden holder's group is DBL_MAX", "common.js", c);
    }
    free_chunks(&chunks);
    free_references(&full);
}

/* Checks hiding by group, by name and by both in the <shape>/<name>@<version> layout. */
static void check_shape(const char *base, const query_set *q, config c)
{
    reference_set full;
    load(&full, base, "shape", c);
    char sub[512];
    for (size_t g = 0; g < full.group_count; g++) {
        snprintf(sub, sizeof sub, "without_group/%s", full.group_names[g]);
        compare(&full, q, (ref_holder){g, SIZE_MAX}, base, sub, c);
    }
    for (size_t n = 0; n < full.name_count; n++) {
        snprintf(sub, sizeof sub, "without_name/%s", full.names[n]);
        compare(&full, q, (ref_holder){SIZE_MAX, n}, base, sub, c);
    }
    for (size_t i = 0; i < full.files.count; i++) {
        ref_holder h = full.file_holder[i];
        snprintf(sub, sizeof sub, "without_both/%s+%s", full.group_names[h.group], full.names[h.name]);
        compare(&full, q, h, base, sub, c);
    }
    free_references(&full);
}

/* Checks that hiding the only name or group there is leaves no reference at all. */
static void check_all_hidden(const char *base, const query_set *q, config c)
{
    static result r;
    reference_set set;
    load(&set, base, "single", c);
    const ref_holder all[] = {{SIZE_MAX, 0}, {0, SIZE_MAX}};
    check(set.name_count == 1 && set.group_count == 1, "one name and one group", "single", c);
    for (size_t h = 0; h < 2; h++) {
        const size_t steps[] = {1, MAX_QUERIES};
        for (size_t s = 0; s < 2; s++) {
            score_hidden(&set, q, all[h], steps[s], &r);
            for (size_t i = 0; i < q->count; i++)
                check(r.out[i].ncd == DBL_MAX && r.out[i].ref == SIZE_MAX && r.rows[i] == DBL_MAX,
                      "hiding everything gives {DBL_MAX, SIZE_MAX}", "single", c);
        }
    }
    free_references(&set);
}

/*
 * Checks that score_chunks_without() equals loading the references without
 * the hidden files. argv[1] is this test's folder. Exits with 0 when every
 * check holds.
 */
int main(int argc, char **argv)
{
    if (argc != 2)
        return 2;
    static query_set q;
    char dir[1024];
    snprintf(dir, sizeof dir, "%s/queries", argv[1]);
    if (collect_files(&q.files, dir) != 0)
        return 2;
    for (size_t i = 0; i < q.files.count; i++)
        for (size_t j = 0; j < q.files.items[i].chunks.count && q.count < MAX_QUERIES; j++)
            q.chunks[q.count++] = &q.files.items[i].chunks.chunks[j];
    printf("queries %zu\n", q.count);

    check_labels(argv[1]);
    const size_t candidates[] = {0, 4};
    const size_t threads[] = {1, 4};
    for (size_t p = 0; p < 2; p++) {
        for (int exact = 0; exact < 2; exact++) {
            for (size_t t = 0; t < 2; t++) {
                config c = {candidates[p], exact, threads[t]};
                int before = failures;
                check_flat(argv[1], &q, c);
                check_shared(argv[1], c);
                check_shape(argv[1], &q, c);
                if (c.candidates == 0) {
                    check_all_hidden(argv[1], &q, c);
                } else {
                    c.candidates = 1;
                    check_all_hidden(argv[1], &q, c);
                }
                printf("candidates %zu, exact %d, threads %zu: %d failures\n", candidates[p], exact, threads[t],
                       failures - before);
            }
        }
    }
    free_files(&q.files);
    printf("checks %d, failures %d\n", checks, failures);
    return failures != 0;
}
