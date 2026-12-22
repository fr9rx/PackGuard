#include "scanner.h"

#include <float.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define THREADS 4
#define MANY    12
#define GROUPS  32

static int checks;
static int failures;

/* Counts one condition and prints it when it does not hold. */
static void check(int cond, const char *what, size_t candidates)
{
    checks++;
    if (cond)
        return;
    failures++;
    printf("FAIL %s (candidates %zu)\n", what, candidates);
}

/* Returns the index of the group called name in set, or SIZE_MAX. */
static size_t group_of(const reference_set *set, const char *name)
{
    for (size_t g = 0; g < set->group_count; g++)
        if (strcmp(set->group_names[g], name) == 0)
            return g;
    return SIZE_MAX;
}

/*
 * Scores the target chunk, identical to group A's reference, with candidates
 * through score_chunk() and both paths of score_chunks(). Stores group A, B
 * and C's distances in abc and checks that all three calls agree.
 */
static void run(const char *refs, const file_chunk *chunk, size_t candidates, double *abc)
{
    view_options view = {0};
    reference_set set;
    if (load_references_ex(&set, refs, THREADS, candidates, 1, &view, 1) != 0) {
        check(0, "references load", candidates);
        return;
    }
    size_t a = group_of(&set, "groupA"), b = group_of(&set, "groupB"), c = group_of(&set, "groupC");
    check(a != SIZE_MAX && b != SIZE_MAX && c != SIZE_MAX && set.group_count <= GROUPS, "groups A, B and C exist",
          candidates);
    check(set.candidates == candidates, "the prefilter is on exactly when asked", candidates);

    chunk_score one;
    double groups[GROUPS];
    check(score_chunk(&set, chunk, &one, groups) == 0, "score_chunk succeeds", candidates);
    check(one.ncd == 0.0 && one.ref < set.count, "out is distance 0", candidates);
    check(one.ref < set.count && set.refs[one.ref].holder.group == a, "out is a reference in group A", candidates);
    check(groups[a] == 0.0, "group A is exactly 0", candidates);
    check(groups[b] > 0.0 && groups[b] < 0.7, "group B is finite, above 0 and below 0.7", candidates);
    abc[0] = groups[a];
    abc[1] = groups[b];
    abc[2] = groups[c];

    chunk_score alone;
    check(score_chunk(&set, chunk, &alone, NULL) == 0 && alone.ncd == 0.0 && alone.ref == one.ref,
          "without group_best the exact hit gives the same out", candidates);

    const file_chunk *chunks[MANY];
    for (size_t i = 0; i < MANY; i++)
        chunks[i] = chunk;
    const size_t counts[] = {1, THREADS - 1, THREADS, MANY};
    for (size_t n = 0; n < sizeof counts / sizeof counts[0]; n++) {
        chunk_score out[MANY];
        double rows[MANY * GROUPS];
        check(score_chunks(&set, chunks, counts[n], out, rows, NULL) == 0, "score_chunks succeeds", candidates);
        for (size_t i = 0; i < counts[n]; i++) {
            check(out[i].ncd == one.ncd && out[i].ref == one.ref, "score_chunks out equals score_chunk", candidates);
            check(memcmp(rows + i * set.group_count, groups, set.group_count * sizeof *groups) == 0,
                  "score_chunks group rows equal score_chunk", candidates);
        }
    }
    printf("candidates %zu: %zu references, A %.4f, B %.4f, C %.4f\n", candidates, set.count, abc[0], abc[1],
           abc[2] == DBL_MAX ? -1.0 : abc[2]);
    free_references(&set);
}

/*
 * Checks that a chunk identical to a reference in group A still gets the
 * distances of the other groups, with and without the prefilter. argv[1] is
 * this test's folder. Exits with 0 when every check holds.
 */
int main(int argc, char **argv)
{
    if (argc != 2)
        return 2;
    char refs[1024], target[1024];
    snprintf(refs, sizeof refs, "%s/refs", argv[1]);
    snprintf(target, sizeof target, "%s/targets/target.js", argv[1]);
    chunk_list chunks;
    if (split_file(target, &chunks) != 0 || chunks.count != 1)
        return 2;

    double exact[3], small[3], wide[3];
    run(refs, &chunks.chunks[0], 0, exact);
    run(refs, &chunks.chunks[0], 3, small);
    run(refs, &chunks.chunks[0], 12, wide);
    check(exact[2] < DBL_MAX && exact[2] > exact[1], "group C is finite and larger than B", 0);
    check(wide[2] < DBL_MAX && wide[2] > wide[1], "group C is finite and larger than B", 12);
    check(memcmp(exact, wide, sizeof exact) == 0, "12 candidates give the exact distances", 12);
    check(exact[0] == small[0] && exact[1] == small[1], "3 candidates give the same A and B", 3);

    free_chunks(&chunks);
    printf("checks %d, failures %d\n", checks, failures);
    return failures != 0;
}
