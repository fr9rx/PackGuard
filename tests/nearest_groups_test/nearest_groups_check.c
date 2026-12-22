#include "decide.h"

#include <float.h>
#include <stdint.h>
#include <stdio.h>

#define SLOTS 8

/* One group_best list, how many groups are asked for and which indexes must come back. */
typedef struct {
    const char *what;
    double best[SLOTS];
    size_t count;
    size_t k;
    size_t expect_n;
    size_t expect[SLOTS];
} near_case;

static const near_case cases[] = {
    {"closest first", {0.9, 0.1, 0.5}, 3, 3, 3, {1, 2, 0}},
    {"only k of them", {0.9, 0.1, 0.5}, 3, 2, 2, {1, 2}},
    {"ties take the lower index first", {0.5, 0.2, 0.5, 0.2, 0.2}, 5, 5, 5, {1, 3, 4, 0, 2}},
    {"a tie cut by k", {0.3, 0.3, 0.3}, 3, 2, 2, {0, 1}},
    {"all equal at 0", {0.0, 0.0, 0.0, 0.0}, 4, 4, 4, {0, 1, 2, 3}},
    {"DBL_MAX groups are left out", {DBL_MAX, 0.4, DBL_MAX, 0.2, DBL_MAX}, 5, 5, 2, {3, 1}},
    {"nothing scored", {DBL_MAX, DBL_MAX}, 2, 5, 0, {0}},
    {"k larger than the group count", {0.2, 0.1}, 2, 5, 2, {1, 0}},
    {"k of 0", {0.2, 0.1}, 2, 0, 0, {0}},
    {"no groups", {0}, 0, 5, 0, {0}},
    {"distances above 1", {1.02, 1.01}, 2, 2, 2, {1, 0}},
};

/*
 * Runs every case through nearest_groups(), also checking that nothing past
 * the returned entries is written. Exits with 0 when every case matches.
 */
int main(void)
{
    int failures = 0;
    size_t total = sizeof cases / sizeof cases[0];
    for (size_t i = 0; i < total; i++) {
        const near_case *c = &cases[i];
        size_t got[SLOTS];
        for (size_t s = 0; s < SLOTS; s++)
            got[s] = SIZE_MAX;
        size_t n = nearest_groups(c->best, c->count, c->k, got);
        int ok = n == c->expect_n;
        for (size_t s = 0; ok && s < SLOTS; s++)
            ok = got[s] == (s < n ? c->expect[s] : SIZE_MAX);
        if (ok)
            continue;
        failures++;
        printf("FAIL %s: %zu returned\n", c->what, n);
    }
    printf("checks %zu, failures %d\n", total, failures);
    return failures != 0;
}
