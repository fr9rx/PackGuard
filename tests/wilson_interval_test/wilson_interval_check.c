#include "decide.h"

#include <math.h>
#include <stdio.h>

static int checks;
static int failures;

/* Counts one interval and prints it when cond does not hold, up to 5 times. */
static void check(int cond, size_t hits, size_t total, double low, double high)
{
    checks++;
    if (cond)
        return;
    if (failures++ < 5)
        printf("FAIL %zu/%zu: %.17g .. %.17g (as written to calibration.json: %.3f .. %.3f)\n", hits, total, low,
               high, low, high);
}

/*
 * Checks wilson_interval() against hand-computed intervals (z = 1.96) and its
 * bounds for 0 and all hits. Exits with 0 when every check holds.
 */
int main(void)
{
    static const struct {
        size_t hits, total;
        double low, high, within;
    } known[] = {
        {33, 600, 3.94, 7.62, 0.005},
        {1802, 1846, 96.8, 98.2, 0.05},
        {0, 10, 0.0, 27.754, 0.001},
        {10, 10, 72.246, 100.0, 0.001},
        {5, 10, 23.659, 76.341, 0.001},
        {0, 0, 0.0, 0.0, 0.0},
    };
    double low, high;
    for (size_t i = 0; i < sizeof known / sizeof known[0]; i++) {
        low = high = -1.0;
        wilson_interval(known[i].hits, known[i].total, &low, &high);
        check(fabs(low - known[i].low) <= known[i].within && fabs(high - known[i].high) <= known[i].within,
              known[i].hits, known[i].total, low, high);
    }
    for (size_t n = 1; n <= 5000; n++) {
        const size_t ends[] = {0, n};
        for (size_t e = 0; e < 2; e++) {
            wilson_interval(ends[e], n, &low, &high);
            check(low >= 0.0 && high <= 100.0 && low <= high, ends[e], n, low, high);
        }
    }
    printf("checks %d, failures %d\n", checks, failures);
    return failures != 0;
}
