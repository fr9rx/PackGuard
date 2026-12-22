#include "decide.h"

#include <float.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static int checks;
static int failures;

/* Counts one condition and prints it when it does not hold. */
static void check(int cond, const char *what, const char *detail)
{
    checks++;
    if (cond)
        return;
    failures++;
    printf("FAIL %s: %s\n", what, detail);
}

/*
 * Checks rule_distance() for every rule against hand-computed values, and
 * find_rule()'s names. Exits with 0 when every check holds.
 */
int main(void)
{
    static const double near[5] = {0.1, 0.2, 0.4, 0.5, 0.8};
    static const struct {
        const char *name;
        size_t k;
        int mean;
        double expect;
    } rules[] = {
        {"R1", 1, 0, 0.1},  {"R2", 2, 0, 0.2},       {"R3", 3, 0, 0.4}, {"R5", 5, 0, 0.8},
        {"M2", 2, 1, 0.15}, {"M3", 3, 1, 0.7 / 3.0}, {"M5", 5, 1, 0.4},
    };
    for (size_t i = 0; i < sizeof rules / sizeof rules[0]; i++) {
        const char *name = rules[i].name;
        const decision_rule *r = find_rule(name);
        check(r != NULL, "find_rule knows the rule", name);
        if (r == NULL)
            continue;
        check(r == &decision_rules[i], "rules are in the order R1 R2 R3 R5 M2 M3 M5", name);
        check(r->k == rules[i].k && r->mean == rules[i].mean, "k and statistic", name);
        check(fabs(rule_distance(r, near, 5) - rules[i].expect) < 1e-12, "distance over 5 groups", name);
        check(fabs(rule_distance(r, near, r->k) - rules[i].expect) < 1e-12, "distance over exactly k groups", name);
        check(rule_distance(r, near, r->k - 1) == DBL_MAX, "fewer than k groups gives DBL_MAX", name);
        check(rule_distance(r, NULL, 0) == DBL_MAX, "no groups gives DBL_MAX", name);
    }
    static const char *const unknown[] = {"", "R4", "r1", "R", "R10", "M1"};
    for (size_t i = 0; i < sizeof unknown / sizeof unknown[0]; i++)
        check(find_rule(unknown[i]) == NULL, "unknown rule name gives NULL", unknown[i]);
    printf("checks %d, failures %d\n", checks, failures);
    return failures != 0;
}
