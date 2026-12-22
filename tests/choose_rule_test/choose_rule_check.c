#include "decide.h"

#include <stdio.h>

enum { R1, R2, R3, R5, M2, M3, M5 };

/* One hand-made set of measurements and the rule choose_rule() must pick from them. */
typedef struct {
    const char *what;
    size_t caught[RULE_COUNT];
    size_t flagged[RULE_COUNT];
    size_t malware;
    size_t benign;
    double tolerance;
    size_t expect;
} rule_case;

static const rule_case cases[] = {
    {"a rule that loses exactly the tolerance is allowed",
     {200, 198, 0, 0, 0, 0, 0}, {10, 2, 0, 0, 0, 0, 0}, 200, 100, 1.0, R2},
    {"a rule that loses one package more is not",
     {200, 197, 0, 0, 0, 0, 0}, {10, 2, 0, 0, 0, 0, 0}, 200, 100, 1.0, R1},
    {"exactly the tolerance out of 300",
     {300, 297, 0, 0, 0, 0, 0}, {10, 2, 0, 0, 0, 0, 0}, 300, 100, 1.0, R2},
    {"exactly a tolerance of 0.1 points",
     {1000, 999, 0, 0, 0, 0, 0}, {10, 2, 0, 0, 0, 0, 0}, 1000, 100, 0.1, R2},
    {"just over a tolerance of 0.1 points",
     {1000, 998, 0, 0, 0, 0, 0}, {10, 2, 0, 0, 0, 0, 0}, 1000, 100, 0.1, R1},
    {"the fewest false alarms wins",
     {100, 100, 100, 100, 100, 100, 100}, {9, 8, 7, 3, 6, 5, 4}, 100, 100, 1.0, R5},
    {"a tie on false alarms goes to the smaller k",
     {100, 0, 100, 0, 100, 0, 0}, {9, 9, 2, 9, 2, 9, 9}, 100, 100, 1.0, M2},
    {"a tie on false alarms and k goes to the higher recall",
     {100, 99, 0, 0, 100, 0, 0}, {9, 2, 9, 9, 2, 9, 9}, 100, 100, 1.0, M2},
    {"a full tie goes to the earlier rule",
     {100, 100, 0, 0, 100, 0, 0}, {9, 2, 9, 9, 2, 9, 9}, 100, 100, 1.0, R2},
    {"R1 wins a tie on false alarms through its k",
     {100, 100, 100, 100, 100, 100, 100}, {5, 5, 5, 5, 5, 5, 5}, 100, 100, 1.0, R1},
    {"nothing else qualifies, so R1",
     {100, 50, 40, 10, 60, 50, 20}, {50, 0, 0, 0, 0, 0, 0}, 100, 100, 1.0, R1},
    {"a rule with more recall than R1 qualifies",
     {90, 95, 0, 0, 0, 0, 0}, {9, 2, 0, 0, 0, 0, 0}, 100, 100, 0.0, R2},
    {"tolerance 100 takes the fewest false alarms",
     {100, 80, 60, 0, 70, 50, 40}, {9, 8, 7, 1, 6, 5, 4}, 100, 100, 100.0, R5},
    {"no malware packages gives R1",
     {0, 0, 0, 0, 0, 0, 0}, {9, 2, 0, 0, 0, 0, 0}, 0, 100, 1.0, R1},
    {"no benign packages gives R1",
     {100, 100, 100, 100, 100, 100, 100}, {0, 0, 0, 0, 0, 0, 0}, 100, 0, 1.0, R1},
};

/* Runs every case through choose_rule() and exits with 0 when all picks match. */
int main(void)
{
    int failures = 0;
    size_t total = sizeof cases / sizeof cases[0];
    for (size_t i = 0; i < total; i++) {
        const rule_case *c = &cases[i];
        rule_counts counts[RULE_COUNT];
        for (size_t r = 0; r < RULE_COUNT; r++)
            counts[r] = (rule_counts){c->caught[r], 0, c->flagged[r]};
        size_t got = choose_rule(counts, c->malware, c->benign, c->tolerance);
        if (got == c->expect)
            continue;
        failures++;
        printf("FAIL %s: chose %s, expected %s\n", c->what, decision_rules[got].name, decision_rules[c->expect].name);
    }
    printf("checks %zu, failures %d\n", total, failures);
    return failures != 0;
}
