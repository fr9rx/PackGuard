#include "decide.h"

#include <stdio.h>
#include <stdlib.h>

#define OFF 4u

/* One hand-made set of measurements over four candidates and what choose_ast_threshold() must pick. */
typedef struct {
    const char *what;
    ast_counts base;
    ast_counts with[OFF];
    size_t malware;
    size_t benign;
    double tolerance;
    size_t expect;
} ast_case;

static const ast_case cases[] = {
    {"nothing qualifies", {50, 2}, {{60, 4}, {70, 5}, {80, 9}, {90, 20}}, 100, 100, 1.0, OFF},
    {"nothing improves", {50, 2}, {{50, 2}, {50, 2}, {50, 3}, {50, 3}}, 100, 100, 1.0, OFF},
    {"the only gain costs too much", {50, 2}, {{50, 2}, {50, 3}, {55, 4}, {60, 5}}, 100, 100, 1.0, OFF},
    {"the highest recall that qualifies", {50, 2}, {{51, 2}, {55, 3}, {53, 3}, {90, 10}}, 100, 100, 1.0, 1},
    {"a tie goes to the lower threshold", {50, 2}, {{50, 2}, {55, 2}, {55, 3}, {55, 3}}, 100, 100, 1.0, 1},
    {"the exact limit qualifies", {50, 2}, {{50, 2}, {60, 3}, {70, 4}, {80, 5}}, 100, 100, 1.0, 1},
    {"one package more than the limit does not", {50, 6}, {{55, 9}, {90, 10}, {95, 11}, {99, 12}}, 300, 300, 1.0, 0},
    {"exactly a limit of 0.1 points", {50, 2}, {{55, 3}, {60, 4}, {65, 4}, {70, 5}}, 1000, 1000, 0.1, 0},
    {"tolerance 0 allows no new false alarm", {50, 2}, {{52, 2}, {60, 3}, {70, 3}, {80, 3}}, 100, 100, 0.0, 0},
    {"tolerance 100 takes the highest recall", {50, 0}, {{60, 10}, {70, 50}, {99, 90}, {99, 100}}, 100, 100, 100.0, 2},
    {"no malware packages gives off", {0, 0}, {{0, 0}, {0, 0}, {0, 0}, {0, 0}}, 0, 100, 1.0, OFF},
    {"no benign packages gives off", {50, 0}, {{60, 0}, {70, 0}, {80, 0}, {90, 0}}, 100, 0, 1.0, OFF},
};

/*
 * Runs every case through choose_ast_threshold(), checks that no candidate
 * gives off and that ast_candidate() returns what its two-decimal text reads
 * back as, and exits with 0 when all match.
 */
int main(void)
{
    int failures = 0;
    size_t total = sizeof cases / sizeof cases[0];
    for (size_t i = 0; i < total; i++) {
        const ast_case *c = &cases[i];
        size_t got = choose_ast_threshold(&c->base, c->with, OFF, c->malware, c->benign, c->tolerance);
        if (got == c->expect)
            continue;
        failures++;
        printf("FAIL %s: chose %zu, expected %zu\n", c->what, got, c->expect);
    }
    ast_counts base = {1, 1};
    total++;
    if (choose_ast_threshold(&base, &base, 0, 10, 10, 1.0) != 0) {
        failures++;
        printf("FAIL no candidates\n");
    }
    for (size_t i = 0; i < AST_CANDIDATES; i++) {
        char text[8];
        snprintf(text, sizeof text, "%.2f", ast_candidate(i));
        total++;
        if (strtod(text, NULL) != ast_candidate(i)) {
            failures++;
            printf("FAIL candidate %zu does not read back from %s\n", i, text);
        }
    }
    total++;
    if (ast_candidate(0) != 0.10 || ast_candidate(5) != 0.35 || ast_candidate(AST_CANDIDATES - 1) != 0.65) {
        failures++;
        printf("FAIL the candidates do not run from 0.10 to 0.65\n");
    }
    printf("checks %zu, failures %d\n", total, failures);
    return failures != 0;
}
