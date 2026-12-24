#include "../../experiments/v15/src/context_model.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ALPHABET 23u
#define LENGTH 20000u

static int failures;

/* Prints one PASS or FAIL line and counts a failure. */
static void check(const char *name, int ok)
{
    printf("%s %s\n", ok ? "PASS" : "FAIL", name);
    if (!ok)
        failures++;
}

/* Returns the next value of a small fixed pseudo-random sequence. */
static uint32_t next_random(uint32_t *state)
{
    *state = *state * 1664525u + 1013904223u;
    return *state >> 16;
}

/* Returns the largest distance from 1 of the summed probabilities of all symbols after the last symbols of s. */
static double worst_sum(const context_model *m, uint16_t *s, size_t at)
{
    double sum[MODEL_MAX_ORDER + 1] = {0}, p[MODEL_MAX_ORDER + 1], worst = 0;
    uint16_t kept = s[at];
    int positive = 1;
    for (uint32_t x = 0; x < m->alphabet; x++) {
        s[at] = (uint16_t)x;
        symbol_probability(m, s, at, p);
        for (size_t k = 0; k <= MODEL_MAX_ORDER; k++) {
            sum[k] += p[k];
            positive &= p[k] > 0;
        }
    }
    s[at] = kept;
    for (size_t k = 0; k <= MODEL_MAX_ORDER; k++)
        if (fabs(sum[k] - 1) > worst)
            worst = fabs(sum[k] - 1);
    return positive ? worst : 1;
}

/* Checks symbol_probability() on an empty model, a hand-counted one and a large random one. */
int main(void)
{
    context_model m;
    double p[MODEL_MAX_ORDER + 1];
    uint16_t abab[] = {0, 1, 0, 1, 0};

    check("an empty alphabet is refused", model_init(&m, 0) == -1);
    check("a model starts", model_init(&m, 4) == 0);
    symbol_probability(&m, abab, 2, p);
    check("an empty model gives every symbol the same probability", p[0] == 0.25 && p[MODEL_MAX_ORDER] == 0.25);

    check("counting works", model_count(&m, abab, 5) == 0 && m.symbols == 5);
    symbol_probability(&m, abab, 1, p);
    double p0 = (2 + 2 * 0.25) / (5 + 2);
    double p1 = (2 + 1 * p0) / (2 + 1);
    check("order 0 is the value counted by hand", fabs(p[0] - p0) < 1e-12);
    check("order 1 is the value counted by hand", fabs(p[1] - p1) < 1e-12);
    check("orders beyond the start repeat the last one", p[2] == p[1] && p[MODEL_MAX_ORDER] == p[1]);
    uint16_t unseen[] = {3, 3, 1};
    symbol_probability(&m, unseen, 2, p);
    check("a context never seen passes the shorter one on", p[1] == p[0] && p[MODEL_MAX_ORDER] == p[0]);
    model_free(&m);

    uint16_t *s = malloc(LENGTH * sizeof *s);
    uint32_t state = 7;
    for (size_t i = 0; i < LENGTH; i++)
        s[i] = (uint16_t)(i > 4 && next_random(&state) % 4 ? s[i - 5] : next_random(&state) % (ALPHABET - 2));
    check("a large model counts", model_init(&m, ALPHABET) == 0 && model_count(&m, s, LENGTH / 2) == 0);
    double worst = 0;
    for (size_t at = 0; at < LENGTH; at += 7) {
        double off = worst_sum(&m, s, at);
        worst = off > worst ? off : worst;
    }
    check("probabilities add up to 1 in seen and unseen contexts", worst < 1e-9);
    model_free(&m);
    free(s);

    printf("%d failure(s)\n", failures);
    return failures ? 1 : 0;
}
