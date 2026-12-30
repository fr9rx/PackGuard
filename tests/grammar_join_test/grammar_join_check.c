#include "../../experiments/v18/src/repair.h"
#include "../../experiments/v21/tables/tables.h"
#include "../../src/count_model.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define WORDS   5u
#define RULES   60u
#define PIECES  30u
#define LONGEST 500u
#define MANY    1000000u

#ifdef __SANITIZE_ADDRESS__
#define SECONDS 10.0
#else
#define SECONDS 1.0
#endif

static int failures;

/* Prints one PASS or FAIL line and counts a failure. */
static void check(const char *name, int ok)
{
    printf("%s %s\n", ok ? "PASS" : "FAIL", name);
    if (!ok)
        failures++;
}

/* Fills s with n made-up words: habits, long runs of one word and, when strange is set, numbers that are no word. */
static void make_words(uint16_t *s, size_t n, unsigned words, int strange)
{
    for (size_t i = 0; i < n;) {
        int kind = rand() % 4;
        for (size_t k = 0; kind == 0 && k < (size_t)(rand() % 12) && i < n; k++)
            s[i++] = 2;
        for (size_t k = 0; kind == 1 && k < 6 && i < n; k++)
            s[i++] = (uint16_t)(k * k % words);
        if (kind >= 2 && i < n)
            s[i++] = strange && rand() % 9 == 0 ? UINT16_MAX : (uint16_t)((unsigned)rand() % words);
    }
}

/* Returns 1 when grammar_join() does to the n words s what applying one rule after another does, and it expands back. */
static int joins_alike(const grammar *g, const grammar_rule *rules, size_t count, size_t words, const uint16_t *s, size_t n)
{
    uint16_t *slow = malloc((n + 1) * sizeof *slow), *fast = malloc((n + 1) * sizeof *fast);
    uint16_t *back = malloc((n + 1) * sizeof *back);
    if (slow == NULL || fast == NULL || back == NULL)
        return 0;
    memcpy(slow, s, n * sizeof *s);
    memcpy(fast, s, n * sizeof *s);
    size_t in_slow = n, in_fast = n, tokens = 0, out = 0;
    for (size_t k = 0; k < count; k++)
        in_slow = repair_replace(slow, in_slow, rules[k].left, rules[k].right, (uint16_t)(words + k));
    int ok = grammar_join(g, fast, &in_fast) == 0 && in_fast == in_slow && memcmp(slow, fast, in_slow * sizeof *slow) == 0;
    for (size_t i = 0; ok && i < in_fast; i++) {
        tokens += grammar_tokens(g, fast[i]);
        out += grammar_expand(g, fast[i], back + out, n - out);
    }
    ok = ok && tokens == n && out == n && memcmp(back, s, n * sizeof *s) == 0;
    free(slow);
    free(fast);
    free(back);
    return ok;
}

/*
 * Joins MANY words, words apart in a row, and returns whether that worked
 * within SECONDS: under a second, or 10 in a build with AddressSanitizer,
 * which is several times slower.
 */
static int is_fast(const grammar *g, unsigned words, const char *what)
{
    uint16_t *s = malloc(MANY * sizeof *s);
    if (s == NULL)
        return 0;
    for (size_t i = 0; i < MANY; i++)
        s[i] = (uint16_t)(i % words);
    size_t n = MANY;
    clock_t start = clock();
    int ok = grammar_join(g, s, &n) == 0;
    double seconds = (double)(clock() - start) / CLOCKS_PER_SEC;
    printf("     %s: %u words became %zu symbols in %.3f s\n", what, MANY, n, seconds);
    free(s);
    return ok && seconds < SECONDS;
}

/* Compares grammar_join() and grammar_expand() with the experiment's learner on made-up words. */
int main(void)
{
    static uint16_t s[LONGEST];
    static grammar_rule rules[RULES];
    srand(1);
    repair r;
    int learned = repair_init(&r, WORDS, RULES, PIECES) == 0;
    for (uint32_t p = 0; p < PIECES; p++) {
        make_words(s, LONGEST, WORDS, 0);
        learned &= repair_add(&r, s, LONGEST, p, 0) == 0;
    }
    learned &= repair_learn(&r, RULES) == 0;
    check("a grammar is learned", learned);
    for (size_t k = 0; k < RULES; k++)
        rules[k] = (grammar_rule){r.rules[k].left, r.rules[k].right};
    grammar *g = grammar_open(rules, RULES, WORDS);
    check("the grammar opens", g != NULL);
    if (g == NULL)
        return 1;

    int alike = 1, strange = 1;
    for (int i = 0; i < 3000; i++) {
        size_t n = (size_t)rand() % LONGEST;
        make_words(s, n, WORDS, 0);
        alike &= joins_alike(g, rules, RULES, WORDS, s, n);
        make_words(s, n, WORDS, 1);
        strange &= joins_alike(g, rules, RULES, WORDS, s, n);
    }
    check("3,000 files are joined as one rule after another joins them, and expand back", alike);
    check("so are files with numbers that are no word", strange);
    uint16_t few[3];
    size_t longest = 0;
    for (size_t k = 0; k < RULES; k++)
        if (grammar_tokens(g, (uint16_t)(WORDS + k)) > grammar_tokens(g, (uint16_t)(WORDS + longest)))
            longest = k;
    check("expanding stops when there is no more room", grammar_expand(g, (uint16_t)(WORDS + longest), few, 3) == 3
                                                        && grammar_expand(g, 1, few, 0) == 0);
    check("a number that is no symbol stands for itself", grammar_tokens(g, UINT16_MAX) == 1
                                                          && grammar_expand(g, UINT16_MAX, few, 3) == 1
                                                          && few[0] == UINT16_MAX);
    grammar_free(g);
    repair_free(&r);

    grammar_rule twos[31] = {{0, 0}};
    for (uint16_t k = 1; k < 31; k++)
        twos[k] = (grammar_rule){k, k};
    g = grammar_open(twos, 31, 1);
    check("one word repeated a million times joins at every level", g != NULL && is_fast(g, 1, "one word"));
    grammar_free(g);
    grammar_rule deeper[33];
    memcpy(deeper, twos, sizeof twos);
    deeper[31] = (grammar_rule){31, 31};
    deeper[32] = (grammar_rule){32, 32};
    check("a symbol for more tokens than 32 bits can count is refused", grammar_open(deeper, 33, 1) == NULL);

    const grammar_rule itself[] = {{0, 1}, {3, 0}}, later[] = {{0, 4}, {1, 1}}, twice[] = {{0, 1}, {0, 1}};
    check("a rule that joins itself is refused", grammar_open(itself, 2, 2) == NULL);
    check("a rule that joins a later one is refused", grammar_open(later, 2, 2) == NULL);
    check("a pair joined twice is refused", grammar_open(twice, 2, 2) == NULL);
    check("a grammar without words is refused", grammar_open(twice, 1, 0) == NULL);
    check("more symbols than 16 bits can number are refused", grammar_open(twice, 1, UINT16_MAX) == NULL);

    const count_model_data *shipped = &js_grammar_model;
    g = grammar_open(shipped->rules, shipped->rule_count, shipped->word_count);
    check("the shipped grammar opens", g != NULL);
    if (g == NULL)
        return 1;
    alike = 1;
    for (int i = 0; i < 100; i++) {
        size_t n = 0;
        while (n < LONGEST - 1)
            n += grammar_expand(g, (uint16_t)((size_t)rand() * 7919u % (shipped->word_count + shipped->rule_count)), s + n,
                                LONGEST - n);
        alike &= joins_alike(g, shipped->rules, shipped->rule_count, shipped->word_count, s, n);
    }
    check("the shipped grammar joins 100 files made of its own rules as one rule after another does", alike);
    int quick = 1;
    for (unsigned w = 1; w <= 4; w++)
        quick &= is_fast(g, w == 4 ? (unsigned)shipped->word_count : w, "shipped grammar");
    check("it joins a million words of any kind in time", quick);
    grammar_free(g);
    printf("%d failure(s)\n", failures);
    return failures ? 1 : 0;
}
