#include "../../experiments/v18/src/repair.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WORDS 6u
#define RULES 40u
#define PIECES 60u
#define GROUPS 12u
#define LONGEST 400u
#define WIDTH (WORDS + RULES)

static int failures;

/* Prints one PASS or FAIL line and counts a failure. */
static void check(const char *name, int ok)
{
    printf("%s %s\n", ok ? "PASS" : "FAIL", name);
    if (!ok)
        failures++;
}

/* The same code kept twice: as it was, and as a slow learner that shares nothing with repair.c rewrites it. */
typedef struct {
    uint16_t first[PIECES][LONGEST];
    uint16_t now[PIECES][LONGEST];
    size_t first_count[PIECES];
    size_t count[PIECES];
    uint32_t group[PIECES];
} code;

/* Rewrites piece p of c with one rule by moving symbols down one at a time. Returns how often the pair was found. */
static uint32_t join_slowly(uint16_t *s, size_t *n, unsigned left, unsigned right, unsigned joined)
{
    uint32_t found = 0;
    for (size_t i = 0; i + 1 < *n; i++) {
        if (s[i] != left || s[i + 1] != right)
            continue;
        s[i] = (uint16_t)joined;
        memmove(s + i + 1, s + i + 2, (*n - i - 2) * sizeof *s);
        --*n;
        found++;
    }
    return found;
}

/*
 * Finds the next rule by trying every pair of symbols on copies of all
 * pieces. Returns how often the best pair occurs, 0 when none fits.
 */
static uint32_t best_pair(const code *c, unsigned symbols, unsigned *left, unsigned *right, uint32_t *groups)
{
    uint32_t top = 0;
    for (unsigned a = 0; a < symbols; a++)
        for (unsigned b = 0; b < symbols; b++) {
            uint32_t total = 0, in_groups = 0;
            unsigned char seen[GROUPS] = {0};
            for (size_t p = 0; p < PIECES; p++) {
                uint16_t copy[LONGEST];
                size_t n = c->count[p];
                memcpy(copy, c->now[p], n * sizeof *copy);
                uint32_t found = join_slowly(copy, &n, a, b, UINT16_MAX);
                total += found;
                if (found > 0 && !seen[c->group[p]]) {
                    seen[c->group[p]] = 1;
                    in_groups++;
                }
            }
            if (in_groups >= REPAIR_MIN_GROUPS && total > top) {
                top = total;
                *left = a;
                *right = b;
                *groups = in_groups;
            }
        }
    return top;
}

/* Writes the tokens symbol stands for to out and returns how many they are. */
static size_t expand(const repair *r, uint16_t symbol, uint16_t *out)
{
    if (symbol < r->words) {
        *out = symbol;
        return 1;
    }
    size_t n = expand(r, r->rules[symbol - r->words].left, out);
    return n + expand(r, r->rules[symbol - r->words].right, out + n);
}

/* Fills c with made-up code: habits that all groups share, runs of one symbol, and one campaign in only 4 groups. */
static void make_code(code *c)
{
    static const uint16_t habit[] = {0, 1, 2, 0, 1, 3}, campaign[] = {5, 4, 5, 4, 4};
    for (size_t p = 0; p < PIECES; p++) {
        size_t n = 0;
        c->group[p] = (uint32_t)(p % GROUPS);
        while (n + 8 < LONGEST && (n < 40 || rand() % 50 != 0)) {
            int kind = rand() % 4;
            if (kind == 0)
                for (int k = rand() % 7; k >= 0; k--)
                    c->first[p][n++] = 2;
            else if (kind == 1 && c->group[p] < 4)
                for (size_t k = 0; k < 5; k++)
                    c->first[p][n++] = campaign[k];
            else if (kind == 2)
                c->first[p][n++] = (uint16_t)((unsigned)rand() % (WORDS - 1));
            else
                for (size_t k = 0; k < 6; k++)
                    c->first[p][n++] = habit[k];
        }
        c->first_count[p] = c->count[p] = n;
        memcpy(c->now[p], c->first[p], n * sizeof(uint16_t));
    }
}

/* Compares repair_learn() with a slow learner on made-up code and checks what the rules do to it. */
int main(void)
{
    static code c;
    srand(1);
    make_code(&c);
    repair r;
    int added = repair_init(&r, WORDS, RULES, GROUPS) == 0;
    for (size_t p = 0; p < PIECES; p++)
        added &= repair_add(&r, c.first[p], c.first_count[p], c.group[p], (int)(p % 2)) == 0;
    check("code is added", added);
    check("a grammar of the wanted size is learned", repair_learn(&r, RULES / 4) == 0 && r.rule_count == RULES / 4);
    repair_rule early[RULES / 4];
    memcpy(early, r.rules, sizeof early);
    check("learning goes on from there", repair_learn(&r, RULES) == 0 && r.rule_count == RULES);
    check("a smaller grammar is the beginning of a larger one", memcmp(early, r.rules, sizeof early) == 0);

    int same = 1, campaign_kept_out = 1;
    for (unsigned k = 0; k < RULES; k++) {
        unsigned left = 0, right = 0;
        uint32_t groups = 0, count = best_pair(&c, WORDS + k, &left, &right, &groups);
        same &= count == r.rules[k].count && left == r.rules[k].left && right == r.rules[k].right
                && groups == r.rules[k].groups;
        for (size_t p = 0; p < PIECES; p++)
            join_slowly(c.now[p], &c.count[p], left, right, WORDS + k);
        campaign_kept_out &= !(r.rules[k].left == 5 || r.rules[k].right == 5);
    }
    check("every rule is the one a slow learner finds", same);
    check("a campaign in fewer than 5 groups makes no rule", campaign_kept_out);

    int same_code = 1, expands = 1, replaced = 1;
    for (size_t p = 0; p < PIECES; p++) {
        uint16_t back[LONGEST], again[LONGEST];
        size_t n = 0, m = c.first_count[p];
        same_code &= r.pieces[p].count == c.count[p]
                     && memcmp(r.pieces[p].symbols, c.now[p], c.count[p] * sizeof(uint16_t)) == 0;
        for (size_t i = 0; i < r.pieces[p].count; i++)
            n += expand(&r, r.pieces[p].symbols[i], back + n);
        expands &= n == c.first_count[p] && memcmp(back, c.first[p], n * sizeof *back) == 0;
        memcpy(again, c.first[p], m * sizeof *again);
        for (unsigned k = 0; k < RULES; k++)
            m = repair_replace(again, m, r.rules[k].left, r.rules[k].right, (uint16_t)(WORDS + k));
        replaced &= m == c.count[p] && memcmp(again, c.now[p], m * sizeof *again) == 0;
    }
    check("the pieces hold what the rules make of them", same_code);
    check("expanding them gives the code back", expands);
    check("applying the rules one after another gives the same", replaced);
    check("learning stops when no pair is left that fits", repair_learn(&r, RULES + 1) != 0);
    repair_free(&r);

    check("symbols that do not fit in 16 bits are refused", repair_init(&r, 60000, 6000, 1) != 0);
    printf("%d failure(s)\n", failures);
    return failures ? 1 : 0;
}
