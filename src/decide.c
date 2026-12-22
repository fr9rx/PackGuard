#include "decide.h"

#include <float.h>
#include <math.h>
#include <stdint.h>
#include <string.h>

#define WILSON_Z 1.96
#define ROUNDING 1e-9

const decision_rule decision_rules[RULE_COUNT] = {
    {"R1", 1, 0}, {"R2", 2, 0}, {"R3", 3, 0}, {"R5", 5, 0}, {"M2", 2, 1}, {"M3", 3, 1}, {"M5", 5, 1},
};

const decision_rule *find_rule(const char *name)
{
    for (size_t i = 0; i < RULE_COUNT; i++)
        if (strcmp(decision_rules[i].name, name) == 0)
            return &decision_rules[i];
    return NULL;
}

double rule_distance(const decision_rule *rule, const double *near, size_t near_count)
{
    if (near_count < rule->k)
        return DBL_MAX;
    if (!rule->mean)
        return near[rule->k - 1];
    double sum = 0.0;
    for (size_t i = 0; i < rule->k; i++)
        sum += near[i];
    return sum / (double)rule->k;
}

int chunk_flagged(double distance, double limit, int has_benign, double benign, double margin)
{
    if (limit < 0.0 || distance > limit)
        return 0;
    return !has_benign || distance + margin < benign;
}

size_t nearest_groups(const double *group_best, size_t group_count, size_t k, size_t *groups)
{
    size_t n = 0;
    size_t last = SIZE_MAX;
    for (; n < k; n++) {
        size_t pick = SIZE_MAX;
        for (size_t g = 0; g < group_count; g++) {
            double v = group_best[g];
            if (v >= DBL_MAX)
                continue;
            if (last != SIZE_MAX && (v < group_best[last] || (v == group_best[last] && g <= last)))
                continue;
            if (pick == SIZE_MAX || v < group_best[pick])
                pick = g;
        }
        if (pick == SIZE_MAX)
            break;
        groups[n] = pick;
        last = pick;
    }
    return n;
}

/* Returns 1 when rule a is a better choice than rule b by choose_rule()'s order, otherwise 0. */
static int better_rule(const rule_counts *counts, size_t a, size_t b)
{
    if (counts[a].benign_flagged != counts[b].benign_flagged)
        return counts[a].benign_flagged < counts[b].benign_flagged;
    if (decision_rules[a].k != decision_rules[b].k)
        return decision_rules[a].k < decision_rules[b].k;
    if (counts[a].caught != counts[b].caught)
        return counts[a].caught > counts[b].caught;
    return a < b;
}

size_t choose_rule(const rule_counts *counts, size_t malware, size_t benign, double tolerance)
{
    size_t best = 0;
    if (malware == 0 || benign == 0)
        return best;
    for (size_t i = 1; i < RULE_COUNT; i++) {
        double lost = 100.0 * ((double)counts[0].caught - (double)counts[i].caught) / (double)malware;
        if (lost <= tolerance + ROUNDING && better_rule(counts, i, best))
            best = i;
    }
    return best;
}

double ast_candidate(size_t index)
{
    return (double)(10 + 5 * index) / 100.0;
}

size_t choose_ast_threshold(const ast_counts *base, const ast_counts *with, size_t count, size_t malware,
                            size_t benign, double tolerance)
{
    size_t best = count;
    if (malware == 0 || benign == 0)
        return best;
    for (size_t i = 0; i < count; i++) {
        double added = 100.0 * ((double)with[i].benign_flagged - (double)base->benign_flagged) / (double)benign;
        if (added <= tolerance + ROUNDING && (best == count || with[i].caught > with[best].caught))
            best = i;
    }
    return best < count && with[best].caught > base->caught ? best : count;
}

void wilson_interval(size_t hits, size_t total, double *low, double *high)
{
    *low = 0.0;
    *high = 0.0;
    if (total == 0)
        return;
    double n = (double)total;
    double p = (double)hits / n;
    double zz = WILSON_Z * WILSON_Z;
    double d = 1.0 + zz / n;
    double c = (p + zz / (2.0 * n)) / d;
    double h = WILSON_Z * sqrt(p * (1.0 - p) / n + zz / (4.0 * n * n)) / d;
    *low = hits == 0 ? 0.0 : 100.0 * (c - h);
    *high = hits == total ? 100.0 : 100.0 * (c + h);
}
