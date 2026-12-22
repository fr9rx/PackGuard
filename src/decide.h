#ifndef PACKGUARD_DECIDE_H
#define PACKGUARD_DECIDE_H

#include <stddef.h>

#define NEAR_GROUPS    5u
#define RULE_COUNT     7u
#define AST_CANDIDATES 12u

/* One decision rule: its name, how many nearest groups it reads, and whether it averages them or takes the k-th. */
typedef struct {
    const char *name;
    size_t k;
    int mean;
} decision_rule;

/* The fixed thresholds, benign margins and minimum chunk lengths a verdict is made with. */
typedef struct {
    double threshold;
    double norm_threshold;
    double script_threshold;
    double margin;
    double norm_margin;
    size_t min_js_bytes;
    size_t min_norm_bytes;
} verdict_limits;

/* How many sampled packages one rule flags: malware with its name held out, with its group held out, and benign. */
typedef struct {
    size_t caught;
    size_t group_caught;
    size_t benign_flagged;
} rule_counts;

/* How many sampled packages are flagged at one AST setting: malware with its name held out, and benign. */
typedef struct {
    size_t caught;
    size_t benign_flagged;
} ast_counts;

extern const decision_rule decision_rules[RULE_COUNT];

/* Returns the rule called name (R1, R2, R3, R5, M2, M3 or M5), or NULL when there is none. */
const decision_rule *find_rule(const char *name);

/*
 * Returns the distance rule judges a chunk by, given the lowest NCD of its
 * near_count nearest reference groups in ascending order: the k-th of them,
 * or the mean of the first k when rule->mean is set. Returns DBL_MAX, which
 * is above every threshold, when fewer than k groups are known.
 */
double rule_distance(const decision_rule *rule, const double *near, size_t near_count);

/*
 * Returns 1 when a chunk at malware distance is within limit and, when
 * benign references were scored (has_benign), closer to malware than to the
 * nearest benign reference (benign) by more than margin; otherwise 0. A
 * negative limit flags nothing.
 */
int chunk_flagged(double distance, double limit, int has_benign, double benign, double margin);

/*
 * Writes to groups the indexes of up to k groups with the lowest distance in
 * group_best[0..group_count), closest first (lower index first on ties),
 * leaving out groups at DBL_MAX. Returns how many were written.
 */
size_t nearest_groups(const double *group_best, size_t group_count, size_t k, size_t *groups);

/*
 * Returns the index in decision_rules of the rule calibration chooses from
 * counts[0..RULE_COUNT): among the rules whose recall over malware sampled
 * packages is at least R1's minus tolerance points, the one that flags the
 * fewest benign packages. Ties go to the smaller k, then to the higher
 * recall, then to the earlier rule. R1 always qualifies. Without malware or
 * benign packages to measure on, the answer is R1.
 */
size_t choose_rule(const rule_counts *counts, size_t malware, size_t benign, double tolerance);

/*
 * Returns the AST threshold that calibration tries as candidate index (below
 * AST_CANDIDATES): 0.10, 0.15 and so on up to 0.65, ascending, each the
 * double that its two-decimal text reads back as.
 */
double ast_candidate(size_t index);

/*
 * Returns the index of the AST threshold calibration chooses, or count for
 * off. base counts the packages flagged without the AST view and
 * with[0..count) those flagged with it at each candidate threshold, in
 * ascending order of threshold, out of malware and benign sampled packages. A
 * candidate qualifies when its false-alarm rate in percent is at most base's
 * plus tolerance points; among those the highest recall wins and ties go to
 * the lower threshold. The answer is off when none qualifies, when the best
 * one catches no more than base, or without malware or benign packages to
 * measure on.
 */
size_t choose_ast_threshold(const ast_counts *base, const ast_counts *with, size_t count, size_t malware,
                            size_t benign, double tolerance);

/*
 * Stores in *low and *high the 95% Wilson interval of hits out of total, in
 * percent, never outside 0 to 100; both are 0 when total is 0.
 */
void wilson_interval(size_t hits, size_t total, double *low, double *high);

#endif
