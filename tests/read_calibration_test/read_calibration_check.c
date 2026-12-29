#include "calibrate.h"

#include <stdio.h>
#include <string.h>

/* One calibration file and what reading it must give; rule is NULL when reading must fail. */
typedef struct {
    const char *file;
    const char *rule;
    reference_print malware;
    reference_print benign;
    double ast_threshold;
    int fixed_names;
} read_case;

static const read_case cases[] = {
    {"valid.json", "M3", {1, 23, 0x0123456789abcdefULL}, {1, 10, 0xfedcba9876543210ULL}, -1.0, 0},
    {"null_benign.json", "R2", {1, 3, 0xffULL}, {0, 0, 0}, -1.0, 0},
    {"ast_threshold.json", "R2", {1, 3, 0xffULL}, {0, 0, 0}, 0.35, 0},
    {"ast_null_threshold.json", "R2", {1, 3, 0xffULL}, {0, 0, 0}, -1.0, 0},
    {"ast_null.json", "R2", {1, 3, 0xffULL}, {0, 0, 0}, -1.0, 0},
    {"names_fixed.json", "R2", {1, 3, 0xffULL}, {0, 0, 0}, -1.0, 1},
    {"names_other.json", NULL, {0, 0, 0}, {0, 0, 0}, -1.0, 0},
    {"ast_no_threshold.json", NULL, {0, 0, 0}, {0, 0, 0}, -1.0, 0},
    {"ast_bad_threshold.json", NULL, {0, 0, 0}, {0, 0, 0}, -1.0, 0},
    {"ast_negative.json", NULL, {0, 0, 0}, {0, 0, 0}, -1.0, 0},
    {"ast_cut.json", NULL, {0, 0, 0}, {0, 0, 0}, -1.0, 0},
    {"ast_not_object.json", NULL, {0, 0, 0}, {0, 0, 0}, -1.0, 0},
    {"missing_key.json", NULL, {0, 0, 0}, {0, 0, 0}, -1.0, 0},
    {"missing_rule.json", NULL, {0, 0, 0}, {0, 0, 0}, -1.0, 0},
    {"bad_rule.json", NULL, {0, 0, 0}, {0, 0, 0}, -1.0, 0},
    {"short_hash.json", NULL, {0, 0, 0}, {0, 0, 0}, -1.0, 0},
    {"missing_limit.json", NULL, {0, 0, 0}, {0, 0, 0}, -1.0, 0},
    {"empty.json", NULL, {0, 0, 0}, {0, 0, 0}, -1.0, 0},
    {"no_such_file.json", NULL, {0, 0, 0}, {0, 0, 0}, -1.0, 0},
};

/*
 * Returns 1 when same_limits() accepts the known-mode limits for cal and
 * rejects each of them changed on its own, otherwise 0.
 */
static int limits_ok(const calibration *cal)
{
    const verdict_limits known = {0.70, 0.65, 0.50, 0.10, 0.07, 256, 256};
    if (!same_limits(cal, &known, 256, 64) || same_limits(cal, &known, 255, 64) || same_limits(cal, &known, 256, 65))
        return 0;
    for (int i = 0; i < 7; i++) {
        verdict_limits other = known;
        double *numbers[] = {&other.threshold, &other.norm_threshold, &other.script_threshold, &other.margin,
                             &other.norm_margin};
        if (i < 5)
            *numbers[i] += 0.001;
        else if (i == 5)
            other.min_js_bytes = 0;
        else
            other.min_norm_bytes = 0;
        if (same_limits(cal, &other, 256, 64))
            return 0;
    }
    return 1;
}

/*
 * Reads every case file from the folder argv[1] with read_calibration() and
 * exits with 0 when each gives the expected result.
 */
int main(int argc, char **argv)
{
    if (argc != 2)
        return 2;
    int failures = 0;
    size_t total = sizeof cases / sizeof cases[0];
    for (size_t i = 0; i < total; i++) {
        const read_case *c = &cases[i];
        char path[1024];
        snprintf(path, sizeof path, "%s/%s", argv[1], c->file);
        calibration got;
        int rc = read_calibration(path, &got);
        int ok;
        if (c->rule == NULL)
            ok = rc == -1;
        else
            ok = rc == 0 && got.rule == find_rule(c->rule) && same_references(got.malware, c->malware)
                 && same_references(got.benign, c->benign) && got.benign.used == c->benign.used && limits_ok(&got)
                 && got.ast_threshold == c->ast_threshold && got.fixed_names == c->fixed_names;
        if (ok)
            continue;
        failures++;
        printf("FAIL %s: returned %d\n", c->file, rc);
    }
    printf("checks %zu, failures %d\n", total, failures);
    return failures != 0;
}
