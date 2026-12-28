#ifndef PACKGUARD_CALIBRATE_H
#define PACKGUARD_CALIBRATE_H

#include "decide.h"
#include "scanner.h"

#include <stddef.h>
#include <stdint.h>

/* How the scan being calibrated reads files, picks prefilter candidates and judges chunks. */
typedef struct {
    view_options raw_view;
    view_options norm_view;
    view_options ast_view;
    size_t candidates;
    size_t benign_candidates;
    int drop_boilerplate;
    verdict_limits limits;
} scan_settings;

/* What to calibrate on (folders, or archives below those names), how many packages to sample, and where results go. */
typedef struct {
    const char *ref_dir;
    const char *benign_dir;
    const archive *ref_files;
    const archive *benign_files;
    const char *out_file;
    const char *packages_file;
    size_t nthreads;
    size_t sample;
    uint64_t seed;
    double tolerance;
    int ast;
    double alarm_tolerance;
    int clean;
    int fixed_names;
} calibrate_options;

/* A reference folder in short: how many files it gave, a hash of their paths and sizes, and whether it was used. */
typedef struct {
    int used;
    size_t files;
    uint64_t hash;
} reference_print;

/* What a scan needs from calibration.json: rule, reference folders, limits, AST threshold (-1 off), clean mode, names. */
typedef struct {
    const decision_rule *rule;
    reference_print malware;
    reference_print benign;
    verdict_limits limits;
    size_t candidates;
    size_t benign_candidates;
    double ast_threshold;
    int clean;
    int fixed_names;
} calibration;

/*
 * Chooses a decision rule from the references alone, by leave-one-out, and
 * writes it with its measurements to opt->out_file as JSON.
 *
 * It draws opt->sample packages from the malware references and as many from
 * the benign ones (all of them when there are fewer) with opt->seed. Each
 * sampled malware package is scored against the malware references without
 * any version of its package name (package recall), and again without its
 * whole group (group recall, reported only; not run again when every group
 * holds a single package name, since both then hide the same files). Each
 * sampled benign package is scored against all malware references and the
 * benign references without itself (false alarms). Every rule of
 * decision_rules is judged from the same scan with the limits of settings,
 * and choose_rule() picks one. Without opt->benign_dir only recall is
 * measured and the rule stays R1. The install-script rule and the JavaScript
 * count model that a scan in known mode also applies (--script-rule and
 * --count-model) are not part of these figures: neither depends on the
 * references.
 *
 * With opt->ast the AST view is measured too, on the same packages with the
 * same hold-outs: for the chosen rule, how many packages are flagged without
 * it and with it at each ast_candidate() threshold, a package being flagged
 * when any view flags it. choose_ast_threshold() then picks a threshold or
 * off with opt->alarm_tolerance, and the file gains an "ast" object after its
 * other fields.
 *
 * When the views of settings clean JavaScript (see view_options.clean), the
 * file gains "clean": "only" or "both" right after "limits"; without cleaning
 * the key is not written. When the token views keep fixed names (see
 * view_options.fixed_names) it gains "names": "fixed" there too, and a file
 * without that key was measured with all names hidden.
 *
 * When opt->packages_file is not NULL, every sampled package's verdict under
 * each rule goes there as CSV, written once the rule is chosen; with opt->ast
 * each row also has, per candidate threshold, the verdict under the chosen
 * rule with the AST view at it. Progress and a summary table go to stderr.
 *
 * Returns 0 on success, -1 on failure (with a message on stderr).
 */
int calibrate(const calibrate_options *opt, const scan_settings *settings);

/*
 * Reads the rule, the reference fingerprints and the limits from a file
 * written by calibrate(), and the AST threshold when the file has one: it is
 * -1 (off) when there is no "ast" object or it or its threshold is null, and
 * an "ast" object that does not start with a threshold of 0 or more or null
 * makes the file unreadable. The clean mode is CLEAN_OFF when there is no
 * "clean" key, and any value other than "only" or "both" makes the file
 * unreadable. fixed_names is 1 when there is a "names" key, whose value must
 * be "fixed". It looks keys up by name in the order
 * calibrate() writes them and is not a general JSON parser.
 *
 * Returns 0 on success, -1 on failure (with a message on stderr).
 */
int read_calibration(const char *path, calibration *out);

/*
 * Returns the fingerprint of the references set was loaded with from dir:
 * the number of files and a 64-bit FNV-1a hash over every file's path below
 * dir and its size before cleaning, in walk order. Decoded payload files and
 * the extra files of CLEAN_BOTH are left out, so the result depends only on
 * what is on disk, not on cleaning. set must be a raw-view set.
 */
reference_print fingerprint_references(const reference_set *set, const char *dir);

/* Returns 1 when the fingerprints a and b describe the same reference folder, otherwise 0. */
int same_references(reference_print a, reference_print b);

/*
 * Returns 1 when a scan with these limits and prefilter sizes judges chunks
 * as cal was measured with, otherwise 0. Thresholds and margins are compared
 * to the four decimals the file keeps.
 */
int same_limits(const calibration *cal, const verdict_limits *limits, size_t candidates, size_t benign_candidates);

#endif
