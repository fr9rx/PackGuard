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
    size_t candidates;
    size_t benign_candidates;
    int drop_boilerplate;
    verdict_limits limits;
} scan_settings;

/* What to calibrate on, how many packages to sample, and where the results go. */
typedef struct {
    const char *ref_dir;
    const char *benign_dir;
    const char *out_file;
    const char *packages_file;
    size_t nthreads;
    size_t sample;
    uint64_t seed;
    double tolerance;
} calibrate_options;

/* A reference folder in short: how many files it gave, a hash of their paths and sizes, and whether it was used. */
typedef struct {
    int used;
    size_t files;
    uint64_t hash;
} reference_print;

/* What a scan needs from calibration.json: the chosen rule, and the reference folders and limits it was chosen on. */
typedef struct {
    const decision_rule *rule;
    reference_print malware;
    reference_print benign;
    verdict_limits limits;
    size_t candidates;
    size_t benign_candidates;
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
 * measured and the rule stays R1.
 *
 * When opt->packages_file is not NULL, every sampled package's verdict under
 * each rule goes there as CSV. Progress and a summary table go to stderr.
 *
 * Returns 0 on success, -1 on failure (with a message on stderr).
 */
int calibrate(const calibrate_options *opt, const scan_settings *settings);

/*
 * Reads the rule, the reference fingerprints and the limits from a file
 * written by calibrate(). It looks keys up by name in the order calibrate()
 * writes them and is not a general JSON parser.
 *
 * Returns 0 on success, -1 on failure (with a message on stderr).
 */
int read_calibration(const char *path, calibration *out);

/*
 * Returns the fingerprint of the references set was loaded with from dir:
 * the number of files and a 64-bit FNV-1a hash over every file's path below
 * dir and its size, in walk order. Decoded payload files are left out, so
 * the result depends only on what is on disk. set must be a raw-view set.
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
