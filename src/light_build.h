#ifndef PACKGUARD_LIGHT_BUILD_H
#define PACKGUARD_LIGHT_BUILD_H

#include "archive.h"
#include "scanner.h"
#include "side_file.h"

#include <stddef.h>

/* What to count per side (a folder, or an archive below that name; NULL for a side left out), how, and where files go. */
typedef struct {
    const char *dirs[SIDES];
    const archive *files[SIDES];
    const char *out_files[SIDES];
    size_t nthreads;
    view_options view;
    int order;
    size_t window;
    size_t least_count;
    size_t most_runs;
    double alarms;
} light_build_options;

/* The two files to measure limits for, packages of each side that neither of them counted, and where the malware file goes. */
typedef struct {
    const char *models[2];
    const char *dirs[SIDES];
    const archive *files[SIDES];
    const char *out_file;
    size_t nthreads;
    double alarms;
} light_limits_options;

/*
 * Counts packages and writes a malware file, a harmless file or both for a
 * scan in light mode.
 *
 * A package is a folder called <package>@<version>, an npm package file
 * (.tgz), a folder or file with another name, or one of these inside a folder
 * that only groups packages, as in the reference sets. Packages that cannot be
 * read are left out with a warning, and names that end in ".part", which are
 * downloads that still run, without one.
 *
 * Three things are counted on each side. Of JavaScript, read as opt->view
 * asks, every run of up to opt->order + 1 pieces: tokens, or bytes in the raw
 * view. Of install commands, every run of up to 4 characters. And, in views
 * with fixed names, which telling words each package uses. A file that comes
 * twice counts once.
 *
 * With one side only, every package of it is counted and its file is written.
 * A malware file made like this has no limits yet: measure_light() finds them.
 *
 * With both sides, a file that both hold is left out of both, and when there
 * is more malware than harmless code the largest malware packages are cut
 * until both sides are equal. More harmless code than malware is kept. One
 * package name in five, chosen by a hash of the name, is held back at first,
 * with all its versions; in sets of more than 15,000 packages fewer, so that
 * about 3,000 are held back. The limits are chosen on those, as
 * measure_light() does. Then the held-back packages are counted too. What was
 * measured on them is written into the malware file; it is no test, because
 * the limits were chosen on the same packages.
 *
 * Runs that were counted fewer than opt->least_count times on both sides
 * together are left out. At most opt->most_runs different runs are kept in
 * memory, about 100 bytes each at the worst moment; when there are more, the
 * rarest are dropped on the way. The same packages always give the same files,
 * whatever the number of threads. Progress and results go to stderr.
 *
 * Returns 0 on success, -1 (with a message) on failure.
 */
int build_light(const light_build_options *opt);

/*
 * Measures the limits for a malware file and a harmless file and writes the
 * malware file with them, without counting anything anew. The packages must be
 * ones that neither file counted, otherwise the limits come out too strict on
 * one side and too loose on the other.
 *
 * There is a set of limits for each of several shares of false alarms, and
 * opt->alarms (percent) is the usual one. In each set the limits are the ones
 * that catch the most malware while all checks together flag at most that
 * share of the harmless packages. Each check gets the same share of the false
 * alarms, and its limit may rise with the size of a package. Harmless packages
 * that the rules of the malware file flag use up some of that share.
 *
 * Returns 0 on success, -1 (with a message) on failure.
 */
int measure_light(const light_limits_options *opt);

/*
 * Adds up the counts of paths[0..count), files of the same side, and writes
 * them to out_file, so that a large set can be counted in parts.
 * Returns 0 on success, -1 (with a message) on failure.
 */
int merge_light(char *const *paths, size_t count, const char *out_file);

#endif
