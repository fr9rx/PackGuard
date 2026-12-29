#ifndef PACKGUARD_LIGHT_BUILD_H
#define PACKGUARD_LIGHT_BUILD_H

#include "archive.h"
#include "scanner.h"

#include <stddef.h>

/* What to count (folders, or archives below those names), how code is read and counted, and where the model goes. */
typedef struct {
    const char *ref_dir;
    const char *benign_dir;
    const archive *ref_files;
    const archive *benign_files;
    const char *out_file;
    size_t nthreads;
    view_options view;
    int order;
    size_t window;
    size_t least_count;
    size_t most_runs;
    double alarms;
} light_build_options;

/*
 * Counts the malware of opt->ref_dir and the harmless packages of
 * opt->benign_dir and writes a model file for a scan in light mode to
 * opt->out_file.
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
 * with fixed names, which telling words each package uses. A file that both
 * sides hold is left out of both, a file that comes twice counts once, and when
 * there is more malware than harmless code the largest malware packages are cut
 * until both sides are equal. More harmless code than malware is kept.
 *
 * One package name in five, chosen by a hash of the name, is held back at
 * first, with all its versions; in sets of more than 15,000 packages fewer, so
 * that about 3,000 are held back. The limits come from those: they are the ones
 * that catch the most malware while all checks together flag at most
 * opt->alarms percent of the held-back harmless packages. Each check gets the
 * same share of the false alarms, and its limit may rise with the size of a
 * package. Then the held-back packages are counted too. What was measured on
 * them is written into the file; it is no test, because the limits were chosen
 * on the same packages.
 *
 * Runs that were counted fewer than opt->least_count times on both sides
 * together are left out of the file. At most opt->most_runs different runs are
 * kept in memory, about 100 bytes each at the worst moment; when there are more,
 * the rarest are dropped on the way. The same packages always give the same
 * file, whatever the number of threads. Progress and results go to stderr.
 *
 * Returns 0 on success, -1 (with a message) on failure.
 */
int build_light(const light_build_options *opt);

#endif
