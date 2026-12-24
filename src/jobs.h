#ifndef PACKGUARD_JOBS_H
#define PACKGUARD_JOBS_H

#include "report.h"

#include <stddef.h>

/*
 * The lines that packguard --jobs writes to standard output, each a JSON
 * object with an "event":
 *
 *   loading  set (malware or benign), view (raw, normalised or ast), step
 *            (read, compress or index), done, total (0 when not known)
 *   warning  message
 *   ready    seconds, threads, malware_packages, benign_packages
 *   unscanned  path, files: how many files of packages bundled inside this
 *            package file were not judged
 *   report   path (as it was sent), report (see write_report())
 *   failed   path, message
 *   fatal    message; the program ends after it
 *
 * Every path that was read gets exactly one report or failed line, in the
 * order they were sent; its unscanned line, if any, comes right before. Each function flushes and returns 0 on success and
 * -1 when standard output cannot be written.
 */

/* Names what the next loading lines are about and starts sending them. */
void job_loading(const char *set, const char *view);

/* Writes the warning line, and prints message to stderr too. */
int job_warning(const char *message);

/* Stops the loading lines and writes the ready line. */
int job_ready(double seconds, size_t threads, size_t malware_packages, size_t benign_packages);

/* Writes the unscanned line of the package file that was sent as path. */
int job_unscanned(const char *path, size_t files);

/* Writes the report line of the package that was sent as path. */
int job_report(const char *path, const package_report *report);

/* Writes the failed line of the package that was sent as path. */
int job_failed(const char *path, const char *message);

/* Writes the fatal line. */
int job_fatal(const char *message);

#endif
