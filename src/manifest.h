#ifndef PACKGUARD_MANIFEST_H
#define PACKGUARD_MANIFEST_H

#include <stddef.h>
#include <stdint.h>

#define MANIFEST_MAX_NAMES 4u

/* Where each string in a text of joined ones ends, the line break after it included. */
typedef struct {
    size_t ends[MANIFEST_MAX_NAMES];
    size_t count;
} string_ends;

/*
 * Builds the install-script text of a package.json held in json[0..len):
 * the commands of the "preinstall", "install" and "postinstall" members of
 * its top-level "scripts" object, in that order, each followed by '\n'.
 * These are the lifecycle scripts npm runs when the package is installed
 * from the registry. Members that are missing, empty or not strings are
 * left out, and when a key repeats the last one wins, as in JSON.parse.
 * Escapes are decoded to UTF-8 (a lone surrogate becomes its 3-byte form)
 * and other bytes are copied as they are. A leading UTF-8 byte order mark
 * is skipped. JSON that is not valid gives no scripts, since npm would not
 * install such a package. Values may be nested to any depth, as in JSON.parse.
 *
 * On success stores a malloc'd buffer in *out (NULL when there are no
 * scripts), its length in *out_len and where each script in it ends in *ends,
 * and returns 0. Returns -1 if memory runs out.
 */
int install_scripts(const unsigned char *json, size_t len, unsigned char **out, size_t *out_len, string_ends *ends);

/*
 * Reads a package.json as install_scripts() does, but builds the text of the
 * count string members called names, at most MANIFEST_MAX_NAMES, of its
 * top-level object section, or of the top-level object itself when section
 * is NULL.
 *
 * Returns what install_scripts() returns, or -1 when count is too large.
 */
int manifest_strings(const unsigned char *json, size_t len, const char *section, const char *const *names,
                     size_t count, unsigned char **out, size_t *out_len, string_ends *ends);

/*
 * Stores in *filled which of the count members called names, at most 64, the
 * top-level object of the package.json in json[0..len) has with something in
 * them, bit i for names[i]: a value that is not "", {}, [], 0, false or null.
 * When a key repeats the last one counts.
 *
 * Returns 0, 1 when the JSON is not valid in the sense of install_scripts() and
 * nothing is stored but 0, or -1 when memory runs out.
 */
int manifest_filled(const unsigned char *json, size_t len, const char *const *names, size_t count, uint64_t *filled);

#endif
