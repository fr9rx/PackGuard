#ifndef PACKGUARD_PACKAGE_TEXT_H
#define PACKGUARD_PACKAGE_TEXT_H

#include "archive.h"
#include "behaviour.h"
#include "rules.h"
#include "scanner.h"
#include "trace.h"

#include <stddef.h>

/* What is read of a package: install commands, JavaScript or if it is too much, its map, files too large for one, finds, bundled files. */
typedef struct {
    install_trace trace;
    file_list code;
    int is_too_large;
    behaviour_map map;
    size_t in_parts;
    rule_finds finds;
    size_t bundled;
} package_text;

/* Returns 1 when path ends in end, whatever the case of its letters, otherwise 0. end is in lower case. */
int ends_with(const char *path, const char *end);

/* Returns how long the ending of an npm package file (.tgz or .tar.gz) at the end of path is, or 0 when it has none. */
size_t package_file_ending(const char *path);

/*
 * Returns where the last component of path starts and stores its length,
 * ignoring trailing separators.
 */
const char *last_component(const char *path, size_t *len);

/*
 * Returns path relative to root when it lies under root, its last component
 * when it is root itself, otherwise path unchanged.
 */
const char *relative_to(const char *path, const char *root);

/*
 * Splits the last component of path at its last '@' (not counting a leading
 * one) into package name and version. Without one, the whole component is
 * the name and the version is empty. The last ending bytes of path, the
 * .tgz of a package file, belong to neither. Writes into name and version,
 * each of size bytes.
 */
void package_id(const char *path, size_t ending, char *name, char *version, size_t size);

/*
 * Reads the files of the npm package file at path that a scan judges into
 * files, lists the names of all its files in names unless that is NULL, and
 * stores in *bundled how many files of packages bundled inside it are left out.
 *
 * Returns 0 on success, -1 (with a message) on failure; files is then empty.
 */
int open_package_file(archive *files, const char *path, name_list *names, size_t *bundled);

/*
 * Fills trace from the install scripts among targets, a raw view of the
 * package at path (see trace_install()), and from what they start: with follow 0
 * from nothing, with 1 up to TRACE_MAX_STEPS steps away, with 2 from all of it.
 * Each script of a package.json is a part of its own. files and names belong to a
 * package that is read from an archive; files is NULL for one on disk. A lone file
 * has no package around it, so nothing is followed from there.
 *
 * Returns 0 on success, -1 (with a message) on failure.
 */
int follow_scripts(install_trace *trace, const file_list *targets, const char *path, const archive *files,
                   name_list *names, int follow);

/*
 * Reads what the counts need of the package at path into out: the commands of
 * its install scripts and those behind them, and every JavaScript file in the
 * given view, also those that only the install scripts say are JavaScript.
 * path is a folder, a file or an npm package file. With files, which is then
 * sorted, the package is the content of that archive and path only its name.
 * Unlike a raw view of a scan it reads install scripts only at the top of the
 * package, where npm and the reference sets keep them. With has_map set it also
 * makes the map of what the same JavaScript does, from code without the work of
 * obfuscators whatever the view is, and from the payloads encoded in it, with
 * what package_facts() says about the package, and counts in out->in_parts the
 * files of more than BEHAVIOUR_PART_BYTES. With rules, which may be NULL, it
 * makes that map too, without the facts, and looks for the texts of the rules in
 * that code, in the install commands, in the names of the files and in
 * package.json; out->finds then belongs to rules. With rules, a package of more
 * than 64 MiB of JavaScript, or with more files than fit in a list of names, has
 * none of it read: out->is_too_large is 1 then, and rules_unfinished() says why.
 * May run on several threads at once, each with its own out.
 *
 * Returns 0 on success, -1 (with a message) on failure; free out with
 * free_package_text() in both cases.
 */
int read_package_text(package_text *out, const char *path, const archive *files, const view_options *view, int has_map,
                      const rule_set *rules);

/*
 * Reads the code of the package at path as it is into out: install scripts,
 * JavaScript and the payloads encoded in it, in the chunks that the raw view of
 * known mode has. out must be zero-initialised; free it with free_files().
 *
 * Returns 0 on success, -1 (with a message) on failure.
 */
int read_package_code(file_list *out, const char *path);

/* Returns the name that reports have for files of this kind. */
const char *kind_report_name(file_kind kind);

/* Frees everything text holds and leaves it empty. */
void free_package_text(package_text *text);

#endif
