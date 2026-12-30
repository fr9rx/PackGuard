#ifndef PACKGUARD_TRACE_H
#define PACKGUARD_TRACE_H

#include "archive.h"
#include "commands.h"
#include "primitives.h"

#include <stddef.h>
#include <stdint.h>

#define TRACE_MAX_STEPS     3
#define TRACE_MAX_ITEMS     2000u
#define TRACE_MAX_UNREAD    500u
#define TRACE_MAX_SCRIPTS   100u
#define TRACE_MAX_TARGETS   20000u
#define TRACE_MAX_SPELLINGS 16u
#define TRACE_MAX_NAMES     (64u << 20)

typedef enum {
    TRACE_JS,
    TRACE_SHELL,
    TRACE_SCRIPT,
    TRACE_UNREAD
} trace_kind;

/* One thing that install scripts start, who starts it (SIZE_MAX for them), in which step, why it is unread, and its keywords. */
typedef struct {
    trace_kind kind;
    char *name;
    const char *reason;
    size_t from;
    int step;
    int is_started;
    int is_flagged;
    primitive_hits hits;
} trace_item;

/* The name of one file of a package and its size, which is 0 when it is not known. */
typedef struct {
    char *name;
    uint64_t size;
} listed_name;

/* The names of the files of a package; is_full is set when they were too many to keep, failed when memory ran out. */
typedef struct {
    listed_name *items;
    size_t count;
    size_t cap;
    size_t bytes;
    int is_full;
    int failed;
} name_list;

/* Where a package is: a folder, or an npm package file with what a scan has read and all names; and if all of it is followed. */
typedef struct {
    const char *path;
    const archive *files;
    name_list *names;
    int is_whole;
} package_source;

/* What install scripts start, the text of every command judged as one, started files under other names, and if there was more. */
typedef struct {
    trace_item *items;
    size_t count;
    size_t cap;
    unsigned char *commands;
    size_t commands_len;
    size_t own_len;
    archive started;
    int is_flagged;
    int is_partial;
} install_trace;

/* Appends the file called name, of size bytes, to list, which stops growing at TRACE_MAX_NAMES bytes. */
void list_name(name_list *list, const char *name, uint64_t size);

/* Appends the files of the package folder at root to list, without links and node_modules folders. */
void list_package_folder(name_list *list, const char *root);

/* Sorts list without regard to the case of ASCII letters first, then exactly, and keeps the largest file of each name. */
void sort_names(name_list *list);

/* Frees the names in list and leaves it empty. */
void free_name_list(name_list *list);

/*
 * Follows what the install scripts in text, the count parts of it as
 * sort_commands() reads them, start inside their own package, and fills out:
 *
 *   items     one per file or package.json script that is started, directly or
 *             through another one, in the order found, each only once.
 *             TRACE_JS is code that a program such as node runs, whatever the
 *             file is called, or that such code loads (see find_loads());
 *             TRACE_SHELL a shell file; TRACE_SCRIPT a script of the
 *             package.json with the pre and post scripts npm runs around it;
 *             TRACE_UNREAD something that is started and cannot be read, with
 *             the reason
 *   commands  the commands themselves, without those that only start
 *             something that is followed (see judged_commands()): first
 *             own_len bytes from text, then those of the scripts and shell
 *             files found
 *   started   the JavaScript files among the items that is_scanned_js()
 *             refuses, so that no view would read them as JavaScript
 *
 * hits of a JavaScript item are the keywords of the file, of the payloads that
 * find_payloads() finds in it and of the local files it loads. When a command
 * starts the file (is_started), is_flagged says whether they meet the
 * JavaScript setting of primitives_flagged(), and out->is_flagged whether any
 * file does.
 *
 * Following goes TRACE_MAX_STEPS steps deep, or with source->is_whole until
 * nothing new is found. It never leaves the package and does not go through
 * links. File names are looked up as Linux does and without regard to the case of
 * ASCII letters, as Windows and macOS do. When several fit each is followed, up to
 * TRACE_MAX_SPELLINGS of one name and the one that fits exactly among them.
 * At most TRACE_MAX_TARGETS commands and loads are looked at and as many files
 * found for them; past one of these limits, or past TRACE_MAX_ITEMS items or
 * TRACE_MAX_UNREAD unread ones, the last item says that there was more, and
 * out->is_partial is set. A folder and an npm package file with the same content
 * give the same result, unless a large package file would have to be unpacked too
 * often for all of it, which counts as one of these limits. Without source, which
 * may be NULL, nothing is followed: only commands is filled.
 *
 * Returns 0 on success, -1 (with a message) when memory runs out; free out
 * with free_trace() in both cases.
 */
int trace_install(install_trace *out, const unsigned char *text, const text_part *parts, size_t count,
                  const package_source *source);

/*
 * Returns 1 when trace says that install scripts start the JavaScript file called
 * name, directly or through other files. One that is more than TRACE_MAX_STEPS
 * steps away counts only when its name does not say that it is JavaScript: large
 * libraries are full of files that load each other.
 */
int is_started_js(const install_trace *trace, const char *name);

/* Returns the short name of kind for reports. */
const char *trace_kind_name(trace_kind kind);

/* Frees what trace_install() stored in trace and leaves it empty. */
void free_trace(install_trace *trace);

#endif
