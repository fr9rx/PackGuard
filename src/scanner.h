#ifndef PACKGUARD_SCANNER_H
#define PACKGUARD_SCANNER_H

#include "archive.h"
#include "chunker.h"
#include "manifest.h"
#include "prefilter.h"

#include <stddef.h>
#include <stdint.h>

typedef enum {
    FILE_JS,
    FILE_INSTALL_SCRIPT,
    FILE_OTHER
} file_kind;

typedef enum {
    CLEAN_OFF,
    CLEAN_ONLY,
    CLEAN_BOTH
} clean_mode;

/* How JavaScript is read: chunking, view (0 raw, 1 normalised, 2 AST), decoding, collapsing, cleaning and names. */
typedef struct {
    int use_cdc;
    int normalise;
    int decode;
    int collapse;
    int clean;
    int fixed_names;
} view_options;

/* A loaded file: chunks, kind, size before cleaning, index of the file it was made from in its first list, and its scripts. */
typedef struct {
    char *path;
    chunk_list chunks;
    file_kind kind;
    size_t disk_size;
    size_t origin;
    string_ends scripts;
} loaded_file;

/* A growable list of loaded files in walk order, with how many of its JavaScript files cleaning changed, solved, or read in part. */
typedef struct {
    loaded_file *items;
    size_t count;
    size_t cap;
    size_t changed;
    size_t solved;
    size_t unsolved;
    size_t uncleaned;
    size_t undecoded;
} file_list;

/* Who holds a copy of a reference chunk: a group and a package name, as indexes into the set. */
typedef struct {
    size_t group;
    size_t name;
} ref_holder;

/* One distinct reference chunk, its first file and holder, the other holders of a copy, and its C(x). */
typedef struct {
    const file_chunk *chunk;
    size_t file;
    ref_holder holder;
    size_t extra_first;
    size_t extra_count;
    size_t csize;
} ref_chunk;

/* Lowest NCD found for one chunk and the index of the reference that gave it (SIZE_MAX when none was scored). */
typedef struct {
    double ncd;
    size_t ref;
} chunk_score;

struct scan_worker;
struct thread_pool;

/* Known-malware references with cached C(x) and LZJD digests, plus one encoder per thread. */
typedef struct {
    file_list files;
    ref_chunk *refs;
    size_t count;
    size_t total_chunks;
    size_t boilerplate_chunks;
    char **group_names;
    size_t group_count;
    char **names;
    size_t name_count;
    ref_holder *extra_holders;
    size_t extra_count;
    size_t *group_refs;
    size_t *name_refs;
    char **package_names;
    size_t package_count;
    size_t *file_package;
    ref_holder *file_holder;
    size_t candidates;
    uint32_t *digest_len;
    lzjd_index index;
    uint64_t *exact_hash;
    size_t *exact_ref;
    size_t exact_cap;
    struct scan_worker *workers;
    struct thread_pool *pool;
    size_t nthreads;
} reference_set;

/*
 * Adds path to list. A regular file is added whatever its name; a directory
 * is walked recursively in strcmp() order, skipping node_modules, and only
 * its .js, .cjs and .mjs files (matched case-sensitively, as npm resolves
 * them) and its install_scripts.txt files are added. A package.json that is
 * the path itself or sits directly in it is added as its install-script
 * text only (see install_scripts()); deeper ones are skipped, since npm
 * runs no scripts from them. Empty files, and package.json files with no
 * install scripts, are left out. Paths below the given one are joined with
 * '/' on every platform. Every added file is tagged FILE_JS, FILE_INSTALL_SCRIPT
 * or FILE_OTHER: the first for .js, .cjs and .mjs, the second for package.json
 * and install_scripts.txt, the third for a file named directly on the command
 * line with another name.
 *
 * Returns 0 on success, -1 on failure (with a message on stderr).
 */
int collect_files(file_list *list, const char *path);

/*
 * Like collect_files(), with content-defined chunking when view->use_cdc is
 * nonzero. When view->normalise is nonzero only JavaScript files are
 * collected and each is replaced by the token stream of that view: the
 * normalised one (1, see normalise_js()) or the syntax tree (2, see
 * ast_js()), with repeated blocks removed (see collapse_repeats())
 * when view->collapse is nonzero. view->decode 1 appends decoded payloads
 * to the token stream inline; 2 does that too and also adds every
 * payload that find_payloads() finds in a JavaScript file as a file of its
 * own, named
 * <path>#payload<n> (n from 1), in any view: the decoded bytes in the raw
 * view, their token stream in the other two.
 *
 * view->clean is a clean_mode. With CLEAN_ONLY every JavaScript file is run
 * through clean_js() first, each view works on the cleaned text and the
 * payload files come from find_clean_payloads(). With CLEAN_BOTH the file is
 * added as with CLEAN_OFF and, when cleaning changed it, the cleaned text
 * follows as <path>#clean; the payloads that find_clean_payloads() finds and
 * that are not byte-identical to one of the original's follow as
 * <path>#clean#payload<n>, also for an unchanged file. Those extra files have
 * the index of the original in origin; every other file has its own. Install
 * scripts and other files are never cleaned. With cleaning on, list->changed,
 * list->solved and list->unsolved count the JavaScript files on disk that
 * clean_js() reported so, list->uncleaned those that a limit kept from being
 * cleaned, and list->undecoded those with more payloads than are kept.
 *
 * With view->fixed_names both token streams keep the names and the kinds of
 * strings that the author of the code cannot choose (see normalise_js_ex()).
 * References and targets must be read with the same value. The raw view does
 * not change.
 *
 * Returns 0 on success, -1 on failure.
 */
int collect_files_ex(file_list *list, const char *path, const view_options *view);

/*
 * Like collect_files_ex() on a folder root that holds the files of from: the
 * same files are added in the same order, under root/<name>, but their bytes
 * come from the archive and root is never looked up on disk.
 *
 * Returns 0 on success, -1 on failure.
 */
int collect_archive(file_list *list, const archive *from, const char *root, const view_options *view);

/*
 * Adds every file of started to list, in the order they are in, under
 * root/<name> and as JavaScript of that view, whatever it is called: for files
 * that a program such as node runs although their name does not say so (see
 * trace_install()).
 *
 * Returns 0 on success, -1 on failure.
 */
int collect_started(file_list *list, const archive *started, const char *root, const view_options *view);

/*
 * Returns 1 when collect_archive() would read the file called name in at
 * least one view, otherwise 0.
 */
int is_scanned_name(const char *name);

/* Returns 1 when the views read the file called name as JavaScript, otherwise 0. */
int is_scanned_js(const char *name);

/*
 * Returns 1 when the file called name is JavaScript, a package.json or
 * install scripts that no view reads because it lies in a node_modules
 * folder, so it belongs to a package bundled inside. Otherwise returns 0.
 */
int is_bundled_name(const char *name);

/* Frees every file in list and resets it to empty. */
void free_files(file_list *list);

/* Where references come from: the folder root, or, when files is set, that archive with its files below root. */
typedef struct {
    const char *root;
    const archive *files;
} reference_source;

/*
 * Loads every file under dir that collect_files() would add (.js, .cjs,
 * .mjs and install_scripts.txt) as a reference, splits it
 * into chunks and keeps one copy of each distinct chunk (byte-identical
 * chunks give identical NCDs, so dropping repeats never changes a score;
 * the first one in walk order is kept). When drop_boilerplate is nonzero,
 * chunks that hold only a compiled module stub (see is_boilerplate()) are
 * dropped next, and boilerplate_chunks counts them. Then caches C(x) for
 * every kept chunk using a pool of nthreads threads that is started once
 * here and reused by every later call, each thread with its own encoder.
 * Each reference file also gets a group, a package name and a package.
 * The group is the first path component below dir (in v1, the code-shape
 * folder), or the file's own name when it sits directly in dir. When that
 * component is itself a <package>@<version> folder, as in the flat reference
 * sets, the group is the normalised package name instead, so the versions of
 * one package never count as several groups. The package is the second path
 * component below dir when there is one (in v1, <package>@<version>),
 * otherwise the first; package_names[file_package[file]] names it. The
 * package name is that component without its version, normalised: lower case,
 * leading '@' removed and every run of '/', '@' and '_' written as one '/',
 * so "@scope@name" and "@scope_name" are the same package.
 * file_holder[file] gives each file's group and package name; group_names
 * and names hold them in walk order. A kept chunk belongs to its own holder
 * plus extra_holders[extra_first .. extra_first + extra_count) for the
 * other holders of a dropped copy, so per-group results stay exact.
 * group_refs and name_refs count the kept chunks whose first holder has each
 * group and package name.
 * With candidates > 0 the LZJD digest of every kept chunk is computed too
 * (see lzjd_digest()) and turned into an inverted index from digest value
 * to references (see lzjd_top()); only the digest lengths are kept. Then
 * score_chunk() runs NCD only against the candidates references with the
 * most similar digests. With 0 every reference is scored and the result is
 * exact.
 * set owns everything it points to; refs[i].chunk borrows from set->files
 * and stays valid until free_references().
 *
 * Returns 0 on success, -1 on failure; set is left empty on failure.
 */
int load_references(reference_set *set, const char *dir, size_t nthreads, size_t candidates,
                    int drop_boilerplate);

/*
 * Like load_references(), with every reference read as collect_files_ex()
 * reads it with view. When drop_boilerplate is
 * nonzero, raw reference chunks that are compiled module stubs are dropped;
 * normalised references keep every chunk, because stage 2 filters false
 * alarms. When use_exact_hash is nonzero an open-addressed hash table of the
 * kept chunks is built, so a byte-identical target chunk scores 0 without
 * running NCD.
 *
 * Returns 0 on success, -1 on failure; set is left empty on failure.
 */
int load_references_ex(reference_set *set, const char *dir, size_t nthreads, size_t candidates,
                       int drop_boilerplate, const view_options *view, int use_exact_hash);

/*
 * Like load_references_ex() with the references of source. References from an
 * archive give the same set as a folder with the same files, and tell
 * report_progress() how far reading ("read"), compressing ("compress") and
 * indexing ("index") are.
 *
 * Returns 0 on success, -1 on failure; set is left empty on failure.
 */
int load_references_from(reference_set *set, const reference_source *source, size_t nthreads, size_t candidates,
                         int drop_boilerplate, const view_options *view, int use_exact_hash);

/*
 * Scores chunk against every reference on all threads:
 * NCD(x, y) = (C(xy) - min(C(x), C(y))) / max(C(x), C(y)), with C(xy)
 * estimated as C(x) + C(y|x) (see compressed_size_given()), and stores the
 * lowest NCD in *out. Ties keep the reference that comes first.
 * When set->candidates > 0, only the set->candidates references whose LZJD
 * digests are most similar to the chunk's are scored (ties on similarity
 * keep the earlier reference), so the result can miss the true minimum.
 * When group_best is not NULL it must hold set->group_count entries and
 * receives the lowest NCD within each reference group among the
 * references scored; groups with none scored get DBL_MAX. A byte-identical
 * reference found by the exact hash then gives its own groups 0 and the
 * other candidates are still scored, so the remaining groups keep their
 * distances; without group_best such a hit ends the search.
 * set is used exclusively for the duration of the call.
 *
 * Returns 0 on success, -1 on failure.
 */
int score_chunk(reference_set *set, const file_chunk *chunk, chunk_score *out, double *group_best);

/*
 * Scores chunks[0..count) as score_chunk() does and stores the results in
 * out[0..count); the results are identical. With at least as many chunks as
 * threads, each thread takes whole chunks one after another and scores them
 * on its own, so no thread waits for the others within a chunk; with fewer,
 * each chunk is split across all threads by score_chunk().
 * When group_best is not NULL it must hold count * set->group_count entries,
 * and row i (from i * set->group_count) receives chunk i's group results as
 * in score_chunk(). When seconds is not NULL, seconds[i] receives the time
 * spent scoring chunk i (on one thread, or on all of them for a split chunk).
 * set is used exclusively for the duration of the call.
 *
 * Returns 0 on success, -1 on failure.
 */
int score_chunks(reference_set *set, const file_chunk *const *chunks, size_t count,
                 chunk_score *out, double *group_best, double *seconds);

/*
 * Scores chunks as score_chunks() does, but chunk i sees only the references
 * that would be left if every file of package name hidden[i].name and every
 * file of group hidden[i].group had not been loaded (SIZE_MAX in either
 * hides nothing by it). A chunk that a visible package also holds stays
 * visible, hidden groups get DBL_MAX, and the prefilter picks its
 * set->candidates references among the visible ones. The one difference from
 * really removing them is the order of equally similar references at the
 * prefilter's cut-off, where a chunk also held by a hidden package keeps its
 * earlier place. When nothing visible is scored, out[i] is {DBL_MAX, SIZE_MAX}. hidden may be NULL to hide nothing.
 *
 * Returns 0 on success, -1 on failure.
 */
int score_chunks_without(reference_set *set, const file_chunk *const *chunks, size_t count,
                         const ref_holder *hidden, chunk_score *out, double *group_best, double *seconds);

/* Frees everything load_references() allocated and resets set to empty. */
void free_references(reference_set *set);

#endif
