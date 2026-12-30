#include "trace.h"

#include "chunker.h"
#include "commands.h"
#include "jsloads.h"
#include "keyed_hash.h"
#include "manifest.h"
#include "message.h"
#include "normalise.h"
#include "outbuf.h"
#include "platform.h"
#include "scanner.h"

#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PROGRAM_PROBE  512u
#define ITEM_SLOTS     4096u
#define MAX_RUNS       (2 * TRACE_MAX_SPELLINGS + 2)
#define MOST_UNPACKING (UINT64_C(2) << 30)
#define MOST_WORDS     4000000u
#define PATH_WORDS     16u
#define WORD_BYTES     64u
#define MOST_CODE      ((size_t)32 << 20)
#define SEEN_SLOTS     4096u
#define PUSHED_SLOTS   65536u
#define DEEPEST_CODE   8
#define MANIFEST_NAME  "package.json"
#define MODULES_NAME   "node_modules"

static const char too_far[] = "it is more than three steps away";
static const char is_outside[] = "it lies outside the package";
static const char is_variable[] = "only running the command shows which file it is";
static const char is_missing[] = "the package has no such file";
static const char is_no_script[] = "the package.json has no such script";
static const char is_far_script[] = "it is a script of another package.json";
static const char is_language[] = "it is not JavaScript or a shell file";
static const char is_program[] = "it is a compiled program";
static const char is_unreadable[] = "it is too large or cannot be read";
static const char is_too_much[] = "the install scripts start more than a scan follows";

/* Something to follow: how it is run, who starts it, if a command does, only may, or a text names it, and its path or script. */
typedef struct {
    command_kind kind;
    size_t from;
    int is_load;
    int is_started;
    int is_guess;
    int is_mention;
    char *path;
    char *folder;
} target;

/* A growable list of targets. */
typedef struct {
    target *items;
    size_t count;
    size_t cap;
} target_list;

/* Names next to each other in the sorted list that fit the same path. */
typedef struct {
    size_t first;
    size_t count;
} name_run;

/* Where a target was found: the names that fit it on one system or another, and the package.json files of its folder. */
typedef struct {
    name_run runs[MAX_RUNS];
    size_t count;
    name_run manifests;
} place;

/* A package.json, as a number of the names, and the target whose folder it is in. */
typedef struct {
    size_t manifest;
    size_t at;
} manifest_use;

/* A JavaScript item and one that it loads. */
typedef struct {
    size_t from;
    size_t to;
} item_link;

/* The state of following one package: how far, its names, its package.json, what is left, what was found and where it is. */
typedef struct {
    install_trace *out;
    const package_source *source;
    int most_steps;
    uint64_t unpacking;
    size_t words;
    size_t parsed;
    uint64_t seen[SEEN_SLOTS];
    uint64_t *pushed;
    int depth;
    int has_own_names;
    int has_imports;
    int wants_manifest;
    unsigned char *own_name;
    size_t own_name_len;
    name_list disk;
    const name_list *names;
    int has_names;
    int has_modules;
    int wants_modules;
    int has_manifest;
    unsigned char *manifest;
    size_t manifest_len;
    target_list next;
    size_t target_count;
    size_t match_count;
    size_t unread_count;
    size_t script_count;
    uint16_t slots[ITEM_SLOTS];
    item_link *links;
    size_t link_count;
    size_t link_cap;
    out_buffer commands;
    uint64_t budget;
    int too_many;
    int failed;
} tracer;

/* The names that a second reading of an npm package file keeps, sorted by strcmp(). */
typedef struct {
    const char **names;
    size_t count;
} wanted_names;

/* Returns c in lower case when it is a capital ASCII letter, otherwise c. */
static int fold(char c)
{
    return c >= 'A' && c <= 'Z' ? c + 32 : (unsigned char)c;
}

/* Compares a and b like strcmp(), without regard to the case of ASCII letters. */
static int compare_folded(const char *a, const char *b)
{
    while (*a != '\0' && fold(*a) == fold(*b)) {
        a++;
        b++;
    }
    return fold(*a) - fold(*b);
}

/* qsort() comparator for listed_names: without regard to case first, then exactly, then the largest size first. */
static int compare_listed(const void *pa, const void *pb)
{
    const listed_name *a = pa, *b = pb;
    int c = compare_folded(a->name, b->name);
    if (c == 0)
        c = strcmp(a->name, b->name);
    if (c != 0)
        return c;
    return a->size > b->size ? -1 : a->size < b->size;
}

/* Returns a malloc'd copy of a, then b, then c, or NULL when memory runs out. */
static char *join_text(const char *a, const char *b, const char *c)
{
    size_t len = strlen(a) + strlen(b) + strlen(c) + 1;
    char *text = malloc(len);
    if (text != NULL)
        snprintf(text, len, "%s%s%s", a, b, c);
    return text;
}

void list_name(name_list *list, const char *name, uint64_t size)
{
    size_t len = strlen(name) + 1;
    if (list->is_full || list->failed)
        return;
    if (len > TRACE_MAX_NAMES - list->bytes) {
        list->is_full = 1;
        return;
    }
    if (list->count == list->cap) {
        size_t cap = list->cap ? list->cap * 2 : 64;
        listed_name *more = realloc(list->items, cap * sizeof *more);
        if (more == NULL) {
            list->failed = 1;
            return;
        }
        list->items = more;
        list->cap = cap;
    }
    char *copy = join_text(name, "", "");
    if (copy == NULL) {
        list->failed = 1;
        return;
    }
    list->bytes += len;
    list->items[list->count++] = (listed_name){copy, size};
}

void sort_names(name_list *list)
{
    size_t kept = 0;
    if (list->count > 1)
        qsort(list->items, list->count, sizeof *list->items, compare_listed);
    for (size_t i = 0; i < list->count; i++) {
        if (kept > 0 && strcmp(list->items[kept - 1].name, list->items[i].name) == 0)
            free(list->items[i].name);
        else
            list->items[kept++] = list->items[i];
    }
    list->count = kept;
}

void free_name_list(name_list *list)
{
    for (size_t i = 0; i < list->count; i++)
        free(list->items[i].name);
    free(list->items);
    *list = (name_list){0};
}

/*
 * Adds the files of folder, a path inside the package at root that is empty or
 * ends in '/', and of the folders in it to list. Links are left out, and so are
 * node_modules folders unless with_modules is set.
 */
static void list_folder(name_list *list, const char *root, const char *folder, int with_modules)
{
    char **names;
    size_t count;
    char *path = join_text(root, "/", folder);
    if (path == NULL || list_dir(path, &names, &count) != 0) {
        list->failed |= path == NULL;
        free(path);
        return;
    }
    for (size_t i = 0; i < count && !list->failed && !list->is_full; i++) {
        char *entry = join_text(path, names[i], "");
        char *name = join_text(folder, names[i], "");
        if (entry == NULL || name == NULL) {
            list->failed = 1;
        } else if (!is_link(entry)) {
            path_kind kind = path_type(entry);
            if (kind == PATH_FILE) {
                list_name(list, name, 0);
            } else if (kind == PATH_DIR && (with_modules || strcmp(names[i], MODULES_NAME) != 0)) {
                char *inner = join_text(name, "/", "");
                if (inner != NULL)
                    list_folder(list, root, inner, with_modules);
                list->failed |= inner == NULL;
                free(inner);
            }
        }
        free(entry);
        free(name);
    }
    free_names(names, count);
    free(path);
}

void list_package_folder(name_list *list, const char *root)
{
    list_folder(list, root, "", 0);
}

/* Returns 1 when path names node_modules, whatever the case of its letters, otherwise 0. */
static int names_modules(const char *path)
{
    for (; *path != '\0'; path++) {
        size_t n = 0;
        while (MODULES_NAME[n] != '\0' && fold(path[n]) == MODULES_NAME[n])
            n++;
        if (MODULES_NAME[n] == '\0')
            return 1;
    }
    return 0;
}

/*
 * Makes the names of the package ready to look up path. Those of a folder are
 * read from disk when they are first needed, and once more with its
 * node_modules folders when a path goes into one.
 */
static void need_names(tracer *tr, const char *path)
{
    int has_modules = names_modules(path);
    if (tr->has_names && (tr->source->files != NULL || tr->has_modules || !has_modules))
        return;
    if (tr->source->files != NULL) {
        sort_names(tr->source->names);
        tr->names = tr->source->names;
    } else {
        free_name_list(&tr->disk);
        list_folder(&tr->disk, tr->source->path, "", has_modules);
        sort_names(&tr->disk);
        tr->names = &tr->disk;
    }
    tr->has_names = 1;
    tr->has_modules = has_modules;
    tr->too_many |= tr->names->is_full;
    tr->failed |= tr->names->failed;
}

/*
 * Returns the number of the first name that comes after path, or with past 0
 * also of one that fits it, without regard to case. What the names at both
 * ends share with path is not compared again, so long paths cost little.
 */
static size_t find_edge(const name_list *names, const char *path, int past)
{
    size_t low = 0, high = names->count, low_same = 0, high_same = 0;
    while (low < high) {
        size_t middle = low + (high - low) / 2, same = low_same < high_same ? low_same : high_same;
        const char *name = names->items[middle].name;
        while (path[same] != '\0' && fold(name[same]) == fold(path[same]))
            same++;
        if (fold(name[same]) - fold(path[same]) < past) {
            low = middle + 1;
            low_same = same;
        } else {
            high = middle;
            high_same = same;
        }
    }
    return low;
}

/* Returns the number of the name that is exactly path, or SIZE_MAX when there is none. */
static size_t find_exactly(const name_list *names, const char *path)
{
    size_t low = find_edge(names, path, 0), high = find_edge(names, path, 1);
    while (low < high) {
        size_t middle = low + (high - low) / 2;
        int c = strcmp(names->items[middle].name, path);
        if (c == 0)
            return middle;
        if (c < 0)
            low = middle + 1;
        else
            high = middle;
    }
    return SIZE_MAX;
}

/*
 * Returns how many names fit path, without regard to case, and stores where
 * they start in *first. Of more than TRACE_MAX_SPELLINGS it takes so many, with
 * the one that is exactly path when there is one.
 */
static size_t find_names(tracer *tr, const char *path, size_t *first)
{
    size_t from = find_edge(tr->names, path, 0), end = find_edge(tr->names, path, 1);
    if (end - from > TRACE_MAX_SPELLINGS) {
        size_t exact = find_exactly(tr->names, path), last = end - TRACE_MAX_SPELLINGS;
        if (exact != SIZE_MAX)
            from = exact < last ? exact : last;
        end = from + TRACE_MAX_SPELLINGS;
        tr->too_many = 1;
    }
    *first = from;
    return end - from;
}

/* Adds run to found, unless it is empty or there already. */
static void add_run(place *found, name_run run)
{
    for (size_t i = 0; i < found->count; i++)
        if (found->runs[i].first == run.first)
            return;
    if (run.count > 0 && found->count < MAX_RUNS)
        found->runs[found->count++] = run;
}

/* Adds the names that fit path to found, as find_names() finds them. Returns 1 when there are any, otherwise 0. */
static int add_names(tracer *tr, const char *path, place *found)
{
    name_run run;
    run.count = find_names(tr, path, &run.first);
    add_run(found, run);
    return run.count > 0;
}

/*
 * Adds the code file that node runs for path, which can leave out its ending,
 * to found, as add_names() does. With is_index set the ending has to be there:
 * that is how node looks for the index file of a folder. With is_exact set one
 * of the names must be spelled exactly so, as on Linux.
 */
static int find_code(tracer *tr, const char *path, int is_index, int is_exact, place *found)
{
    static const char *const endings[] = {"", ".js", ".json", ".node", ".mjs", ".cjs", ".ts"};
    int is_found = 0;
    for (size_t i = is_index ? 1 : 0; i < sizeof endings / sizeof endings[0] && !is_found && !tr->failed; i++) {
        char *name = join_text(path, endings[i], "");
        tr->failed |= name == NULL;
        if (name != NULL && (!is_exact || find_exactly(tr->names, name) != SIZE_MAX))
            is_found = add_names(tr, name, found);
        free(name);
    }
    return is_found;
}

/* Adds the index file of folder, "" for the package itself, to found, as find_code() does. */
static int find_index(tracer *tr, const char *folder, int is_exact, place *found)
{
    char *path = join_text(folder, *folder != '\0' ? "/" : "", "index");
    int is_found = path != NULL && find_code(tr, path, 1, is_exact, found);
    tr->failed |= path == NULL;
    free(path);
    return is_found;
}

/* Returns the name number k of all that place holds, or NULL when there are no more. */
static const char *place_name(const tracer *tr, const place *place, size_t k)
{
    for (size_t i = 0; i < place->count; i++) {
        if (k < place->runs[i].count)
            return tr->names->items[place->runs[i].first + k].name;
        k -= place->runs[i].count;
    }
    return NULL;
}

/* Returns 1 when the n bytes at s, one part of a path, stand for the folder a command runs in, otherwise 0. */
static int is_here(const char *s, size_t n)
{
    static const char *const words[] = {".", "$PWD", "${PWD}", "%CD%", "%cd%", "$(pwd)", "`pwd`"};
    for (size_t i = 0; i < sizeof words / sizeof words[0]; i++)
        if (strlen(words[i]) == n && memcmp(words[i], s, n) == 0)
            return 1;
    return n == 0;
}

/*
 * Returns the malloc'd path in the package that path stands for when a command
 * runs in folder, without "." and ".." and with '/' between its parts.
 * script_folder is the folder of the shell file the command is in, which
 * "%~dp0" and "$(dirname $0)" stand for. Returns NULL with the reason in
 * *reason when the path leaves the package or holds a variable, and with
 * *reason NULL when memory runs out. With is_plain set path is a name in
 * JavaScript or in single quotes, where '$', '%', '*' and '`' are letters like
 * others.
 */
static char *join_path(const char *folder, const char *path, const char *script_folder, int is_plain, const char **reason)
{
    static const char here_shell[] = "$(dirname";
    static const char here_batch[] = "%~dp0";
    const char *const parts[] = {folder, path};
    size_t base = strlen(script_folder), len = 0;
    char *out = malloc(strlen(folder) + strlen(path) + base + 3);
    *reason = NULL;
    for (size_t k = 0; out != NULL && *reason == NULL && k < 2; k++) {
        for (const char *p = parts[k]; *p != '\0' && *reason == NULL;) {
            size_t n = strcspn(p, "/\\");
            int is_shell = strncmp(p, here_shell, sizeof here_shell - 1) == 0;
            if (!is_plain && (is_shell || strncmp(p, here_batch, sizeof here_batch - 1) == 0)) {
                n = is_shell ? strcspn(p, ")") : sizeof here_batch - 1;
                p += n + (is_shell && p[n] == ')');
                memcpy(out, script_folder, base);
                len = base;
                continue;
            }
            if (n == 2 && p[0] == '.' && p[1] == '.') {
                if (len == 0)
                    *reason = is_outside;
                while (len > 0 && out[len - 1] != '/')
                    len--;
                len -= len > 0;
            } else if (is_plain ? n > 1 || (n == 1 && *p != '.') : !is_here(p, n)) {
                if (!is_plain && (memchr(p, '$', n) != NULL || memchr(p, '%', n) != NULL || memchr(p, '`', n) != NULL
                                  || memchr(p, '*', n) != NULL))
                    *reason = is_variable;
                if (len > 0)
                    out[len++] = '/';
                memcpy(out + len, p, n);
                len += n;
            }
            p += n;
            p += *p != '\0';
        }
    }
    if (out == NULL || *reason != NULL) {
        free(out);
        return NULL;
    }
    out[len] = '\0';
    return out;
}

/* Returns the malloc'd folder part of name, "" when it has none, or NULL when memory runs out. */
static char *folder_of(const char *name)
{
    const char *end = strrchr(name, '/');
    char *folder = join_text(name, "", "");
    if (folder != NULL)
        folder[end != NULL ? (size_t)(end - name) : 0] = '\0';
    return folder;
}

/* Returns the slot of the item of that kind and name, or the empty one where it belongs. */
static size_t find_slot(const tracer *tr, trace_kind kind, const char *name)
{
    uint64_t hash = UINT64_C(14695981039346656037) + (uint64_t)kind;
    for (const char *p = name; *p != '\0'; p++)
        hash = (hash ^ (unsigned char)*p) * UINT64_C(1099511628211);
    size_t slot = (size_t)(hash ^ hash >> 32) % ITEM_SLOTS;
    while (tr->slots[slot] != 0) {
        const trace_item *item = &tr->out->items[tr->slots[slot] - 1];
        if (item->kind == kind && strcmp(item->name, name) == 0)
            break;
        slot = (slot + 1) % ITEM_SLOTS;
    }
    return slot;
}

/* Returns the index of the item of that kind and name, or SIZE_MAX when there is none. */
static size_t find_item(const tracer *tr, trace_kind kind, const char *name)
{
    size_t slot = find_slot(tr, kind, name);
    return tr->slots[slot] != 0 ? tr->slots[slot] - 1u : SIZE_MAX;
}

/*
 * Adds an item, with one place kept free for the last one that says there were
 * too many. Returns its index, or SIZE_MAX when it could not be added.
 */
static size_t add_item(tracer *tr, trace_kind kind, const char *name, size_t from, const char *reason)
{
    install_trace *out = tr->out;
    if (out->count + (reason != is_too_much) >= TRACE_MAX_ITEMS) {
        tr->too_many = 1;
        return SIZE_MAX;
    }
    if (out->count == out->cap) {
        size_t cap = out->cap ? out->cap * 2 : 16;
        trace_item *more = realloc(out->items, cap * sizeof *more);
        if (more == NULL) {
            tr->failed = 1;
            return SIZE_MAX;
        }
        out->items = more;
        out->cap = cap;
    }
    char *copy = join_text(name, "", "");
    if (copy == NULL) {
        tr->failed = 1;
        return SIZE_MAX;
    }
    size_t slot = find_slot(tr, kind, name);
    out->items[out->count] = (trace_item){.kind = kind, .name = copy, .reason = reason, .from = from};
    tr->slots[slot] = (uint16_t)++out->count;
    return out->count - 1;
}

/* Adds the item that says why name cannot be read, unless there is one for that name already or TRACE_MAX_UNREAD others. */
static void note_unread(tracer *tr, const char *name, size_t from, const char *reason)
{
    if (find_item(tr, TRACE_UNREAD, name) != SIZE_MAX)
        return;
    if (tr->unread_count == TRACE_MAX_UNREAD) {
        tr->too_many = 1;
        return;
    }
    tr->unread_count++;
    add_item(tr, TRACE_UNREAD, name, from, reason);
}

/* Counts one more command or load that is looked at. Returns 1, or 0 when there were TRACE_MAX_TARGETS already. */
static int count_target(tracer *tr)
{
    if (tr->target_count == TRACE_MAX_TARGETS) {
        tr->too_many = 1;
        return 0;
    }
    tr->target_count++;
    return 1;
}

/* Returns 1 when what a command of that kind starts under exactly the name path is an item already, otherwise 0. */
static int is_followed(const tracer *tr, command_kind kind, const char *path)
{
    if (kind == COMMAND_SCRIPT)
        return find_item(tr, TRACE_SCRIPT, path) != SIZE_MAX;
    return find_item(tr, TRACE_JS, path) != SIZE_MAX || find_item(tr, TRACE_SHELL, path) != SIZE_MAX;
}

/* Adds t to what is followed next, and takes over its path and folder, either of which can be NULL without memory. */
static void push_target(tracer *tr, target t)
{
    target_list *list = &tr->next;
    tr->failed |= t.path == NULL || t.folder == NULL;
    if (!tr->failed && list->count == list->cap) {
        size_t cap = list->cap ? list->cap * 2 : 32;
        target *more = realloc(list->items, cap * sizeof *more);
        if (more != NULL) {
            list->items = more;
            list->cap = cap;
        }
        tr->failed |= more == NULL;
    }
    if (tr->failed) {
        free(t.path);
        free(t.folder);
        return;
    }
    list->items[list->count++] = t;
}

/*
 * Adds the files that code loads to what is followed next. Item from is the
 * code, or for code on a command line, which is_started says, what holds it.
 * file_folder is where the names that the code gives start, run_folder where
 * the program runs.
 */
static void push_loads(tracer *tr, const unsigned char *code, size_t len, size_t from, int is_started,
                       const char *file_folder, const char *run_folder)
{
    load_list loads = {0};
    tr->failed |= find_loads(code, len, &loads) != 0;
    tr->too_many |= loads.too_many;
    for (size_t i = 0; i < loads.count && !tr->failed && count_target(tr); i++) {
        const js_load *load = &loads.items[i];
        const char *reason;
        if (*load->path == '/' || *load->path == '\\')
            continue;
        char *path = join_path(load->from_cwd ? run_folder : file_folder, load->path, "", tr->source->is_whole, &reason);
        if (path == NULL && reason != NULL)
            continue;
        push_target(tr, (target){.kind = COMMAND_JS, .from = from, .is_load = 1, .is_started = is_started, .path = path,
                                 .folder = join_text(run_folder, "", "")});
    }
    free_loads(&loads);
}

static void push_mentions(tracer *tr, const unsigned char *code, size_t len, size_t from, int is_started,
                          const char *file_folder, const char *run_folder, int step);

/*
 * Adds the file that command c of item from starts when what looks like a
 * variable in it is part of the name, as in node 'a$1.js', to what is followed
 * next, if the package has it and path, what c starts otherwise, is another one.
 */
static void push_as_written(tracer *tr, const command *c, const char *path, size_t from)
{
    const char *reason;
    size_t first;
    if (strpbrk(c->target, "$%`*") == NULL && strpbrk(c->folder, "$%`*") == NULL)
        return;
    char *name = join_path(c->folder, c->target, "", 1, &reason);
    char *folder = name != NULL ? join_path(c->folder, "", "", 1, &reason) : NULL;
    tr->failed |= (name == NULL || folder == NULL) && reason == NULL;
    need_names(tr, "");
    if (folder != NULL && *name != '\0' && !tr->failed && (path == NULL || strcmp(path, name) != 0)
        && find_names(tr, name, &first) > 0) {
        push_target(tr, (target){.kind = c->kind, .from = from, .is_started = 1, .is_guess = 1, .path = name, .folder = folder});
        return;
    }
    free(name);
    free(folder);
}

/*
 * Reads the count parts of text, commands that run in folder and belong to item
 * from (SIZE_MAX for the install scripts), step steps away from those: appends
 * the ones that are judged as commands to tr->commands and adds what the
 * others start to what is followed next. With is_sure 0 they come from a call in
 * JavaScript: none is judged as a command, because that code is judged itself,
 * and nothing is noted about what cannot be followed.
 */
static void study_commands(tracer *tr, size_t from, const unsigned char *text, const text_part *parts, size_t count,
                           const char *folder, const char *script_folder, int step, int is_sure)
{
    command_list list = {0};
    size_t judged_len = 0;
    unsigned char *judged = NULL;
    if (sort_commands(text, parts, count, folder, &list) == 0)
        judged = judged_commands(text, count > 0 ? parts[count - 1].end : 0, &list, &judged_len);
    for (size_t i = 0; !is_sure && i < list.count; i++)
        list.items[i].guess = 1;
    if (judged != NULL && is_sure) {
        push_text(&tr->commands, judged, judged_len);
        if (judged_len > 0 && judged[judged_len - 1] != '\n')
            push_byte(&tr->commands, '\n');
    }
    tr->failed |= judged == NULL || tr->commands.failed;
    free(judged);
    tr->too_many |= list.too_many && tr->source != NULL;
    for (size_t i = 0; tr->source != NULL && i < list.count && !tr->failed; i++) {
        const command *c = &list.items[i];
        const char *reason = NULL;
        if (c->kind == COMMAND_OTHER)
            continue;
        if (!count_target(tr))
            break;
        if (c->kind == COMMAND_UNREAD || c->kind == COMMAND_FAR_SCRIPT) {
            if (!c->guess)
                note_unread(tr, c->target, from, c->kind == COMMAND_UNREAD ? is_language : is_far_script);
            continue;
        }
        char *run_folder = join_path(c->folder, "", script_folder, 0, &reason);
        if (run_folder == NULL && reason == is_variable && tr->source->is_whole && c->kind == COMMAND_CODE)
            run_folder = join_path(c->folder, "", "", 1, &reason);
        char *path = NULL;
        if (c->kind == COMMAND_SCRIPT)
            path = join_text(c->target, "", "");
        else if (c->kind != COMMAND_CODE)
            path = join_path(c->folder, c->target, script_folder, 0, &reason);
        if (tr->source->is_whole && c->kind != COMMAND_SCRIPT && c->kind != COMMAND_CODE)
            push_as_written(tr, c, path, from);
        if (step >= tr->most_steps) {
            if (path != NULL && !c->guess && !is_followed(tr, c->kind, path))
                note_unread(tr, c->target, from, too_far);
            free(path);
        } else if (c->kind == COMMAND_SCRIPT && reason == is_outside) {
            if (!c->guess)
                note_unread(tr, c->target, from, is_far_script);
            free(path);
        } else if (c->kind == COMMAND_CODE && run_folder != NULL) {
            push_loads(tr, (const unsigned char *)c->target, strlen(c->target), from, 1, run_folder, run_folder);
            push_mentions(tr, (const unsigned char *)c->target, strlen(c->target), from, 1, run_folder, run_folder, step);
        } else if (path != NULL) {
            push_target(tr, (target){.kind = c->kind, .from = from, .is_started = 1, .is_guess = c->guess, .path = path,
                                     .folder = run_folder != NULL ? run_folder : join_text("", "", "")});
            continue;
        } else if (reason != NULL && c->kind != COMMAND_CODE) {
            if (!c->guess)
                note_unread(tr, c->target, from, reason);
        } else if (reason == NULL) {
            tr->failed = 1;
        }
        free(run_folder);
    }
    free_commands(&list);
}

/* Returns the size of the file at path, or UINT64_MAX when it cannot be told. */
static uint64_t disk_size(const char *path)
{
    FILE *f = fopen(path, "rb");
    long size = -1;
    if (f != NULL && fseek(f, 0, SEEK_END) == 0)
        size = ftell(f);
    if (f != NULL)
        fclose(f);
    return size < 0 ? UINT64_MAX : (uint64_t)size;
}

/* qsort() and bsearch() comparator for an array of C strings, ordered by strcmp(). */
static int compare_strings(const void *a, const void *b)
{
    return strcmp(*(const char *const *)a, *(const char *const *)b);
}

/* file_filter that keeps the files whose name is in the wanted_names at context. */
static int is_named_file(void *context, const char *name, uint64_t size)
{
    const wanted_names *wanted = context;
    (void)size;
    return bsearch(&name, wanted->names, wanted->count, sizeof name, compare_strings) != NULL;
}

/* Takes size bytes off what may still be read. Returns 1 when that much was left, otherwise 0. */
static int fits_budget(tracer *tr, uint64_t size)
{
    if (size > tr->budget)
        return 0;
    tr->budget -= size;
    return 1;
}

/*
 * Returns 1 when the npm package file may be unpacked once more to look for
 * files. Three steps always may. When everything is followed, only the first time
 * is free of a limit: all of them together may unpack MOST_UNPACKING bytes, so
 * that a long chain of files in a large package cannot keep a scan busy. Returns
 * 0 when too little is left, and notes that something was not followed.
 */
static int may_open(tracer *tr)
{
    uint64_t work = tr->source->files->work;
    if (!tr->source->is_whole)
        return 1;
    if (tr->unpacking > 0 && tr->unpacking + work > MOST_UNPACKING) {
        tr->too_many = 1;
        return 0;
    }
    tr->unpacking += work > 0 ? work : 1;
    return 1;
}

/*
 * Reads the count files called names into extra, sorted, leaving out those
 * that a scan has read already and those that cannot be read or are too large.
 * names is sorted here.
 */
static void read_files(tracer *tr, const char **names, size_t count, archive *extra)
{
    const package_source *source = tr->source;
    size_t kept = 0;
    if (count > 1)
        qsort(names, count, sizeof *names, compare_strings);
    for (size_t i = 0; i < count; i++) {
        if ((kept > 0 && strcmp(names[kept - 1], names[i]) == 0)
            || (source->files != NULL && archive_find(source->files, names[i]) != SIZE_MAX))
            continue;
        size_t at = source->files != NULL ? find_exactly(tr->names, names[i]) : SIZE_MAX;
        if (at != SIZE_MAX && !fits_budget(tr, tr->names->items[at].size + strlen(names[i]))) {
            tr->too_many |= source->is_whole;
            continue;
        }
        names[kept++] = names[i];
    }
    if (source->files != NULL) {
        wanted_names wanted = {names, kept};
        if (kept > 0 && may_open(tr))
            archive_open_tgz(extra, source->path, is_named_file, &wanted);
        return;
    }
    for (size_t i = 0; i < kept && !tr->failed; i++) {
        char *path = join_text(source->path, "/", names[i]);
        archive_file file = {0};
        if (path != NULL && fits_budget(tr, disk_size(path)))
            file.data = read_file(path, &file.size);
        else if (path != NULL && path_size(path) > tr->budget)
            tr->too_many |= source->is_whole;
        if (file.data != NULL && archive_add(extra, names[i], 0, file) != 0) {
            free(file.data);
            tr->failed = 1;
        }
        tr->failed |= path == NULL;
        free(path);
    }
    archive_sort(extra);
}

/* Returns the file called name from what a scan has read or from extra, or NULL when neither has it. */
static const archive_file *find_file(const tracer *tr, const archive *extra, const char *name)
{
    const archive *const places[] = {tr->source->files, extra};
    for (size_t i = 0; i < 2; i++) {
        size_t at = places[i] != NULL ? archive_find(places[i], name) : SIZE_MAX;
        if (at != SIZE_MAX)
            return &places[i]->files[at];
    }
    return NULL;
}

/* Returns the keywords in len bytes of JavaScript and in the payloads that are encoded in it. */
static primitive_hits code_hits(const unsigned char *data, size_t len)
{
    primitive_hits hits = primitives_scan(data, len);
    payload_list payloads;
    find_payloads(data, len, &payloads);
    for (size_t i = 0; i < payloads.count; i++)
        hits = primitives_union(hits, primitives_scan(payloads.data[i], payloads.len[i]));
    free_payloads(&payloads);
    return hits;
}

/*
 * Returns 1 when size bytes of code may be parsed here. When everything is
 * followed, all files together may have MOST_CODE bytes. Returns 0 when too
 * little is left, and notes that something was not followed.
 */
static int may_parse(tracer *tr, size_t size)
{
    if (!tr->source->is_whole)
        return 1;
    if (size > MOST_CODE - tr->parsed) {
        tr->too_many = 1;
        return 0;
    }
    tr->parsed += size;
    return 1;
}

/* Reads the JavaScript file that item at stands for, step steps away from the install scripts and run in folder. */
static void study_code(tracer *tr, size_t at, const archive_file *file, const char *folder, int step)
{
    trace_item *item = &tr->out->items[at];
    if (!may_parse(tr, file->size))
        return;
    item->hits = code_hits(file->data, file->size);
    if (!is_scanned_js(item->name)) {
        archive_file copy = {.size = file->size, .data = malloc(file->size ? file->size : 1)};
        if (copy.data != NULL && file->size > 0)
            memcpy(copy.data, file->data, file->size);
        if (copy.data == NULL || archive_add(&tr->out->started, item->name, 0, copy) != 0) {
            free(copy.data);
            tr->failed = 1;
        }
    }
    char *own_folder = folder_of(item->name);
    tr->failed |= own_folder == NULL;
    if (step < tr->most_steps && !tr->failed) {
        push_loads(tr, file->data, file->size, at, 0, own_folder, folder);
        push_mentions(tr, file->data, file->size, at, 0, own_folder, folder, step);
    }
    free(own_folder);
}

/*
 * Returns 1 when file, which a command names by its path alone, is no text: it
 * has no "#!" line, and there is a zero byte in its first line. That is how
 * bash tells compiled programs from scripts.
 */
static int is_compiled(const archive_file *file)
{
    size_t probe = file->size < PROGRAM_PROBE ? file->size : PROGRAM_PROBE;
    if (probe == 0 || (probe >= 2 && memcmp(file->data, "#!", 2) == 0))
        return 0;
    const unsigned char *line_end = memchr(file->data, '\n', probe);
    return memchr(file->data, '\0', line_end != NULL ? (size_t)(line_end - file->data) : probe) != NULL;
}

/*
 * Returns the malloc'd text of a shell file and stores its length in *len, or
 * returns NULL when memory runs out. UTF-16 with a byte order mark becomes one
 * byte per character, "?" for those that need more. The mark and all zero
 * bytes are left out, because shells pass over them too.
 */
static unsigned char *shell_file_text(const archive_file *file, size_t *len)
{
    const unsigned char *s = file->data;
    size_t n = file->size, count = 0;
    int is_little = n >= 2 && s[0] == 0xFF && s[1] == 0xFE, is_big = n >= 2 && s[0] == 0xFE && s[1] == 0xFF;
    size_t step = is_little || is_big ? 2 : 1;
    size_t i = step == 2 ? 2 : n >= 3 && memcmp(s, "\xEF\xBB\xBF", 3) == 0 ? 3 : 0;
    unsigned char *text = malloc(n ? n : 1);
    for (; text != NULL && i + step <= n; i += step) {
        unsigned char c = s[i];
        if (step == 2)
            c = s[i + (size_t)is_little] == 0 ? s[i + (size_t)is_big] : '?';
        if (c != '\0')
            text[count++] = c;
    }
    *len = count;
    return text;
}

/*
 * Returns how a system runs a file that a command names by its path alone: by
 * the program in its "#!" line, as shell text when it has none and no ending,
 * and otherwise COMMAND_UNREAD.
 */
static command_kind own_kind(const archive_file *file)
{
    const char *slash = strrchr(file->path, '/');
    const unsigned char *line = file->data;
    size_t len = 0;
    char program[128];
    if (file->size < 2 || line[0] != '#' || line[1] != '!')
        return strchr(slash != NULL ? slash : file->path, '.') == NULL ? COMMAND_SHELL : COMMAND_UNREAD;
    while (len < file->size && len < sizeof program - 1 && line[len] != '\n' && line[len] != '\0')
        len++;
    memcpy(program, line, len);
    program[len] = '\0';
    if (strstr(program, "node") != NULL || strstr(program, "bun") != NULL || strstr(program, "deno") != NULL
        || strstr(program, "tsx") != NULL)
        return COMMAND_JS;
    return strstr(program, "sh") != NULL ? COMMAND_SHELL : COMMAND_UNREAD;
}

/*
 * Returns 0 when no code starts like the len bytes at data, because a control
 * character or a byte that is no UTF-8 stands first or right behind the first
 * word, as in compiled programs, archives and pictures. Otherwise returns 1.
 */
static int starts_like_code(const unsigned char *data, size_t len)
{
    size_t at = 0;
    while (at < len && (data[at] == '_' || data[at] == '$' || (data[at] >= '0' && data[at] <= '9')
                        || ((data[at] | 32) >= 'a' && (data[at] | 32) <= 'z')))
        at++;
    if (at == len)
        return 1;
    unsigned char c = data[at];
    if (c < 0x80)
        return c != 0x7f && (c >= ' ' || (c >= '\t' && c <= '\r'));
    size_t more = c >= 0xf0 ? 3 : c >= 0xe0 ? 2 : 1;
    int is_text = c >= 0xc2 && c <= 0xf4 && len - at > more;
    for (size_t k = 1; is_text && k <= more; k++)
        is_text = (data[at + k] & 0xc0) == 0x80;
    return is_text;
}

/*
 * Returns 1 when file, which code only names in a text, is JavaScript by its
 * name or by its content, otherwise 0.
 */
static int could_run(tracer *tr, const char *name, const archive_file *file)
{
    if (is_scanned_js(name))
        return 1;
    if (!starts_like_code(file->data, file->size))
        return 0;
    if (!may_parse(tr, file->size < JAVASCRIPT_PROBE ? file->size : JAVASCRIPT_PROBE))
        return 0;
    int rc = is_javascript(file->data, file->size);
    tr->failed |= rc < 0;
    return rc > 0;
}

/* Records that item from loads item to. */
static void add_link(tracer *tr, size_t from, size_t to)
{
    if (tr->link_count == tr->link_cap) {
        size_t cap = tr->link_cap ? tr->link_cap * 2 : 32;
        item_link *more = realloc(tr->links, cap * sizeof *more);
        if (more == NULL) {
            tr->failed = 1;
            return;
        }
        tr->links = more;
        tr->link_cap = cap;
    }
    tr->links[tr->link_count++] = (item_link){from, to};
}

/*
 * Follows target t to the file called name, whose content is file, NULL when it
 * could not be read, step steps away from the install scripts: reads it unless
 * that was done before.
 */
static void start_file(tracer *tr, const target *t, const char *name, const archive_file *file, int step)
{
    size_t len = strlen(name);
    if (t->kind == COMMAND_JS && len > 5 && compare_folded(name + len - 5, ".json") == 0)
        return;
    if (t->kind == COMMAND_JS && len > 5 && compare_folded(name + len - 5, ".node") == 0) {
        if (!t->is_mention)
            note_unread(tr, name, t->from, is_program);
        return;
    }
    if (t->is_mention && (file == NULL || !could_run(tr, name, file)))
        return;
    if (file == NULL) {
        note_unread(tr, name, t->from, is_unreadable);
        return;
    }
    if (t->kind == COMMAND_FILE && is_compiled(file)) {
        note_unread(tr, name, t->from, is_program);
        return;
    }
    command_kind run_as = t->kind == COMMAND_FILE ? own_kind(file) : t->kind;
    if (run_as == COMMAND_UNREAD) {
        note_unread(tr, name, t->from, is_language);
        return;
    }
    trace_kind kind = run_as == COMMAND_JS ? TRACE_JS : TRACE_SHELL;
    size_t at = find_item(tr, kind, name);
    int is_new = at == SIZE_MAX;
    if (is_new)
        at = add_item(tr, kind, name, t->from, NULL);
    if (at == SIZE_MAX)
        return;
    if (is_new)
        tr->out->items[at].step = step;
    tr->out->items[at].is_started |= t->is_started;
    if (t->is_load && !t->is_started)
        add_link(tr, t->from, at);
    if (is_new && kind == TRACE_JS) {
        study_code(tr, at, file, t->folder, step);
    } else if (is_new) {
        size_t text_len;
        int is_batch = len > 4 && (compare_folded(name + len - 4, ".bat") == 0 || compare_folded(name + len - 4, ".cmd") == 0);
        unsigned char *text = shell_file_text(file, &text_len);
        char *script_folder = folder_of(name);
        tr->failed |= script_folder == NULL || text == NULL;
        text_part whole = {text_len, is_batch ? TEXT_BATCH : TEXT_SHELL};
        if (!tr->failed)
            study_commands(tr, at, text, &whole, 1, t->folder, script_folder, step, 1);
        free(script_folder);
        free(text);
    }
}

/*
 * Returns 1 when npm takes the package.json of the package itself for a
 * command that runs in folder, "" for the package, and 0 when it finds
 * another one there or on the way up.
 */
static int is_own_manifest(tracer *tr, const char *folder)
{
    size_t end = strlen(folder), first;
    if (end == 0)
        return 1;
    char *path = join_text(folder, "/", MANIFEST_NAME);
    int is_own = 1;
    tr->failed |= path == NULL;
    need_names(tr, folder);
    while (end > 0 && is_own && !tr->failed) {
        memcpy(path + end, "/" MANIFEST_NAME, sizeof "/" MANIFEST_NAME);
        is_own = find_names(tr, path, &first) == 0;
        while (end > 0 && path[end - 1] != '/')
            end--;
        end -= end > 0;
    }
    free(path);
    return is_own;
}

/* Reads the package.json of the package into tr->manifest, which stays NULL when there is none. */
static void need_manifest(tracer *tr)
{
    const archive *files = tr->source->files;
    if (tr->has_manifest)
        return;
    tr->has_manifest = 1;
    if (files != NULL) {
        size_t at = archive_find(files, MANIFEST_NAME);
        if (at != SIZE_MAX)
            tr->manifest = archive_read(files, at, &tr->manifest_len);
        return;
    }
    char *path = join_text(tr->source->path, "/", MANIFEST_NAME);
    if (path != NULL && path_type(path) == PATH_FILE)
        tr->manifest = read_file(path, &tr->manifest_len);
    tr->failed |= path == NULL;
    free(path);
}

/* Reads the commands of the script of the package.json that target t names, step steps away from the install scripts. */
static void read_script(tracer *tr, const target *t, int step)
{
    unsigned char *text = NULL;
    size_t len = 0;
    string_ends ends = {{0}, 0};
    text_part parts[3];
    need_manifest(tr);
    char *before = join_text("pre", t->path, "");
    char *after = join_text("post", t->path, "");
    const char *const names[] = {before, t->path, after};
    if (before == NULL || after == NULL
        || (tr->manifest != NULL
            && manifest_strings(tr->manifest, tr->manifest_len, "scripts", names, 3, &text, &len, &ends) != 0))
        tr->failed = 1;
    else if (len == 0 && !t->is_guess)
        note_unread(tr, t->path, t->from, is_no_script);
    size_t at = !tr->failed && len > 0 ? add_item(tr, TRACE_SCRIPT, t->path, t->from, NULL) : SIZE_MAX;
    for (size_t i = 0; i < ends.count; i++)
        parts[i] = (text_part){ends.ends[i], TEXT_SCRIPT};
    if (at != SIZE_MAX)
        study_commands(tr, at, text, parts, ends.count, "", "", step, 1);
    free(text);
    free(before);
    free(after);
}

/*
 * Follows target t to the script that it names, step steps away from the
 * install scripts, unless that was done before or the script is one of another
 * package.json.
 */
static void start_script(tracer *tr, const target *t, int step)
{
    int is_known = find_item(tr, TRACE_SCRIPT, t->path) != SIZE_MAX;
    if (is_known && *t->folder == '\0')
        return;
    if (tr->script_count == TRACE_MAX_SCRIPTS) {
        tr->too_many = 1;
        return;
    }
    tr->script_count++;
    int is_own = is_own_manifest(tr, t->folder);
    if (is_own && !is_known)
        read_script(tr, t, step);
    else if (!is_own && !t->is_guess)
        note_unread(tr, t->path, t->from, is_far_script);
}

/*
 * Finds the main file of folder, whose package.json is manifest (NULL when it
 * could not be read), and adds it to found: the file its "main" names, or the
 * index file when there is no such file. As in find_target() that can be
 * another one on Linux than on Windows. Sets tr->wants_modules when it is in a
 * node_modules folder whose names were not read.
 */
static void find_main(tracer *tr, const char *folder, const archive_file *manifest, place *found)
{
    static const char *const names[] = {"main"};
    unsigned char *text = NULL;
    size_t len = 0;
    string_ends ends;
    char *path = NULL;
    if (manifest != NULL && manifest_strings(manifest->data, manifest->size, NULL, names, 1, &text, &len, &ends) != 0)
        tr->failed = 1;
    if (len > 1) {
        const char *reason;
        text[len - 1] = '\0';
        path = join_path(folder, (const char *)text, "", tr->source->is_whole, &reason);
        tr->failed |= path == NULL && reason == NULL;
        tr->wants_modules |= path != NULL && names_modules(path) && tr->source->files == NULL && !tr->has_modules;
    }
    for (int is_exact = 1; is_exact >= 0; is_exact--) {
        int is_found = path != NULL && *path != '\0' && find_code(tr, path, 0, is_exact, found);
        if (!is_found && (path == NULL || !find_index(tr, path, is_exact, found)))
            find_index(tr, folder, is_exact, found);
    }
    free(path);
    free(text);
}

/*
 * Looks for the file that target t names and stores where it is in *found: a
 * file, or a folder with a package.json or an index file. It looks twice, for
 * one that is spelled exactly so, as Linux does, and without regard to case, as
 * Windows does. When those are two, both are found. Of several package.json
 * files whose names differ only in case it finds each, because Windows unpacks
 * them all into one folder, where the last one in the package file stays.
 */
static void find_target(tracer *tr, const target *t, place *found)
{
    if (t->kind != COMMAND_JS && *t->path == '\0')
        return;
    if (t->kind != COMMAND_JS) {
        add_names(tr, t->path, found);
        return;
    }
    char *manifest = join_text(t->path, *t->path != '\0' ? "/" : "", MANIFEST_NAME);
    tr->failed |= manifest == NULL;
    for (int is_exact = 1; is_exact >= 0 && !tr->failed; is_exact--) {
        if (*t->path != '\0' && find_code(tr, t->path, 0, is_exact, found))
            continue;
        name_run run = {is_exact ? find_exactly(tr->names, manifest) : 0, 1};
        if (!is_exact)
            run.count = find_names(tr, manifest, &run.first);
        if (run.count == 0 || run.first == SIZE_MAX)
            find_index(tr, t->path, is_exact, found);
        else
            found->manifests = run;
    }
    free(manifest);
}

/* qsort() comparator for an array of manifest_use, ordered by the package.json. */
static int compare_uses(const void *a, const void *b)
{
    size_t x = ((const manifest_use *)a)->manifest, y = ((const manifest_use *)b)->manifest;
    return (x > y) - (x < y);
}

/*
 * Reads the package.json files that places names, each once, and adds the main
 * file of each of those folders to its place.
 */
static void find_mains(tracer *tr, const target_list *now, place *places)
{
    size_t count = 0;
    archive extra = {0};
    for (size_t i = 0; i < now->count; i++)
        count += places[i].manifests.count;
    const char **names = malloc((count ? count : 1) * sizeof *names);
    manifest_use *uses = malloc((count ? count : 1) * sizeof *uses);
    tr->failed |= names == NULL || uses == NULL;
    count = 0;
    for (size_t i = 0; i < now->count && !tr->failed; i++)
        for (size_t k = 0; k < places[i].manifests.count; k++) {
            size_t manifest = places[i].manifests.first + k;
            names[count] = tr->names->items[manifest].name;
            uses[count++] = (manifest_use){manifest, i};
        }
    if (count > 0 && !tr->failed) {
        read_files(tr, names, count, &extra);
        qsort(uses, count, sizeof *uses, compare_uses);
    }
    place found = {0};
    for (size_t k = 0; k < count && !tr->failed; k++) {
        if (k == 0 || uses[k - 1].manifest != uses[k].manifest) {
            const char *name = tr->names->items[uses[k].manifest].name;
            char *folder = folder_of(name);
            found.count = 0;
            if (folder != NULL)
                find_main(tr, folder, find_file(tr, &extra, name), &found);
            tr->failed |= folder == NULL;
            free(folder);
        }
        for (size_t i = 0; i < found.count; i++)
            add_run(&places[uses[k].at], found.runs[i]);
    }
    archive_free(&extra);
    free(names);
    free(uses);
}

/* Returns 1 when the mention that hash stands for was looked up a short while ago, and otherwise 0, and remembers it. */
static int was_seen(tracer *tr, uint64_t hash)
{
    uint64_t *slot = &tr->seen[hash % SEEN_SLOTS];
    int is_same = *slot == hash;
    *slot = hash;
    return is_same;
}

/*
 * Returns 1 when the mention that hash, which is not 0, stands for was added to
 * what is followed before, and otherwise 0, and remembers it for good. There is
 * room, because each is counted next and TRACE_MAX_TARGETS is the most.
 */
static int was_pushed(tracer *tr, uint64_t hash)
{
    if (tr->pushed == NULL && (tr->pushed = calloc(PUSHED_SLOTS, sizeof *tr->pushed)) == NULL) {
        tr->failed = 1;
        return 1;
    }
    size_t slot = hash % PUSHED_SLOTS;
    while (tr->pushed[slot] != 0 && tr->pushed[slot] != hash)
        slot = (slot + 1) % PUSHED_SLOTS;
    int is_there = tr->pushed[slot] == hash;
    if (!is_there && tr->target_count < TRACE_MAX_TARGETS)
        tr->pushed[slot] = hash;
    return is_there;
}

/* What see_mention() needs: the state, the item whose code it is or if a command holds it, the file's and the program's folder, commands. */
typedef struct {
    tracer *tr;
    size_t from;
    int is_started;
    const char *folders[2];
    out_buffer commands;
} mention_view;

/*
 * Adds the file that word names in a text, counted from folder, to what is
 * followed next when the package has it. Only a word that starts with "./" or
 * "../" may leave out the ending or name a folder. is_plain is as for
 * join_path().
 */
static void follow_word(const mention_view *view, const char *word, const char *folder, int is_plain)
{
    tracer *tr = view->tr;
    const char *reason;
    place found = {0};
    size_t first, len = strlen(word), dots;
    if (len > 5 && (compare_folded(word + len - 5, ".json") == 0 || compare_folded(word + len - 5, ".node") == 0))
        return;
    while (*word == '/' || *word == '\\')
        word++;
    dots = strspn(word, ".");
    int is_path = dots > 0 && dots < 3 && (word[dots] == '/' || word[dots] == '\\');
    tr->words += (1 + (strlen(folder) + len) / WORD_BYTES) * (is_path ? PATH_WORDS : 1);
    if (tr->words > MOST_WORDS) {
        tr->too_many = 1;
        return;
    }
    char *path = join_path(folder, word, "", is_plain, &reason);
    uint64_t hash = path != NULL ? keyed_hash((uint64_t)(is_path + 2 * view->is_started), path, strlen(path)) | 1 : 0;
    tr->failed |= path == NULL && reason == NULL;
    if (path == NULL || *path == '\0' || strcmp(path, folder) == 0 || was_seen(tr, hash)) {
        free(path);
        return;
    }
    target t = {.kind = COMMAND_JS, .from = view->from, .is_load = 1, .is_started = view->is_started, .is_guess = 1,
                .is_mention = 1, .path = path};
    if (is_path)
        find_target(tr, &t, &found);
    int is_there = is_path ? found.count > 0 || found.manifests.count > 0 : find_names(tr, path, &first) > 0;
    int is_unlisted = tr->source->files == NULL && !tr->has_modules && names_modules(path);
    if ((!is_there && !is_unlisted) || is_followed(tr, COMMAND_JS, path) || was_pushed(tr, hash) || !count_target(tr)) {
        free(path);
        return;
    }
    t.folder = join_text(view->folders[1], "", "");
    push_target(tr, t);
}

/* Returns 1 when text stands in the package.json of the package or could, written with escapes, otherwise 0. */
static int is_in_manifest(const tracer *tr, const char *text)
{
    size_t n = strlen(text);
    for (size_t i = 0; tr->manifest != NULL && i < tr->manifest_len; i++) {
        size_t left = tr->manifest_len - i;
        if ((left >= n && memcmp(tr->manifest + i, text, n) == 0) || (left >= 2 && memcmp(tr->manifest + i, "\\u", 2) == 0))
            return 1;
    }
    return 0;
}

/* Reads from the package.json, once, under which names code of the package can load files that only the package.json says. */
static void need_own_names(tracer *tr)
{
    static const char *const names[] = {"name"};
    string_ends ends;
    unsigned char *text = NULL;
    size_t len = 0;
    if (tr->has_own_names)
        return;
    tr->has_own_names = 1;
    need_manifest(tr);
    tr->has_imports = is_in_manifest(tr, "\"imports\"");
    if (!is_in_manifest(tr, "\"exports\""))
        return;
    tr->failed |= manifest_strings(tr->manifest, tr->manifest_len, NULL, names, 1, &text, &len, &ends) != 0;
    if (len > 1) {
        text[len - 1] = '/';
        tr->own_name = text;
        tr->own_name_len = len;
    } else {
        free(text);
    }
}

/* Returns the value of the hexadecimal digit c, or -1 when it is none. */
static int hex_digit(char c)
{
    static const char digits[] = "0123456789abcdef";
    const char *at = c != '\0' ? strchr(digits, fold(c)) : NULL;
    return at != NULL ? (int)(at - digits) : -1;
}

/* Follows the name text from the folder of the file and from that of the program, with is_plain as for join_path(). */
static void follow_from_both(const mention_view *view, const char *text, int is_plain)
{
    follow_word(view, text, view->folders[0], is_plain);
    if (strcmp(view->folders[0], view->folders[1]) != 0)
        follow_word(view, text, view->folders[1], is_plain);
}

/*
 * Follows the name text in every way it can be meant: as it is, as part of a
 * command, where "$PWD/a.js" is "a.js", and as import reads it, for which a name
 * is an address: "./a%2Ejs?b" is "./a.js" there, and line breaks do not count.
 */
static void follow_name(const mention_view *view, const char *text)
{
    char name[MENTION_MOST + 1];
    size_t n = 0;
    follow_from_both(view, text, 1);
    if (strpbrk(text, "$%`") != NULL)
        follow_from_both(view, text, 0);
    if (strpbrk(text, "?#%\t\r\n") == NULL)
        return;
    for (const char *p = text; *p != '\0' && *p != '?' && *p != '#' && n < MENTION_MOST; p++) {
        if (*p == '\t' || *p == '\r' || *p == '\n')
            continue;
        int high = *p == '%' ? hex_digit(p[1]) : -1;
        int low = high >= 0 ? hex_digit(p[2]) : -1;
        int is_byte = low >= 0 && high + low > 0;
        name[n++] = is_byte ? (char)(high * 16 + low) : *p;
        p += is_byte ? 2 : 0;
    }
    name[n] = '\0';
    follow_from_both(view, name, 1);
}

/* mention_sink that follows a name, and keeps a command with a byte in front that says where its paths start. */
static void see_mention(void *context, const char *text, int is_command, int from_file)
{
    mention_view *view = context;
    tracer *tr = view->tr;
    if (tr->failed)
        return;
    if (is_command) {
        push_byte(&view->commands, from_file ? 'f' : 'r');
        push_text(&view->commands, (const unsigned char *)text, strlen(text) + 1);
        return;
    }
    follow_name(view, text);
    size_t own = tr->own_name_len;
    if ((*text == '#' && tr->has_imports)
        || (own > 0 && strncmp(text, (const char *)tr->own_name, own - 1) == 0 && (text[own - 1] == '/' || text[own - 1] == '\0')))
        tr->wants_manifest = 1;
}

/*
 * Follows what the JavaScript of item from, step steps away from the install
 * scripts, names in its strings, when all of the package is followed: files, and
 * commands that it runs. from, is_started and the folders are as for
 * push_loads(). A name such as "#a" or "<own name>/a" can stand for a file that
 * only the package.json says, so the texts in there are looked at as well.
 */
static void push_mentions(tracer *tr, const unsigned char *code, size_t len, size_t from, int is_started,
                          const char *file_folder, const char *run_folder, int step)
{
    mention_view view = {.tr = tr, .from = from, .is_started = is_started, .folders = {file_folder, run_folder}};
    if (!tr->source->is_whole || tr->failed)
        return;
    if (tr->depth == DEEPEST_CODE) {
        tr->too_many = 1;
        return;
    }
    tr->depth++;
    need_names(tr, "");
    need_own_names(tr);
    int had_manifest = tr->wants_manifest, is_one_folder = strcmp(file_folder, run_folder) == 0;
    tr->failed |= find_mentions(code, len, see_mention, &view) != 0 || view.commands.failed;
    for (size_t at = 0; at < view.commands.len && !tr->failed;) {
        const char *text = (const char *)view.commands.data + at + 1;
        int runs = view.commands.data[at] == 'f' || is_one_folder ? 1 : 2;
        text_part whole = {strlen(text), TEXT_SCRIPT};
        for (int k = 0; k < runs && !tr->failed; k++)
            study_commands(tr, from, (const unsigned char *)text, &whole, 1, view.folders[k], file_folder, step, 0);
        at += whole.end + 2;
    }
    free(view.commands.data);
    if (tr->wants_manifest && !had_manifest && !tr->failed) {
        mention_view own = {.tr = tr, .from = from, .is_started = is_started, .folders = {"", ""}};
        out_buffer object = {0};
        push_byte(&object, '(');
        push_text(&object, tr->manifest, tr->manifest_len);
        push_byte(&object, ')');
        tr->failed |= object.failed || find_mentions(object.data, object.len, see_mention, &own) != 0;
        free(object.data);
        free(own.commands.data);
    }
    tr->depth--;
}

/*
 * Looks for the files of all targets and stores where they are in places. When
 * the main file of a folder is in node_modules it starts again with the names
 * from there, so that a folder gives what an npm package file gives.
 */
static void find_places(tracer *tr, const target_list *now, place *places)
{
    int is_done = 0;
    while (!is_done && !tr->failed) {
        tr->wants_modules = 0;
        for (size_t i = 0; i < now->count && !tr->failed; i++) {
            places[i] = (place){0};
            if (now->items[i].kind != COMMAND_SCRIPT)
                find_target(tr, &now->items[i], &places[i]);
        }
        if (!tr->failed)
            find_mains(tr, now, places);
        is_done = !tr->wants_modules;
        if (!is_done)
            need_names(tr, MODULES_NAME);
    }
}

/*
 * Reads the files that places names, up to TRACE_MAX_TARGETS in all steps
 * together, follows them step steps away from the install scripts, and notes
 * what is missing.
 */
static void start_files(tracer *tr, const target_list *now, place *places, int step)
{
    size_t count = 0;
    archive extra = {0};
    for (size_t i = 0; i < now->count; i++)
        for (size_t k = 0; k < places[i].count; k++) {
            name_run *run = &places[i].runs[k];
            size_t left = TRACE_MAX_TARGETS - tr->match_count;
            tr->too_many |= run->count > left;
            run->count = run->count > left ? left : run->count;
            tr->match_count += run->count;
            count += run->count;
        }
    const char **names = malloc((count ? count : 1) * sizeof *names), *name;
    tr->failed |= names == NULL;
    count = 0;
    for (size_t i = 0; i < now->count && !tr->failed; i++)
        for (size_t k = 0; (name = place_name(tr, &places[i], k)) != NULL; k++) {
            trace_kind kind = now->items[i].kind == COMMAND_JS ? TRACE_JS : TRACE_SHELL;
            if (now->items[i].kind == COMMAND_FILE || find_item(tr, kind, name) == SIZE_MAX)
                names[count++] = name;
        }
    if (count > 0 && !tr->failed)
        read_files(tr, names, count, &extra);
    for (size_t i = 0; i < now->count && !tr->failed; i++) {
        const target *t = &now->items[i];
        if (t->kind == COMMAND_SCRIPT)
            continue;
        if (places[i].count == 0 && !t->is_load && !t->is_guess)
            note_unread(tr, *t->path != '\0' ? t->path : ".", t->from, is_missing);
        for (size_t k = 0; !tr->failed && (name = place_name(tr, &places[i], k)) != NULL; k++) {
            trace_kind kind = t->kind == COMMAND_JS ? TRACE_JS : TRACE_SHELL;
            size_t at = t->kind == COMMAND_FILE ? SIZE_MAX : find_item(tr, kind, name);
            const archive_file *file = find_file(tr, &extra, name);
            if (at != SIZE_MAX && file == NULL) {
                tr->out->items[at].is_started |= t->is_started;
                if (t->is_load && !t->is_started)
                    add_link(tr, t->from, at);
            } else {
                start_file(tr, t, name, file, step);
            }
        }
    }
    archive_free(&extra);
    free(names);
}

/* Compares two targets, with 0 for those that start or load the same thing for the same item. */
static int compare_starts(const target *a, const target *b)
{
    if (a->kind != b->kind)
        return a->kind < b->kind ? -1 : 1;
    int c = a->is_load * 4 + a->is_started * 2 + a->is_guess - b->is_load * 4 - b->is_started * 2 - b->is_guess;
    if (c != 0)
        return c;
    if (a->is_load && !a->is_started && a->from != b->from)
        return a->from < b->from ? -1 : 1;
    c = strcmp(a->path, b->path);
    return c != 0 || a->kind != COMMAND_SCRIPT ? c : strcmp(a->folder, b->folder);
}

/* qsort() comparator for pointers into one array of targets: compare_starts(), then their order in the array. */
static int compare_targets(const void *pa, const void *pb)
{
    const target *a = *(const target *const *)pa, *b = *(const target *const *)pb;
    int c = compare_starts(a, b);
    return c != 0 ? c : (a > b) - (a < b);
}

/* Keeps the first of the targets that start or load the same thing, in the order they are in. */
static void drop_repeats(tracer *tr, target_list *list)
{
    target **sorted = malloc((list->count ? list->count : 1) * sizeof *sorted);
    size_t kept = 0, first = 0;
    if (sorted == NULL) {
        tr->failed = 1;
        return;
    }
    for (size_t i = 0; i < list->count; i++)
        sorted[i] = &list->items[i];
    qsort(sorted, list->count, sizeof *sorted, compare_targets);
    for (size_t i = 1; i < list->count; i++) {
        if (compare_starts(sorted[first], sorted[i]) != 0) {
            first = i;
            continue;
        }
        free(sorted[i]->path);
        free(sorted[i]->folder);
        sorted[i]->path = NULL;
    }
    for (size_t i = 0; i < list->count; i++)
        if (list->items[i].path != NULL)
            list->items[kept++] = list->items[i];
    list->count = kept;
    free(sorted);
}

/* Follows everything in tr->next, which is step steps away from the install scripts, and refills it from there. */
static void follow_step(tracer *tr, int step)
{
    target_list now = tr->next;
    tr->next = (target_list){0};
    drop_repeats(tr, &now);
    place *places = calloc(now.count ? now.count : 1, sizeof *places);
    tr->failed |= places == NULL;
    for (size_t i = 0; i < now.count && !tr->failed; i++) {
        if (now.items[i].kind == COMMAND_SCRIPT)
            start_script(tr, &now.items[i], step);
        else
            need_names(tr, now.items[i].path);
    }
    if (!tr->failed)
        find_places(tr, &now, places);
    if (!tr->failed)
        start_files(tr, &now, places, step);
    free(places);
    for (size_t i = 0; i < now.count; i++) {
        free(now.items[i].path);
        free(now.items[i].folder);
    }
    free(now.items);
}

/* Gives every JavaScript item the keywords of what it loads, up to steps files away, then judges the ones that commands start. */
static void judge_items(tracer *tr, int steps)
{
    install_trace *out = tr->out;
    for (int step = 0; step < steps; step++)
        for (size_t i = tr->link_count; i-- > 0;) {
            trace_item *from = &out->items[tr->links[i].from];
            from->hits = primitives_union(from->hits, out->items[tr->links[i].to].hits);
        }
    for (size_t i = 0; i < out->count; i++) {
        trace_item *item = &out->items[i];
        item->is_flagged = item->kind == TRACE_JS && item->is_started && primitives_flagged(item->hits, 0);
        out->is_flagged |= item->is_flagged;
    }
}

int trace_install(install_trace *out, const unsigned char *text, const text_part *parts, size_t count,
                  const package_source *source)
{
    int is_whole = source != NULL && source->is_whole, step = 1;
    tracer tr = {.out = out, .source = source, .most_steps = is_whole ? INT_MAX : TRACE_MAX_STEPS, .budget = ARCHIVE_MAX_TAR_KEPT};
    *out = (install_trace){0};
    study_commands(&tr, SIZE_MAX, text, parts, count, "", "", 0, 1);
    out->own_len = tr.commands.len;
    for (; step <= tr.most_steps && tr.next.count > 0 && !tr.failed; step++)
        follow_step(&tr, step);
    judge_items(&tr, step > TRACE_MAX_STEPS ? step : TRACE_MAX_STEPS);
    out->is_partial = tr.too_many;
    if (tr.too_many)
        add_item(&tr, TRACE_UNREAD, "", SIZE_MAX, is_too_much);
    out->commands = take_bytes(&tr.commands, &out->commands_len);
    int failed = tr.failed || out->commands == NULL;
    for (size_t i = 0; i < tr.next.count; i++) {
        free(tr.next.items[i].path);
        free(tr.next.items[i].folder);
    }
    free(tr.next.items);
    free(tr.links);
    free(tr.own_name);
    free(tr.pushed);
    free(tr.manifest);
    free_name_list(&tr.disk);
    if (failed)
        complain("following the install scripts ran out of memory");
    return failed ? -1 : 0;
}

int is_started_js(const install_trace *trace, const char *name)
{
    for (size_t i = 0; i < trace->count; i++)
        if (trace->items[i].kind == TRACE_JS && strcmp(trace->items[i].name, name) == 0)
            return trace->items[i].step <= TRACE_MAX_STEPS || !is_scanned_js(name);
    return 0;
}

const char *trace_kind_name(trace_kind kind)
{
    static const char *const names[] = {"js", "shell", "script", "unread"};
    return names[kind];
}

void free_trace(install_trace *trace)
{
    for (size_t i = 0; i < trace->count; i++)
        free(trace->items[i].name);
    free(trace->items);
    free(trace->commands);
    archive_free(&trace->started);
    *trace = (install_trace){0};
}
