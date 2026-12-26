#include "trace.h"

#include "chunker.h"
#include "commands.h"
#include "jsloads.h"
#include "manifest.h"
#include "message.h"
#include "normalise.h"
#include "outbuf.h"
#include "platform.h"
#include "scanner.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PROGRAM_PROBE 8000u
#define MANIFEST_NAME "package.json"
#define MODULES_NAME  "node_modules"

static const char too_far[] = "it is more than three steps away";
static const char is_outside[] = "it lies outside the package";
static const char is_variable[] = "only running the command shows which file it is";
static const char is_missing[] = "the package has no such file";
static const char is_no_script[] = "the package.json has no such script";
static const char is_language[] = "it is not JavaScript or a shell file";
static const char is_program[] = "it is a compiled program";
static const char is_unreadable[] = "it is too large or cannot be read";
static const char is_too_much[] = "the install scripts start more than a scan follows";

/* Something to follow: how it is run, who starts it, whether a command does, and its path, or its name for a script. */
typedef struct {
    command_kind kind;
    size_t from;
    int is_load;
    int is_started;
    char *path;
    char *folder;
} target;

/* A growable list of targets. */
typedef struct {
    target *items;
    size_t count;
    size_t cap;
} target_list;

/* Where a target was found: a run of the names, and the package.json of the folder it names (SIZE_MAX without one). */
typedef struct {
    size_t first;
    size_t count;
    size_t manifest;
} place;

/* A JavaScript item and one that it loads. */
typedef struct {
    size_t from;
    size_t to;
} item_link;

/* The state of following one package: its names, its package.json, what is left to follow and what was found. */
typedef struct {
    install_trace *out;
    const package_source *source;
    name_list disk;
    const name_list *names;
    int has_names;
    int has_modules;
    int has_manifest;
    unsigned char *manifest;
    size_t manifest_len;
    target_list next;
    size_t target_count;
    size_t script_count;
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

/* Sorts list with compare_listed() and keeps one of each name. */
static void sort_names(name_list *list)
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

/* Returns how many names fit path, without regard to case, and stores where they start in *first. */
static size_t find_names(const name_list *names, const char *path, size_t *first)
{
    size_t low = 0, high = names->count;
    while (low < high) {
        size_t middle = low + (high - low) / 2;
        if (compare_folded(names->items[middle].name, path) < 0)
            low = middle + 1;
        else
            high = middle;
    }
    *first = low;
    while (high < names->count && compare_folded(names->items[high].name, path) == 0)
        high++;
    return high - low;
}

/*
 * Finds the code file that node runs for path, which can leave out its ending,
 * as find_names() does. With is_index set the ending has to be there: that is
 * how node looks for the index file of a folder.
 */
static size_t find_code(tracer *tr, const char *path, int is_index, size_t *first)
{
    static const char *const endings[] = {"", ".js", ".json", ".node", ".mjs", ".cjs", ".ts"};
    size_t count = 0;
    for (size_t i = is_index ? 1 : 0; i < sizeof endings / sizeof endings[0] && count == 0; i++) {
        char *name = join_text(path, endings[i], "");
        if (name == NULL) {
            tr->failed = 1;
            break;
        }
        count = find_names(tr->names, name, first);
        free(name);
    }
    return count;
}

/* Finds the index file of folder, "" for the package itself, as find_code() does. */
static size_t find_index(tracer *tr, const char *folder, size_t *first)
{
    char *path = join_text(folder, *folder != '\0' ? "/" : "", "index");
    size_t count = path != NULL ? find_code(tr, path, 1, first) : 0;
    tr->failed |= path == NULL;
    free(path);
    return count;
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
 * *reason NULL when memory runs out.
 */
static char *join_path(const char *folder, const char *path, const char *script_folder, const char **reason)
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
            if (is_shell || strncmp(p, here_batch, sizeof here_batch - 1) == 0) {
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
            } else if (!is_here(p, n)) {
                if (memchr(p, '$', n) != NULL || memchr(p, '%', n) != NULL || memchr(p, '`', n) != NULL
                    || memchr(p, '*', n) != NULL)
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

/* Returns the index of the item of that kind and name, or SIZE_MAX when there is none. */
static size_t find_item(const tracer *tr, trace_kind kind, const char *name)
{
    for (size_t i = 0; i < tr->out->count; i++)
        if (tr->out->items[i].kind == kind && strcmp(tr->out->items[i].name, name) == 0)
            return i;
    return SIZE_MAX;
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
    out->items[out->count] = (trace_item){.kind = kind, .name = copy, .reason = reason, .from = from};
    return out->count++;
}

/* Adds the item that says why name cannot be read, unless there is one for that name already. */
static void note_unread(tracer *tr, const char *name, size_t from, const char *reason)
{
    if (find_item(tr, TRACE_UNREAD, name) == SIZE_MAX)
        add_item(tr, TRACE_UNREAD, name, from, reason);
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
    int is_full = tr->target_count >= TRACE_MAX_TARGETS;
    tr->too_many |= is_full;
    tr->failed |= t.path == NULL || t.folder == NULL;
    if (!tr->failed && !is_full && list->count == list->cap) {
        size_t cap = list->cap ? list->cap * 2 : 32;
        target *more = realloc(list->items, cap * sizeof *more);
        if (more != NULL) {
            list->items = more;
            list->cap = cap;
        }
        tr->failed |= more == NULL;
    }
    if (tr->failed || is_full) {
        free(t.path);
        free(t.folder);
        return;
    }
    tr->target_count++;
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
    for (size_t i = 0; i < loads.count && !tr->failed; i++) {
        const js_load *load = &loads.items[i];
        const char *reason;
        if (*load->path == '/' || *load->path == '\\')
            continue;
        char *path = join_path(load->from_cwd ? run_folder : file_folder, load->path, "", &reason);
        if (path == NULL && reason != NULL)
            continue;
        push_target(tr, (target){COMMAND_JS, from, 1, is_started, path, join_text(run_folder, "", "")});
    }
    free_loads(&loads);
}

/*
 * Reads len bytes of commands that run in folder and are the text of item from
 * (SIZE_MAX for the install scripts), step steps away from those: appends the
 * ones that are judged as commands to tr->commands and adds what the others
 * start to what is followed next.
 */
static void study_commands(tracer *tr, size_t from, const unsigned char *text, size_t len, const char *folder,
                           const char *script_folder, int by_line, int step)
{
    command_list list = {0};
    size_t judged_len = 0;
    unsigned char *judged = NULL;
    if (sort_commands(text, len, folder, by_line, &list) == 0)
        judged = judged_commands(text, len, &list, &judged_len);
    if (judged != NULL) {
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
        if (c->kind == COMMAND_UNREAD) {
            note_unread(tr, c->target, from, is_language);
            continue;
        }
        char *run_folder = join_path(c->folder, "", script_folder, &reason);
        char *path = NULL;
        if (c->kind == COMMAND_SCRIPT)
            path = join_text(c->target, "", "");
        else if (c->kind != COMMAND_CODE)
            path = join_path(c->folder, c->target, script_folder, &reason);
        if (step >= TRACE_MAX_STEPS) {
            if (path != NULL && !is_followed(tr, c->kind, path))
                note_unread(tr, c->target, from, too_far);
            free(path);
        } else if (c->kind == COMMAND_CODE && run_folder != NULL) {
            push_loads(tr, (const unsigned char *)c->target, strlen(c->target), from, 1, run_folder, run_folder);
        } else if (path != NULL) {
            push_target(tr, (target){c->kind, from, 0, 1, path, run_folder != NULL ? run_folder : join_text("", "", "")});
            continue;
        } else if (reason != NULL && c->kind != COMMAND_CODE) {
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
        size_t at;
        if ((kept > 0 && strcmp(names[kept - 1], names[i]) == 0)
            || (source->files != NULL && archive_find(source->files, names[i]) != SIZE_MAX))
            continue;
        if (source->files != NULL && find_names(tr->names, names[i], &at) > 0) {
            while (strcmp(tr->names->items[at].name, names[i]) != 0)
                at++;
            if (!fits_budget(tr, tr->names->items[at].size + strlen(names[i])))
                continue;
        }
        names[kept++] = names[i];
    }
    if (source->files != NULL) {
        wanted_names wanted = {names, kept};
        if (kept > 0)
            archive_open_tgz(extra, source->path, is_named_file, &wanted);
        return;
    }
    for (size_t i = 0; i < kept && !tr->failed; i++) {
        char *path = join_text(source->path, "/", names[i]);
        archive_file file = {0};
        if (path != NULL && fits_budget(tr, disk_size(path)))
            file.data = read_file(path, &file.size);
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

/* Reads the JavaScript file that item at stands for, step steps away from the install scripts and run in folder. */
static void study_code(tracer *tr, size_t at, const archive_file *file, const char *folder, int step)
{
    trace_item *item = &tr->out->items[at];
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
    if (step < TRACE_MAX_STEPS && !tr->failed)
        push_loads(tr, file->data, file->size, at, 0, own_folder, folder);
    free(own_folder);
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
        note_unread(tr, name, t->from, is_program);
        return;
    }
    if (file == NULL) {
        note_unread(tr, name, t->from, is_unreadable);
        return;
    }
    size_t probe = file->size < PROGRAM_PROBE ? file->size : PROGRAM_PROBE;
    if (t->kind != COMMAND_JS && probe > 0 && memchr(file->data, '\0', probe) != NULL) {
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
    tr->out->items[at].is_started |= t->is_started;
    if (t->is_load && !t->is_started)
        add_link(tr, t->from, at);
    if (is_new && kind == TRACE_JS) {
        study_code(tr, at, file, t->folder, step);
    } else if (is_new) {
        char *script_folder = folder_of(name);
        tr->failed |= script_folder == NULL;
        if (script_folder != NULL)
            study_commands(tr, at, file->data, file->size, t->folder, script_folder, 0, step);
        free(script_folder);
    }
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

/* Follows target t to the script of the package.json that it names, step steps away from the install scripts. */
static void start_script(tracer *tr, const target *t, int step)
{
    unsigned char *text = NULL;
    size_t len = 0;
    if (find_item(tr, TRACE_SCRIPT, t->path) != SIZE_MAX)
        return;
    if (tr->script_count == TRACE_MAX_SCRIPTS) {
        tr->too_many = 1;
        return;
    }
    tr->script_count++;
    need_manifest(tr);
    char *before = join_text("pre", t->path, "");
    char *after = join_text("post", t->path, "");
    const char *const names[] = {before, t->path, after};
    if (before == NULL || after == NULL
        || (tr->manifest != NULL
            && manifest_strings(tr->manifest, tr->manifest_len, "scripts", names, 3, &text, &len) != 0))
        tr->failed = 1;
    else if (len == 0)
        note_unread(tr, t->path, t->from, is_no_script);
    else {
        size_t at = add_item(tr, TRACE_SCRIPT, t->path, t->from, NULL);
        if (at != SIZE_MAX)
            study_commands(tr, at, text, len, "", "", 1, step);
    }
    free(text);
    free(before);
    free(after);
}

/*
 * Finds the main file of folder, whose package.json is manifest (NULL when it
 * could not be read), and stores it in *found: the file its "main" names, or
 * the index file.
 */
static void find_main(tracer *tr, const char *folder, const archive_file *manifest, place *found)
{
    static const char *const names[] = {"main"};
    unsigned char *text = NULL;
    size_t len = 0;
    if (manifest != NULL && manifest_strings(manifest->data, manifest->size, NULL, names, 1, &text, &len) != 0)
        tr->failed = 1;
    if (len > 1) {
        const char *reason;
        text[len - 1] = '\0';
        char *path = join_path(folder, (const char *)text, "", &reason);
        if (path != NULL && *path != '\0')
            found->count = find_code(tr, path, 0, &found->first);
        if (path != NULL && found->count == 0)
            found->count = find_index(tr, path, &found->first);
        tr->failed |= path == NULL && reason == NULL;
        free(path);
    }
    free(text);
    if (found->count == 0)
        found->count = find_index(tr, folder, &found->first);
}

/* Looks for the file that target t names and stores where it is in *found. */
static void find_target(tracer *tr, const target *t, place *found)
{
    *found = (place){.manifest = SIZE_MAX};
    if (t->kind != COMMAND_JS) {
        found->count = find_names(tr->names, t->path, &found->first);
        return;
    }
    if (*t->path != '\0')
        found->count = find_code(tr, t->path, 0, &found->first);
    if (found->count > 0)
        return;
    size_t first;
    char *manifest = join_text(t->path, *t->path != '\0' ? "/" : "", MANIFEST_NAME);
    if (manifest != NULL && find_names(tr->names, manifest, &first) > 0)
        found->manifest = first;
    else if (manifest != NULL)
        found->count = find_index(tr, t->path, &found->first);
    tr->failed |= manifest == NULL;
    free(manifest);
}

/* Reads the package.json files that places names and stores the main file of each of those folders in its place. */
static void find_mains(tracer *tr, const target_list *now, place *places)
{
    const char **names = malloc((now->count ? now->count : 1) * sizeof *names);
    size_t count = 0;
    archive extra = {0};
    tr->failed |= names == NULL;
    for (size_t i = 0; i < now->count && !tr->failed; i++)
        if (places[i].manifest != SIZE_MAX)
            names[count++] = tr->names->items[places[i].manifest].name;
    if (count > 0)
        read_files(tr, names, count, &extra);
    for (size_t i = 0; i < now->count && !tr->failed; i++)
        if (places[i].manifest != SIZE_MAX)
            find_main(tr, now->items[i].path,
                      find_file(tr, &extra, tr->names->items[places[i].manifest].name), &places[i]);
    archive_free(&extra);
    free(names);
}

/* Reads every file that places names, follows it step steps away from the install scripts, and notes what is missing. */
static void start_files(tracer *tr, const target_list *now, const place *places, int step)
{
    size_t count = 0;
    archive extra = {0};
    for (size_t i = 0; i < now->count; i++)
        count += places[i].count;
    const char **names = malloc((count ? count : 1) * sizeof *names);
    tr->failed |= names == NULL;
    count = 0;
    for (size_t i = 0; i < now->count && !tr->failed; i++)
        for (size_t k = 0; k < places[i].count; k++) {
            const char *name = tr->names->items[places[i].first + k].name;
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
        if (places[i].count == 0 && !t->is_load)
            note_unread(tr, *t->path != '\0' ? t->path : ".", t->from, is_missing);
        for (size_t k = 0; k < places[i].count && !tr->failed; k++) {
            const char *name = tr->names->items[places[i].first + k].name;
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

/* Follows everything in tr->next, which is step steps away from the install scripts, and refills it from there. */
static void follow_step(tracer *tr, int step)
{
    target_list now = tr->next;
    tr->next = (target_list){0};
    place *places = calloc(now.count ? now.count : 1, sizeof *places);
    tr->failed |= places == NULL;
    for (size_t i = 0; i < now.count && !tr->failed; i++) {
        if (now.items[i].kind == COMMAND_SCRIPT)
            start_script(tr, &now.items[i], step);
        else
            need_names(tr, now.items[i].path);
    }
    for (size_t i = 0; i < now.count && !tr->failed; i++) {
        places[i].manifest = SIZE_MAX;
        if (now.items[i].kind != COMMAND_SCRIPT)
            find_target(tr, &now.items[i], &places[i]);
    }
    if (!tr->failed)
        find_mains(tr, &now, places);
    if (!tr->failed)
        start_files(tr, &now, places, step);
    free(places);
    for (size_t i = 0; i < now.count; i++) {
        free(now.items[i].path);
        free(now.items[i].folder);
    }
    free(now.items);
}

/* Gives every JavaScript item the keywords of what it loads too, then judges the ones that commands start. */
static void judge_items(tracer *tr)
{
    install_trace *out = tr->out;
    for (int step = 0; step < TRACE_MAX_STEPS; step++)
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

int trace_install(install_trace *out, const unsigned char *text, size_t len, const package_source *source)
{
    tracer tr = {.out = out, .source = source, .budget = ARCHIVE_MAX_TAR_KEPT};
    *out = (install_trace){0};
    study_commands(&tr, SIZE_MAX, text, len, "", "", 1, 0);
    out->own_len = tr.commands.len;
    for (int step = 1; step <= TRACE_MAX_STEPS && !tr.failed; step++)
        follow_step(&tr, step);
    judge_items(&tr);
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
    free(tr.manifest);
    free_name_list(&tr.disk);
    if (failed)
        complain("following the install scripts ran out of memory");
    return failed ? -1 : 0;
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
