#include "package_text.h"

#include "facts.h"
#include "message.h"
#include "platform.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MOST_PACKAGE_CODE (UINT64_C(64) << 20)

static const char *const script_files[] = {"install_scripts.txt", "package.json"};

/* What the names of an npm package file are used for: counting bundled files and, unless names is NULL, a list of all. */
typedef struct {
    size_t bundled;
    name_list *names;
} name_watch;

const char *last_component(const char *path, size_t *len)
{
    size_t end = strlen(path);
    while (end > 1 && is_path_sep(path[end - 1]))
        end--;
    size_t start = end;
    while (start > 0 && !is_path_sep(path[start - 1]))
        start--;
    *len = end - start;
    return path + start;
}

const char *relative_to(const char *path, const char *root)
{
    size_t len = strlen(root);
    if (strncmp(path, root, len) == 0) {
        if (len > 0 && is_path_sep(root[len - 1]))
            return path + len;
        if (is_path_sep(path[len]))
            return path + len + 1;
        if (path[len] == '\0') {
            size_t n;
            return last_component(path, &n);
        }
    }
    return path;
}

void package_id(const char *path, size_t ending, char *name, char *version, size_t size)
{
    size_t blen;
    const char *base = last_component(path, &blen);
    blen -= ending;
    const char *at = NULL;
    for (size_t i = 1; i < blen; i++)
        if (base[i] == '@')
            at = base + i;
    size_t nlen = at ? (size_t)(at - base) : blen;
    snprintf(name, size, "%.*s", (int)nlen, base);
    if (at)
        snprintf(version, size, "%.*s", (int)(blen - nlen - 1), at + 1);
    else
        version[0] = '\0';
}

int ends_with(const char *path, const char *end)
{
    size_t len = strlen(path);
    size_t n = strlen(end);
    if (len < n)
        return 0;
    for (size_t i = 0; i < n; i++) {
        char c = path[len - n + i];
        if ((c >= 'A' && c <= 'Z' ? (char)(c - 'A' + 'a') : c) != end[i])
            return 0;
    }
    return 1;
}

size_t package_file_ending(const char *path)
{
    static const char *const endings[] = {".tgz", ".tar.gz"};
    for (size_t i = 0; i < sizeof endings / sizeof endings[0]; i++)
        if (ends_with(path, endings[i]))
            return strlen(endings[i]);
    return 0;
}

/* file_filter that keeps what is_scanned_name() accepts and fills the name_watch at context on the way. */
static int scan_or_count(void *context, const char *name, uint64_t size)
{
    name_watch *watch = context;
    watch->bundled += is_bundled_name(name);
    if (watch->names != NULL)
        list_name(watch->names, name, size);
    return is_scanned_name(name);
}

int open_package_file(archive *files, const char *path, name_list *names, size_t *bundled)
{
    name_watch watch = {.names = names};
    int rc = archive_open_tgz(files, path, scan_or_count, &watch);
    *bundled = watch.bundled;
    return rc;
}

int follow_scripts(install_trace *trace, const file_list *targets, const char *path, const archive *files,
                   name_list *names, int follow)
{
    package_source source = {path, files, names, follow > 1};
    int is_package = follow && (files != NULL || path_type(path) == PATH_DIR);
    size_t len = 0, count = 0;
    for (size_t i = 0; i < targets->count; i++) {
        if (targets->items[i].kind != FILE_INSTALL_SCRIPT)
            continue;
        len += targets->items[i].chunks.file_size + 1;
        count += targets->items[i].scripts.count + 1;
    }
    unsigned char *text = malloc(len ? len : 1);
    text_part *parts = malloc((count ? count : 1) * sizeof *parts);
    if (text == NULL || parts == NULL) {
        free(text);
        free(parts);
        complain("out of memory");
        return -1;
    }
    len = count = 0;
    for (size_t i = 0; i < targets->count; i++) {
        const chunk_list *chunks = &targets->items[i].chunks;
        const string_ends *scripts = &targets->items[i].scripts;
        if (targets->items[i].kind != FILE_INSTALL_SCRIPT || chunks->file_size == 0)
            continue;
        memcpy(text + len, chunks->buffer, chunks->file_size);
        for (size_t k = 0; k < scripts->count; k++)
            parts[count++] = (text_part){len + scripts->ends[k], TEXT_SCRIPT};
        len += chunks->file_size;
        if (text[len - 1] != '\n')
            text[len++] = '\n';
        if (scripts->count == 0)
            parts[count++] = (text_part){len, TEXT_LINES};
    }
    int rc = trace_install(trace, text, parts, count, is_package ? &source : NULL);
    free(text);
    free(parts);
    return rc;
}

/* Adds the install scripts at the top of the package in files to list, named below path. Returns 0 or -1. */
static int scripts_in_archive(file_list *list, const archive *files, const char *path)
{
    const view_options raw = {0};
    for (size_t k = 0; k < sizeof script_files / sizeof script_files[0]; k++) {
        size_t at = archive_find(files, script_files[k]);
        if (at == SIZE_MAX)
            continue;
        archive one = *files;
        one.files += at;
        one.count = 1;
        if (collect_archive(list, &one, path, &raw) != 0)
            return -1;
    }
    return 0;
}

/* Adds the install scripts at the top of the folder at path, or path itself when it is such a file, to list. */
static int scripts_on_disk(file_list *list, const char *path)
{
    if (path_type(path) != PATH_DIR) {
        for (size_t k = 0; k < sizeof script_files / sizeof script_files[0]; k++)
            if (ends_with(path, script_files[k]))
                return collect_files(list, path);
        return 0;
    }
    for (size_t k = 0; k < sizeof script_files / sizeof script_files[0]; k++) {
        size_t len = strlen(path) + strlen(script_files[k]) + 2;
        char *file = malloc(len);
        if (file == NULL) {
            complain("out of memory");
            return -1;
        }
        snprintf(file, len, "%s/%s", path, script_files[k]);
        int rc = path_type(file) == PATH_FILE ? collect_files(list, file) : 0;
        free(file);
        if (rc != 0)
            return -1;
    }
    return 0;
}

/* Takes the install scripts, which a raw view reads too, out of code. */
static void drop_scripts(file_list *code)
{
    size_t kept = 0;
    for (size_t i = 0; i < code->count; i++) {
        if (code->items[i].kind == FILE_INSTALL_SCRIPT) {
            free(code->items[i].path);
            free_chunks(&code->items[i].chunks);
        } else {
            code->items[kept++] = code->items[i];
        }
    }
    code->count = kept;
}

/* Lists the names of the files in files. */
static void list_archive(name_list *names, const archive *files)
{
    for (size_t i = 0; i < files->count; i++)
        list_name(names, files->files[i].path, files->files[i].size);
}

/*
 * Adds what the JavaScript of the package at path, or in files, does to the map in out, also the JavaScript that only its
 * install scripts start, and looks for the texts of its rules there, when it has some. Returns 0 or -1 (with a message).
 */
static int map_package(package_text *out, const char *path, const archive *files)
{
    const view_options cleaned = {.decode = 2, .clean = CLEAN_ONLY};
    rule_finds *finds = &out->finds;
    file_list code = {0};
    int rc = files != NULL ? collect_archive(&code, files, path, &cleaned) : collect_files_ex(&code, path, &cleaned);
    if (rc == 0)
        rc = collect_started(&code, &out->trace.started, path, &cleaned);
    for (size_t i = 0; i < code.count && rc == 0; i++) {
        const loaded_file *file = &code.items[i];
        const unsigned char *text = file->chunks.buffer;
        size_t len = file->chunks.file_size;
        if (file->kind != FILE_JS || len == 0)
            continue;
        rc = finds->rules != NULL ? rules_search(finds, IN_CODE, relative_to(file->path, path), text, len) : 0;
        int is_cut = rc == 0 ? behaviour_add(&out->map, text, len, finds->rules != NULL ? &finds->trails : NULL) : -1;
        out->in_parts += len > BEHAVIOUR_PART_BYTES;
        if (is_cut > 0)
            rules_miss(finds, MISSED_FLOWS);
        if (is_cut < 0) {
            complain("%s: out of memory", path);
            rc = -1;
        }
    }
    if (code.uncleaned > 0)
        rules_miss(finds, MISSED_UNCLEANED);
    if (code.undecoded > 0)
        rules_miss(finds, MISSED_UNDECODED);
    free_files(&code);
    return rc;
}

/* Looks for the texts of the rules in out in the JavaScript of the package as it was written, before cleaning. Returns 0 or -1. */
static int search_original(package_text *out, const char *path, const archive *files)
{
    const view_options raw = {0};
    file_list code = {0};
    int rc = files != NULL ? collect_archive(&code, files, path, &raw) : collect_files_ex(&code, path, &raw);
    if (rc == 0)
        rc = collect_started(&code, &out->trace.started, path, &raw);
    for (size_t i = 0; i < code.count && rc == 0; i++) {
        const loaded_file *file = &code.items[i];
        if (file->kind == FILE_JS && file->chunks.file_size > 0)
            rc = rules_search(&out->finds, IN_ORIGINAL, relative_to(file->path, path), file->chunks.buffer, file->chunks.file_size);
    }
    free_files(&code);
    return rc;
}

/* Lists the files of the package folder at path in names, with their sizes. Returns 0, or -1 when memory runs out. */
static int list_disk(name_list *names, const char *path)
{
    list_package_folder(names, path);
    for (size_t i = 0; i < names->count && !names->failed; i++) {
        size_t len = strlen(path) + strlen(names->items[i].name) + 2;
        char *file = malloc(len);
        if (file == NULL)
            return -1;
        snprintf(file, len, "%s/%s", path, names->items[i].name);
        names->items[i].size = path_size(file);
        free(file);
    }
    return names->failed ? -1 : 0;
}

/*
 * Returns 1 when the package at path, or in files, has more than MOST_PACKAGE_CODE
 * bytes of JavaScript with the files that its install scripts start, and also
 * when names, which lists its files, had no room for all of them. Otherwise
 * returns 0.
 */
static int has_too_much_code(const char *path, const archive *files, const name_list *names, const archive *started)
{
    uint64_t bytes = files == NULL && path_type(path) == PATH_FILE ? path_size(path) : 0;
    for (size_t i = 0; files != NULL && i < files->count; i++)
        bytes += is_scanned_js(files->files[i].path) ? files->files[i].size : 0;
    for (size_t i = 0; files == NULL && i < names->count; i++)
        bytes += is_scanned_js(names->items[i].name) ? names->items[i].size : 0;
    for (size_t i = 0; i < started->count; i++)
        bytes += started->files[i].size;
    return names->is_full || bytes > MOST_PACKAGE_CODE;
}

/* Looks for the texts of the rules in out in names, those of the files of the package. Returns 0 or -1. */
static int search_names(package_text *out, const name_list *names)
{
    size_t len = 0;
    for (size_t i = 0; i < names->count; i++)
        len += strlen(names->items[i].name) + 1;
    char *text = malloc(len + 1);
    int rc = text == NULL || names->failed ? -1 : 0;
    len = 0;
    for (size_t i = 0; i < names->count && rc == 0; i++) {
        size_t n = strlen(names->items[i].name);
        memcpy(text + len, names->items[i].name, n);
        text[len + n] = '\n';
        len += n + 1;
    }
    if (rc == 0)
        rc = rules_search(&out->finds, IN_NAMES, "", (const unsigned char *)text, len);
    free(text);
    return rc;
}

/* Looks at the package.json of the package at path: for facts with has_map, and for the texts of the rules in out. Returns 0 or -1. */
static int look_at_manifest(package_text *out, const char *path, const archive *files, const name_list *names, int has_map)
{
    static const char name[] = "package.json";
    const unsigned char *text = NULL;
    unsigned char *own = NULL;
    size_t len = 0;
    if (files != NULL) {
        size_t at = archive_find(files, name);
        if (at != SIZE_MAX) {
            text = files->files[at].data;
            len = files->files[at].size;
        }
    } else if (path_type(path) == PATH_DIR) {
        size_t room = strlen(path) + sizeof name + 1;
        char *file = malloc(room);
        if (file == NULL)
            return -1;
        snprintf(file, room, "%s/%s", path, name);
        text = own = path_type(file) == PATH_FILE ? read_file(file, &len) : NULL;
        free(file);
    }
    int rc = 0;
    if (text != NULL && has_map)
        rc = package_facts(&out->map.facts, text, len, names);
    if (rc == 0 && text != NULL && out->finds.rules != NULL && out->finds.rules->has_place[IN_MANIFEST])
        rc = rules_search(&out->finds, IN_MANIFEST, name, text, len);
    free(own);
    return rc;
}

/*
 * Looks at everything but code: for the facts about the package with has_map, and for the texts of the rules in out, if it has
 * some, in commands, names and package.json. Returns 0, or -1 (with a message).
 */
static int look_beside_code(package_text *out, const char *path, const archive *files, name_list *names, int has_map)
{
    const rule_set *rules = out->finds.rules;
    int rc = 0;
    sort_names(names);
    if (names->is_full)
        rules_miss(&out->finds, MISSED_NAMES);
    if (out->trace.is_partial)
        rules_miss(&out->finds, MISSED_STARTED);
    if (rc == 0 && rules != NULL)
        rc = rules_search(&out->finds, IN_COMMANDS, "install scripts", out->trace.commands, out->trace.commands_len);
    if (rc == 0 && rules != NULL && rules->has_place[IN_NAMES])
        rc = search_names(out, names);
    if (rc == 0)
        rc = look_at_manifest(out, path, files, names, has_map);
    if (rc != 0)
        complain("%s: out of memory", path);
    return rc;
}

int read_package_text(package_text *out, const char *path, const archive *files, const view_options *view, int has_map,
                      const rule_set *rules)
{
    *out = (package_text){0};
    archive own = {0};
    name_list names = {0};
    file_list scripts = {0};
    int rc = 0;
    if (rules != NULL && rule_finds_start(&out->finds, rules) != 0) {
        complain("%s: out of memory", path);
        return -1;
    }
    if (files != NULL) {
        list_archive(&names, files);
    } else if (path_type(path) == PATH_FILE && package_file_ending(path) > 0) {
        rc = open_package_file(&own, path, &names, &out->bundled);
        files = &own;
    }
    if (rc == 0)
        rc = files != NULL ? scripts_in_archive(&scripts, files, path) : scripts_on_disk(&scripts, path);
    if (rc == 0)
        rc = follow_scripts(&out->trace, &scripts, path, files, &names, 2);
    if (rc == 0 && (has_map || rules != NULL) && files == NULL && path_type(path) == PATH_DIR && (rc = list_disk(&names, path)) != 0)
        complain("%s: out of memory", path);
    out->is_too_large = rc == 0 && rules != NULL && has_too_much_code(path, files, &names, &out->trace.started);
    int is_searched = !out->is_too_large;
    if (!is_searched)
        rules_miss(&out->finds, names.is_full ? MISSED_NAMES : MISSED_CODE);
    if (rc == 0 && is_searched)
        rc = files != NULL ? collect_archive(&out->code, files, path, view) : collect_files_ex(&out->code, path, view);
    if (rc == 0 && is_searched)
        rc = collect_started(&out->code, &out->trace.started, path, view);
    if (rc == 0 && (has_map || rules != NULL))
        rc = look_beside_code(out, path, files, &names, has_map);
    if (rc == 0 && is_searched && (has_map || rules != NULL))
        rc = map_package(out, path, files);
    if (rc == 0 && is_searched && rules != NULL && rules->has_place[IN_ORIGINAL] && (rc = search_original(out, path, files)) != 0)
        complain("%s: out of memory", path);
    drop_scripts(&out->code);
    free_files(&scripts);
    archive_free(&own);
    free_name_list(&names);
    return rc;
}

int read_package_code(file_list *out, const char *path)
{
    const view_options raw = {.decode = 2};
    archive files = {0};
    size_t bundled;
    int is_packed = path_type(path) == PATH_FILE && package_file_ending(path) > 0;
    int rc = is_packed ? open_package_file(&files, path, NULL, &bundled) : 0;
    if (rc == 0)
        rc = is_packed ? collect_archive(out, &files, path, &raw) : collect_files_ex(out, path, &raw);
    archive_free(&files);
    return rc;
}

const char *kind_report_name(file_kind kind)
{
    if (kind == FILE_JS)
        return "js";
    if (kind == FILE_INSTALL_SCRIPT)
        return "install_script";
    return "other";
}

void free_package_text(package_text *text)
{
    free_trace(&text->trace);
    free_files(&text->code);
    rule_finds_free(&text->finds);
    *text = (package_text){0};
}
