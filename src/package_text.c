#include "package_text.h"

#include "message.h"
#include "platform.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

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
    package_source source = {path, files, names};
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

int read_package_text(package_text *out, const char *path, const archive *files, const view_options *view)
{
    *out = (package_text){0};
    archive own = {0};
    name_list names = {0};
    file_list scripts = {0};
    int rc = 0;
    if (files != NULL) {
        list_archive(&names, files);
    } else if (path_type(path) == PATH_FILE && package_file_ending(path) > 0) {
        rc = open_package_file(&own, path, &names, &out->bundled);
        files = &own;
    }
    if (rc == 0)
        rc = files != NULL ? scripts_in_archive(&scripts, files, path) : scripts_on_disk(&scripts, path);
    if (rc == 0)
        rc = follow_scripts(&out->trace, &scripts, path, files, &names, 1);
    if (rc == 0)
        rc = files != NULL ? collect_archive(&out->code, files, path, view) : collect_files_ex(&out->code, path, view);
    if (rc == 0)
        rc = collect_started(&out->code, &out->trace.started, path, view);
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
    *text = (package_text){0};
}
