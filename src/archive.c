#include "archive.h"

#include <stdlib.h>
#include <string.h>

/*
 * Returns the rank of the byte at p in the walk order of folders: the end of
 * the name first, then '/', then every other byte by value.
 */
static int walk_rank(const char *p)
{
    unsigned char c = (unsigned char)*p;
    if (c == '\0')
        return 0;
    return c == '/' ? 1 : c + 2;
}

/* Compares two file names by walk order, like strcmp(). */
static int compare_paths(const char *x, const char *y)
{
    while (*x != '\0' && *x == *y) {
        x++;
        y++;
    }
    return walk_rank(x) - walk_rank(y);
}

/* qsort() comparator for archive_files: walk order of the names, then the order they were added in. */
static int compare_files(const void *pa, const void *pb)
{
    const archive_file *a = pa, *b = pb;
    int c = compare_paths(a->path, b->path);
    if (c != 0)
        return c;
    return a->order < b->order ? -1 : a->order > b->order;
}

size_t archive_find(const archive *a, const char *name)
{
    size_t low = 0, high = a->count;
    while (low < high) {
        size_t middle = low + (high - low) / 2;
        int c = compare_paths(a->files[middle].path, name);
        if (c == 0)
            return middle;
        if (c < 0)
            low = middle + 1;
        else
            high = middle;
    }
    return SIZE_MAX;
}

int archive_add(archive *a, const char *name, size_t skip, archive_file file)
{
    char *path = malloc(strlen(name) + 1);
    if (path == NULL)
        return -1;
    size_t len = 0;
    while (*name != '\0') {
        size_t part = strcspn(name, "/");
        if (part == 2 && name[0] == '.' && name[1] == '.') {
            free(path);
            return -1;
        }
        if (skip > 0) {
            skip--;
        } else if (part > 0 && !(part == 1 && name[0] == '.')) {
            if (len > 0)
                path[len++] = '/';
            memcpy(path + len, name, part);
            len += part;
        }
        name += part;
        name += *name == '/';
    }
    path[len] = '\0';
    if (len == 0) {
        free(path);
        return 1;
    }
    if (a->count == a->cap) {
        size_t cap = a->cap ? a->cap * 2 : 64;
        archive_file *bigger = realloc(a->files, cap * sizeof *bigger);
        if (bigger == NULL) {
            free(path);
            return -1;
        }
        a->files = bigger;
        a->cap = cap;
    }
    file.path = path;
    file.order = a->count;
    a->files[a->count++] = file;
    return 0;
}

void archive_sort(archive *a)
{
    if (a->count < 2)
        return;
    qsort(a->files, a->count, sizeof *a->files, compare_files);
    size_t kept = 0;
    for (size_t i = 0; i < a->count; i++) {
        if (i + 1 < a->count && strcmp(a->files[i].path, a->files[i + 1].path) == 0) {
            free(a->files[i].path);
            free(a->files[i].data);
        } else {
            a->files[kept++] = a->files[i];
        }
    }
    a->count = kept;
}

void archive_free(archive *a)
{
    for (size_t i = 0; i < a->count; i++) {
        free(a->files[i].path);
        free(a->files[i].data);
    }
    free(a->files);
    for (size_t i = 0; i < a->zip_count; i++) {
        if (a->zips[i] != NULL)
            fclose(a->zips[i]);
        free(a->zip_names[i]);
    }
    free(a->zips);
    free(a->zip_names);
    free(a->password);
    *a = (archive){0};
}
