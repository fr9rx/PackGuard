#include "tree_walk.h"

#include <stdio.h>

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#endif

#define OUTPUT_BUFFER (1u << 20)
#define PATH_BYTES 8192

/* The buffer the current file is read into, kept from one file to the next. */
typedef struct {
    unsigned char *data;
    size_t len;
    size_t cap;
} file_buffer;

/*
 * Reads the whole file at path into f, growing it when needed.
 * Returns 0 on success, -1 on failure.
 */
static int read_file(const char *path, file_buffer *f)
{
    FILE *in = fopen(path, "rb");
    if (in == NULL)
        return -1;
    f->len = 0;
    for (;;) {
        if (f->len == f->cap) {
            size_t cap = f->cap ? f->cap * 2 : (size_t)1 << 20;
            unsigned char *bigger = realloc(f->data, cap);
            if (bigger == NULL) {
                fclose(in);
                return -1;
            }
            f->data = bigger;
            f->cap = cap;
        }
        size_t got = fread(f->data + f->len, 1, f->cap - f->len, in);
        f->len += got;
        if (got == 0)
            break;
    }
    int failed = ferror(in);
    fclose(in);
    return failed ? -1 : 0;
}

/*
 * Prints the line of one file: its path, a tab and the type names of its
 * tree. Returns 0 on success, -1 when the file cannot be read or parsed or
 * its tree is broken.
 */
static int print_file(const char *path, file_buffer *f, tree_walker *w)
{
    if (read_file(path, f) != 0) {
        printf("%s\tUNREADABLE\n", path);
        return -1;
    }
    js_tree tree;
    if (js_parse(f->data, f->len, &tree) != 0) {
        printf("%s\tPARSE_FAILED\n", path);
        return -1;
    }
    const char *wrong = walk_tree(w, &tree, f->len);
    js_tree_free(&tree);
    if (wrong != NULL) {
        printf("%s\tBROKEN_TREE\n", path);
        fprintf(stderr, "%s: %s\n", path, wrong);
        return -1;
    }
    printf("%s\t", path);
    fwrite(w->line.data, 1, w->line.len, stdout);
    putchar('\n');
    return 0;
}

int main(int argc, char **argv)
{
    static char output[OUTPUT_BUFFER];
    setvbuf(stdout, output, _IOFBF, sizeof output);
#ifdef _WIN32
    _setmode(_fileno(stdout), _O_BINARY);
#endif
    file_buffer file = {0};
    tree_walker walker = {0};
    int failed = 0;
    if (argc > 1 && strcmp(argv[1], "--ranges") == 0) {
        walker.ranges = 1;
        argc--;
        argv++;
    }
    if (argc < 2) {
        fprintf(stderr, "usage: print_tree [--ranges] <file>... | print_tree [--ranges] -\n");
        return 2;
    }
    if (argc == 2 && strcmp(argv[1], "-") == 0) {
        char path[PATH_BYTES];
        while (fgets(path, sizeof path, stdin) != NULL) {
            path[strcspn(path, "\r\n")] = '\0';
            if (path[0] != '\0' && print_file(path, &file, &walker) != 0)
                failed = 1;
        }
    } else {
        for (int i = 1; i < argc; i++)
            if (print_file(argv[i], &file, &walker) != 0)
                failed = 1;
    }
    free(file.data);
    walker_free(&walker);
    if (fflush(stdout) != 0)
        failed = 1;
    return failed;
}
