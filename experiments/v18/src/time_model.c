#define _POSIX_C_SOURCE 200809L

#include "../../../src/ast_view.h"
#include "../../../src/count_model.h"
#include "../../../src/normalise.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <time.h>

/* Returns a clock in milliseconds. */
static double now(void)
{
    struct timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return (double)t.tv_sec * 1e3 + (double)t.tv_nsec / 1e6;
}

/* Reads the file at path into a malloc'd buffer and stores its length. Returns NULL on failure. */
static unsigned char *read_whole(const char *path, size_t *len)
{
    FILE *f = fopen(path, "rb");
    if (f == NULL)
        return NULL;
    size_t cap = 1 << 16;
    unsigned char *data = malloc(cap);
    *len = 0;
    for (size_t n; data != NULL && (n = fread(data + *len, 1, cap - *len, f)) > 0;) {
        *len += n;
        if (*len == cap) {
            unsigned char *more = realloc(data, cap *= 2);
            if (more == NULL)
                free(data);
            data = more;
        }
    }
    fclose(f);
    return data;
}

/*
 * time_model <file>...: prints for every file how long reading its syntax
 * tree takes and how long both count models take on top of that, with what
 * the one with rules found.
 */
int main(int argc, char **argv)
{
    double start = now();
    count_model *tokens = count_model_open(&js_count_model);
    double middle = now();
    count_model *rules = count_model_open(&js_grammar_model);
    if (tokens == NULL || rules == NULL)
        return 1;
    printf("unpacking: tokens %.1f ms, rules %.1f ms\n", middle - start, now() - middle);
    for (int i = 1; i < argc; i++) {
        size_t len, n, count = 0;
        unsigned char *data = read_whole(argv[i], &len);
        if (data == NULL)
            return 1;
        double t0 = now();
        unsigned char *stream = ast_js(data, len, 1, &n);
        if (stream == NULL)
            return 1;
        n = collapse_repeats(stream, n);
        double t1 = now();
        count_window plain = {.score = -INFINITY}, joined = {.score = -INFINITY};
        int ok = count_model_score(tokens, stream, n, &plain) >= 0;
        double t2 = now();
        ok &= count_model_score(rules, stream, n, &joined) >= 0;
        double t3 = now();
        for (size_t k = 0; k < n; k++)
            count += stream[k] == ' ';
        printf("%s: %zu bytes, %zu tokens, tree %.0f ms, tokens %.0f ms, rules %.0f ms, scores %.4f %.4f%s\n",
               argv[i], len, count, t1 - t0, t2 - t1, t3 - t2, plain.score, joined.score, ok ? "" : ", FAILED");
        for (size_t k = 0; k < joined.shape_count; k++) {
            char *text = count_model_shape_text(rules, &joined.shapes[k]);
            printf("    %8.1f bits, %5zu times  %s\n", joined.shapes[k].bits, joined.shapes[k].times,
                   text != NULL ? text : "out of memory");
            free(text);
        }
        free(stream);
        free(data);
    }
    count_model_free(tokens);
    count_model_free(rules);
    return 0;
}
