#include "../../../src/ast_view.h"
#include "../../../src/chunker.h"
#include "../../../src/word_points.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WORDS_MAX 4096u
#define LINE_MAX_BYTES 8192

/* The distinct words of the package being read. */
typedef struct {
    char *words[WORDS_MAX];
    size_t count;
} word_set;

/* Orders two words by their bytes, for qsort(). */
static int by_text(const void *a, const void *b)
{
    return strcmp(*(char *const *)a, *(char *const *)b);
}

/* Adds the word s (n bytes) to set unless it is there. Returns 0, or -1 when there is no room. */
static int add_word(word_set *set, const unsigned char *s, size_t n)
{
    for (size_t i = 0; i < set->count; i++)
        if (strlen(set->words[i]) == n && memcmp(set->words[i], s, n) == 0)
            return 0;
    char *copy = set->count < WORDS_MAX ? malloc(n + 1) : NULL;
    if (copy == NULL)
        return -1;
    memcpy(copy, s, n);
    copy[n] = '\0';
    set->words[set->count++] = copy;
    return 0;
}

/* Adds every word of the JavaScript file at path that can have points. Returns 0 or -1. */
static int read_words(word_set *set, const char *path)
{
    size_t len = 0, out_len = 0;
    unsigned char *data = read_file(path, &len);
    unsigned char *stream = data != NULL ? ast_js_ex(data, len, 1, 1, &out_len) : NULL;
    int rc = stream != NULL ? 0 : -1;
    for (size_t i = 0; rc == 0 && i < out_len;) {
        size_t end = i;
        while (end < out_len && stream[end] != ' ')
            end++;
        if (end > i && is_point_word(stream + i, end - i))
            rc = add_word(set, stream + i, end - i);
        i = end + 1;
    }
    free(stream);
    free(data);
    return rc;
}

/* Prints the package's number and its words, sorted, with tabs between them, and empties set. */
static void print_words(word_set *set, const char *package)
{
    qsort(set->words, set->count, sizeof set->words[0], by_text);
    fputs(package, stdout);
    for (size_t i = 0; i < set->count; i++) {
        printf("\t%s", set->words[i]);
        free(set->words[i]);
    }
    putchar('\n');
    set->count = 0;
}

/*
 * Reads lines "<package>\t<path>" from stdin, where the files of a package
 * follow each other, and prints for each package its number and the words in
 * its JavaScript that can have points. Returns 1 when a file cannot be read.
 */
int main(void)
{
    static word_set set;
    char line[LINE_MAX_BYTES], package[32] = "";
    while (fgets(line, sizeof line, stdin) != NULL) {
        line[strcspn(line, "\r\n")] = '\0';
        char *tab = strchr(line, '\t');
        if (tab == NULL || tab - line >= (long)sizeof package)
            return 1;
        *tab = '\0';
        if (strcmp(line, package) != 0) {
            if (package[0] != '\0')
                print_words(&set, package);
            strcpy(package, line);
        }
        if (read_words(&set, tab + 1) != 0) {
            fprintf(stderr, "cannot read %s\n", tab + 1);
            return 1;
        }
    }
    if (package[0] != '\0')
        print_words(&set, package);
    return 0;
}
