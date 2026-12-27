#include "chunker.h"
#include "manifest.h"

#include <stdio.h>
#include <stdlib.h>

/*
 * Writes the install-script text of the package.json at argv[1] to the
 * file argv[2] and checks that every script in it ends with a line break and the
 * last one with the text. Exits with 0 on success, 1 on failure.
 */
int main(int argc, char **argv)
{
    if (argc != 3) {
        fprintf(stderr, "usage: install_scripts_check <package.json> <out>\n");
        return 1;
    }
    size_t len = 0;
    unsigned char *json = read_file(argv[1], &len);
    if (json == NULL) {
        perror(argv[1]);
        return 1;
    }
    unsigned char *text;
    size_t text_len;
    string_ends ends;
    int rc = install_scripts(json, len, &text, &text_len, &ends);
    free(json);
    if (rc != 0) {
        fprintf(stderr, "install_scripts failed\n");
        return 1;
    }
    for (size_t i = 0; i < ends.count; i++)
        if (ends.ends[i] <= (i > 0 ? ends.ends[i - 1] : 0) || ends.ends[i] > text_len || text[ends.ends[i] - 1] != '\n')
            return fprintf(stderr, "script %zu ends in the wrong place\n", i), 1;
    if ((ends.count > 0 ? ends.ends[ends.count - 1] : 0) != text_len)
        return fprintf(stderr, "the last script does not end with the text\n"), 1;
    FILE *fp = fopen(argv[2], "wb");
    if (fp == NULL || (text_len > 0 && fwrite(text, 1, text_len, fp) != text_len) || fclose(fp) != 0) {
        perror(argv[2]);
        free(text);
        return 1;
    }
    free(text);
    return 0;
}
