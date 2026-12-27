#define _GNU_SOURCE

#include "../../../src/chunker.h"
#include "../../../src/count_model.h"
#include "../../../src/trace.h"

#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Opens <prefix><suffix> for writing, or returns NULL. */
static FILE *open_output(const char *prefix, const char *suffix)
{
    char path[4096];
    if (snprintf(path, sizeof path, "%s%s", prefix, suffix) >= (int)sizeof path)
        return NULL;
    return fopen(path, "wb");
}

/*
 * script_symbols <list> <out-prefix>: writes the install scripts named in the
 * lines "<package>\t<path>" of list as a corpus for v15's count_score. A
 * script gives the text that the scanner judges as commands, which lacks what
 * only starts a file or another script, with one symbol of count_model_byte()
 * per byte. The text itself goes to <out-prefix>.texts, one JSON-like line of
 * package, length and bytes in hexadecimal, for reading and for rule_check.
 */
int main(int argc, char **argv)
{
    if (argc != 3)
        return 2;
    FILE *list = fopen(argv[1], "r");
    FILE *symbols = open_output(argv[2], ".symbols"), *files = open_output(argv[2], ".files");
    FILE *vocab = open_output(argv[2], ".vocab"), *texts = open_output(argv[2], ".texts");
    if (list == NULL || symbols == NULL || files == NULL || vocab == NULL || texts == NULL)
        return 1;
    char *line = NULL;
    size_t cap = 0, start = 0, count = 0, empty = 0;
    ssize_t n;
    while ((n = getline(&line, &cap, list)) > 0) {
        line[strcspn(line, "\n")] = '\0';
        char *tab = strchr(line, '\t');
        size_t len = 0;
        unsigned char *text = tab != NULL ? read_file(tab + 1, &len) : NULL;
        install_trace trace;
        text_part whole = {len, TEXT_LINES};
        if (text == NULL || trace_install(&trace, text, &whole, 1, NULL) != 0) {
            fprintf(stderr, "cannot read %s\n", line);
            return 1;
        }
        uint64_t hash = 0xcbf29ce484222325u;
        fprintf(texts, "%ld\t", strtol(line, NULL, 10));
        for (size_t i = 0; i < trace.commands_len; i++) {
            uint16_t symbol = count_model_byte(trace.commands[i]);
            hash = (hash ^ trace.commands[i]) * 0x100000001b3u;
            fwrite(&symbol, sizeof symbol, 1, symbols);
            fprintf(texts, "%02x", trace.commands[i]);
        }
        fputc('\n', texts);
        fprintf(files, "%ld %zu %zu %016" PRIx64 "\n", strtol(line, NULL, 10), start, trace.commands_len, hash);
        start += trace.commands_len;
        empty += trace.commands_len == 0;
        count++;
        free_trace(&trace);
        free(text);
    }
    for (int i = 0; i < COUNT_MODEL_BYTES; i++)
        fprintf(vocab, "%d\n", i);
    printf("%zu scripts, %zu symbols, %zu scripts hold no command of their own\n", count, start, empty);
    free(line);
    fclose(list);
    return fclose(symbols) != 0 || fclose(files) != 0 || fclose(vocab) != 0 || fclose(texts) != 0;
}
