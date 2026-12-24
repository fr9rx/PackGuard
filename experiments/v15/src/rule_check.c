#define _GNU_SOURCE

#include "../../../src/primitives.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * rule_check < scripts.list: applies the scanner's own install-script rule
 * (primitives_flagged(), used by --mode new) to every listed file and prints
 * "<package> <0 or 1> <categories>" for each. Exits 1 when a file cannot be
 * read.
 */
int main(void)
{
    char *line = NULL;
    size_t cap = 0;
    ssize_t n;
    static unsigned char data[1 << 20];
    while ((n = getline(&line, &cap, stdin)) > 0) {
        line[strcspn(line, "\n")] = '\0';
        char *tab = strchr(line, '\t');
        FILE *f = tab != NULL ? fopen(tab + 1, "rb") : NULL;
        if (f == NULL) {
            fprintf(stderr, "cannot read %s\n", line);
            free(line);
            return 1;
        }
        size_t len = fread(data, 1, sizeof data, f);
        fclose(f);
        char names[128];
        primitive_hits hits = primitives_scan(data, len);
        primitives_hits_string(hits, names, sizeof names);
        printf("%ld %d %s\n", strtol(line, NULL, 10), primitives_flagged(hits, 1), names);
    }
    free(line);
    return 0;
}
