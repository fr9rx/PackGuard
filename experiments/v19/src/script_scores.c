#define _GNU_SOURCE

#include "../../../src/chunker.h"
#include "../../../src/count_model.h"
#include "../../../src/trace.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * script_scores <list>: scores the install scripts named in the lines
 * "<package>\t<path>" of list with the scanner's own model and rule and prints
 * "package,bytes,score,flagged,rule,rule_whole" for each: the length of the
 * text judged as commands, the score of its best window (nan when it is
 * empty), whether the model flags it, and whether the keyword rule flags that
 * text and the whole script.
 */
int main(int argc, char **argv)
{
    FILE *list = argc == 2 ? fopen(argv[1], "r") : NULL;
    count_model *model = count_model_open(&script_count_model);
    if (list == NULL || model == NULL)
        return 1;
    char *line = NULL;
    size_t cap = 0;
    puts("package,bytes,score,flagged,rule,rule_whole");
    while (getline(&line, &cap, list) > 0) {
        line[strcspn(line, "\n")] = '\0';
        char *tab = strchr(line, '\t');
        size_t len = 0;
        unsigned char *text = tab != NULL ? read_file(tab + 1, &len) : NULL;
        install_trace trace;
        count_window best = {.score = -INFINITY};
        text_part whole = {len, TEXT_LINES};
        if (text == NULL || trace_install(&trace, text, &whole, 1, NULL) != 0
            || count_model_score(model, trace.commands, trace.commands_len, &best) < 0) {
            fprintf(stderr, "cannot read %s\n", line);
            return 1;
        }
        printf("%ld,%zu,%.6f,%d,%d,%d\n", strtol(line, NULL, 10), trace.commands_len,
               trace.commands_len > 0 ? best.score : NAN, best.score > count_model_threshold(model),
               primitives_flagged(primitives_scan(trace.commands, trace.commands_len), 1),
               primitives_flagged(primitives_scan(text, len), 1));
        free_trace(&trace);
        free(text);
    }
    free(line);
    fclose(list);
    count_model_free(model);
    return 0;
}
