#define _GNU_SOURCE

#include "../../../src/chunker.h"
#include "../../../src/commands.h"
#include "../../../src/primitives.h"
#include "../../../src/scanner.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * script_kinds <list>: sorts the commands of the install scripts named in the
 * lines "<number>\t<path>" of list as the scanner does and prints
 * "number,js,other_name,shell,script,file,unread,rule" for each: how many
 * commands start a file with an ending that Stage 1 reads, a file that node
 * runs under another name, a shell file, a script of the package.json, a file
 * by its own path or something that cannot be read, and whether the keyword
 * rule flags the whole script.
 */
int main(int argc, char **argv)
{
    FILE *list = argc == 2 ? fopen(argv[1], "r") : NULL;
    if (list == NULL)
        return 1;
    char *line = NULL;
    size_t cap = 0;
    puts("number,js,other_name,shell,script,file,unread,rule");
    while (getline(&line, &cap, list) > 0) {
        line[strcspn(line, "\n")] = '\0';
        char *tab = strchr(line, '\t');
        size_t len = 0, js = 0, other = 0, kinds[COMMAND_UNREAD + 1] = {0};
        unsigned char *text = tab != NULL ? read_file(tab + 1, &len) : NULL;
        command_list commands = {0};
        text_part whole = {len, TEXT_LINES};
        if (text == NULL || sort_commands(text, &whole, 1, "", &commands) != 0) {
            fprintf(stderr, "cannot read %s\n", line);
            return 1;
        }
        for (size_t i = 0; i < commands.count; i++) {
            const command *c = &commands.items[i];
            kinds[c->kind]++;
            js += c->kind == COMMAND_JS && is_scanned_js(c->target);
            other += c->kind == COMMAND_JS && !is_scanned_js(c->target);
        }
        printf("%ld,%zu,%zu,%zu,%zu,%zu,%zu,%d\n", strtol(line, NULL, 10), js, other, kinds[COMMAND_SHELL],
               kinds[COMMAND_SCRIPT], kinds[COMMAND_FILE], kinds[COMMAND_UNREAD],
               primitives_flagged(primitives_scan(text, len), 1));
        free_commands(&commands);
        free(text);
    }
    free(line);
    fclose(list);
    return 0;
}
