#include "../../src/chunker.h"
#include "../../src/commands.h"

#include <stdio.h>
#include <stdlib.h>

/*
 * Prints what sort_commands() makes of the file at argv[1], read line by line
 * like install scripts, or as one shell file when argv[2] is "shell": one line
 * "kind|target|folder|marks" per command, then "---" and the text that
 * judged_commands() keeps. Exits with 1 when something fails.
 */
int main(int argc, char **argv)
{
    static const char *const kinds[] = {"other", "js", "shell", "file", "script", "code", "unread"};
    command_list list = {0};
    size_t len = 0, judged_len = 0;
    unsigned char *text = argc > 1 ? read_file(argv[1], &len) : NULL;
    if (text == NULL)
        return 1;
    if (sort_commands(text, len, "", argc < 3, &list) != 0)
        return 1;
    for (size_t i = 0; i < list.count; i++) {
        const command *c = &list.items[i];
        printf("%s|%s|%s|%s%s%s\n", kinds[c->kind], c->target != NULL ? c->target : "",
               c->folder != NULL ? c->folder : "", c->inner ? "inner " : "", c->holds ? "holds " : "",
               c->apart ? "apart " : "");
    }
    unsigned char *judged = judged_commands(text, len, &list, &judged_len);
    if (judged == NULL)
        return 1;
    printf("---\n");
    fwrite(judged, 1, judged_len, stdout);
    free(judged);
    free_commands(&list);
    free(text);
    return 0;
}
