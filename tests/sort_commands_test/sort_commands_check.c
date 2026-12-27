#include "../../src/chunker.h"
#include "../../src/commands.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_SCRIPTS 8

/* Returns 1 when a command before number at in list starts the same thing in the same folder, otherwise 0. */
static int is_repeat(const command_list *list, size_t at)
{
    const command *c = &list->items[at];
    for (size_t i = 0; i < at; i++) {
        const command *other = &list->items[i];
        if (other->kind == c->kind && strcmp(other->target, c->target) == 0 && strcmp(other->folder, c->folder) == 0)
            return 1;
    }
    return 0;
}

/*
 * Prints what sort_commands() makes of the file at argv[1], read as argv[2]
 * says: "lines", "shell", "batch" or "scripts", where a line "%%" parts the
 * scripts and is left out of the text. Prints one line
 * "kind|target|folder|marks" per command, without the guesses that are there
 * already, "too many" when something was left out, then "---" and the text that
 * judged_commands() keeps. Exits with 1 when something fails.
 */
int main(int argc, char **argv)
{
    static const char *const kinds[] = {"other", "js", "shell", "file", "script", "far", "code", "unread"};
    static const char *const names[] = {"scripts", "lines", "shell", "batch"};
    text_part parts[MAX_SCRIPTS] = {{0, TEXT_LINES}};
    command_list list = {0};
    size_t len = 0, judged_len = 0, count = 1, kept = 0;
    unsigned char *text = argc == 3 ? read_file(argv[1], &len) : NULL;
    if (text == NULL)
        return 1;
    for (int i = 0; i < 4; i++)
        if (strcmp(argv[2], names[i]) == 0)
            parts[0].kind = (shell_text)i;
    for (size_t i = 0; i < len; i++) {
        int is_mark = parts[0].kind == TEXT_SCRIPT && len - i >= 3 && memcmp(text + i, "%%\n", 3) == 0;
        if (is_mark && count < MAX_SCRIPTS) {
            parts[count - 1].end = kept;
            parts[count++].kind = TEXT_SCRIPT;
            i += 2;
        } else {
            text[kept++] = text[i];
        }
    }
    parts[count - 1].end = kept;
    if (sort_commands(text, parts, count, "", &list) != 0)
        return 1;
    for (size_t i = 0; i < list.count; i++) {
        const command *c = &list.items[i];
        if (c->guess && is_repeat(&list, i))
            continue;
        printf("%s|%s|%s|%s%s%s%s\n", kinds[c->kind], c->target != NULL ? c->target : "",
               c->folder != NULL ? c->folder : "", c->inner ? "inner " : "", c->holds ? "holds " : "",
               c->apart ? "apart " : "", c->guess ? "guess " : "");
    }
    unsigned char *judged = judged_commands(text, kept, &list, &judged_len);
    if (judged == NULL)
        return 1;
    printf("%s---\n", list.too_many ? "too many\n" : "");
    fwrite(judged, 1, judged_len, stdout);
    free(judged);
    free_commands(&list);
    free(text);
    return 0;
}
