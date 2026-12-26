#ifndef PACKGUARD_COMMANDS_H
#define PACKGUARD_COMMANDS_H

#include <stddef.h>

#define COMMANDS_MAX_STARTS 4096u
#define COMMANDS_MAX_FOLDER 1024u

typedef enum {
    COMMAND_OTHER,
    COMMAND_JS,
    COMMAND_SHELL,
    COMMAND_FILE,
    COMMAND_SCRIPT,
    COMMAND_CODE,
    COMMAND_UNREAD
} command_kind;

/* One command: its kind and place, whether it is inside another, holds others or follows a comment, what it names and where it runs. */
typedef struct {
    command_kind kind;
    size_t start;
    size_t end;
    int inner;
    int holds;
    int apart;
    char *target;
    char *folder;
} command;

/* The commands of a text in order, how many of them start something, and whether there were comments or too many starts. */
typedef struct {
    command *items;
    size_t count;
    size_t cap;
    size_t starts;
    int has_comments;
    int too_many;
} command_list;

/*
 * Splits len bytes of shell text into its commands and sorts each by what it
 * starts, from the text alone:
 *
 *   COMMAND_JS      a JavaScript file, by node or a program like it, whatever
 *                   the file is called: target is the file
 *   COMMAND_SHELL   a shell, batch or PowerShell file: target is the file
 *   COMMAND_FILE    a file by its own path, whose content says what it is
 *   COMMAND_SCRIPT  a script of the same package.json, as in "npm run x":
 *                   target is its name
 *   COMMAND_CODE    JavaScript given on the command line: target is the code
 *   COMMAND_UNREAD  a file for another language: target is the file
 *   COMMAND_OTHER   anything else, without a target
 *
 * A target is the word as written, quotes taken off, so it can hold
 * backslashes and start with a variable. folder is where the command runs,
 * relative to the start of the text's own folder, which is given; cd moves it.
 * With by_line set every line starts in the given folder again, as the lines
 * of install_scripts() do. Text in "sh -c", "cmd /c", $(...) and backquotes is
 * sorted too; those commands are marked inner. After COMMANDS_MAX_STARTS
 * commands with a target the others count as COMMAND_OTHER and too_many is set.
 *
 * out must be empty. Returns 0 on success, -1 when memory runs out; free out
 * with free_commands() in both cases.
 */
int sort_commands(const unsigned char *text, size_t len, const char *folder, int by_line, command_list *out);

/*
 * Returns a malloc'd copy of the text that list was made from without the
 * commands that only start a JavaScript file, a shell file or a script of the
 * package.json, and without comments, and stores its length in *out_len. A
 * command with another one inside, as in "node a.js $(curl ...)", stays.
 * Commands that stood next to each other stay as they were, others are parted
 * by a line break. A text with nothing to leave out comes back unchanged.
 * Returns NULL when memory runs out.
 */
unsigned char *judged_commands(const unsigned char *text, size_t len, const command_list *list, size_t *out_len);

/* Frees what sort_commands() stored in list and leaves it empty. */
void free_commands(command_list *list);

#endif
