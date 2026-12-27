#ifndef PACKGUARD_COMMANDS_H
#define PACKGUARD_COMMANDS_H

#include <stddef.h>

#define COMMANDS_MAX_STARTS 4096u
#define COMMANDS_MAX_FOLDER 1024u
#define COMMANDS_MIN_INNER  4096u
#define COMMANDS_MAX_INNER  16u

typedef enum {
    COMMAND_OTHER,
    COMMAND_JS,
    COMMAND_SHELL,
    COMMAND_FILE,
    COMMAND_SCRIPT,
    COMMAND_FAR_SCRIPT,
    COMMAND_CODE,
    COMMAND_UNREAD
} command_kind;

typedef enum {
    TEXT_SCRIPT,
    TEXT_LINES,
    TEXT_SHELL,
    TEXT_BATCH
} shell_text;

/* A part of a text: where it ends and how it is read. It starts where the part before it ends. */
typedef struct {
    size_t end;
    shell_text kind;
} text_part;

/* A command: kind, place, whether it is inside another, holds others, follows a comment or is a guess, its target and folder. */
typedef struct {
    command_kind kind;
    size_t start;
    size_t end;
    int inner;
    int holds;
    int apart;
    int guess;
    char *target;
    char *folder;
} command;

/* The commands of a text in order, how many start something, how much more text inside others is read, and what was left out. */
typedef struct {
    command *items;
    size_t count;
    size_t cap;
    size_t starts;
    size_t inner_left;
    int has_comments;
    int too_many;
} command_list;

/*
 * Splits the count parts of a shell text into their commands and sorts each by
 * what it starts, from the text alone:
 *
 *   COMMAND_JS      a JavaScript file, by node or a program like it, whatever
 *                   the file is called: target is the file
 *   COMMAND_SHELL   a shell, batch or PowerShell file: target is the file
 *   COMMAND_FILE    a file by its own path, whose content says what it is
 *   COMMAND_SCRIPT  a script of the package.json nearest to folder, as in
 *                   "npm run x": target is its name
 *   COMMAND_FAR_SCRIPT  a script of the package.json of a workspace, as in
 *                   "npm run x -w y": target is its name
 *   COMMAND_CODE    JavaScript given on the command line: target is the code
 *   COMMAND_UNREAD  a file for another language, or a program that builds or
 *                   runs one: target is the file or the program
 *   COMMAND_OTHER   anything else, without a target. Several in a row, with no
 *                   comment between them, are listed as one
 *
 * The kind of a part says what it is, because shells read it differently:
 *
 *   TEXT_SCRIPT  one script of a package.json, which sh runs on Linux and
 *                cmd.exe on Windows. It is read as a shell file and then once
 *                more as a batch file. cmd.exe knows no comments, so "#" starts
 *                none when "&" or "|" follows on its line
 *   TEXT_LINES   scripts of which only the joined text is known, read in the
 *                same way. Every line starts in the given folder again
 *   TEXT_SHELL   a shell or PowerShell file, with comments
 *   TEXT_BATCH   a batch file: no comments, "'" and "\" are plain characters,
 *                "^" takes the meaning of the next one, a quote ends with its
 *                line and ")" leaves the folder as it is
 *
 * Every part is read by itself: no quote, here-document or folder goes on into
 * the next one. A target is the word as written, quotes taken off, so it can
 * hold backslashes and start with a variable. A quote without a partner is a
 * plain character. folder is where the command runs, relative to the start of
 * the text's own folder, which is given; cd moves it, and ")" and popd move it
 * back.
 *
 * Text in "sh -c", "cmd /c", "powershell -Command", $(...) and backquotes is
 * sorted too. Those commands, and all from the second reading of a script, are
 * marked inner and only listed when they have a target. A guess is one that may
 * not be there: those from a second reading, and a script that yarn or pnpm may
 * take for a command of their own.
 *
 * After COMMANDS_MAX_STARTS commands with a target the others count as
 * COMMAND_OTHER. Of the text inside commands COMMANDS_MIN_INNER bytes and
 * COMMANDS_MAX_INNER times the length of the whole text are read, each time it
 * is read counted, and what is searched for the end of a here-document counts
 * too. too_many is set when there was more.
 *
 * out must be empty. Returns 0 on success, -1 when memory runs out; free out
 * with free_commands() in both cases.
 */
int sort_commands(const unsigned char *text, const text_part *parts, size_t count, const char *folder, command_list *out);

/*
 * Returns a malloc'd copy of the text that list was made from without the
 * commands that only start a JavaScript file, a shell file or a script of a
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
