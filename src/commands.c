#include "commands.h"

#include "outbuf.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define MAX_NESTING 8
#define NAME_ROOM   24u

static const char *const js_programs[] = {"node", "nodejs", "bun", "deno", "tsx", "ts-node", "babel-node", NULL};
static const char *const shell_programs[] = {"sh", "bash", "dash", "zsh", "ash", "ksh", "source", ".", NULL};
static const char *const other_programs[] = {"python", "python2", "python3", "py", "perl", "ruby", "php", "lua",
                                             "java", "osascript", "cscript", "wscript", "mshta", "rscript", "tclsh",
                                             NULL};
static const char *const power_programs[] = {"powershell", "pwsh", NULL};
static const char *const package_programs[] = {"npm", "pnpm", "yarn", NULL};
static const char *const passed_over[] = {"if", "then", "else", "elif", "do", "while", "until", "!", "{", "time", "exec",
                                          "command", "call", "sudo", "nohup", "env", "cross-env", "cross-env-shell",
                                          "start", "npx", NULL};
static const char *const code_flags[] = {"-e", "--eval", "-p", "--print", "-pe", NULL};
static const char *const load_flags[] = {"-r", "--require", "--import", "--loader", "--experimental-loader",
                                         "--preload", NULL};
static const char *const value_flags[] = {"-C", "--conditions", "--input-type", "--title", "--stack-trace-limit", NULL};
static const char *const run_words[] = {"run", "run-script", "rum", "urn", NULL};
static const char *const short_scripts[] = {"test", "start", "stop", "restart", NULL};
static const char *const test_words[] = {"t", "tst", NULL};
static const char *const own_words[] = {
    "add", "audit", "bin", "build", "cache", "check", "config", "create", "dedupe", "dlx", "eval", "exec", "fetch", "fmt",
    "global", "i", "import", "info", "init", "install", "link", "lint", "list", "login", "logout", "ls", "node", "outdated",
    "pack", "patch", "plugin", "pm", "policies", "prune", "publish", "rebuild", "remove", "rm", "root", "set", "store",
    "task", "test", "unlink", "up", "update", "upgrade", "version", "versions", "why", "whoami", "workspace", "workspaces",
    "x", NULL};

/* The words of the command at hand: their text, each ended by a zero byte, and where each one starts. */
typedef struct {
    out_buffer text;
    size_t *starts;
    size_t count;
    size_t cap;
} word_list;

/* A reader of one text: its position, the folder commands run in, the words so far and where the commands go. */
typedef struct {
    const unsigned char *s;
    size_t len;
    size_t pos;
    int depth;
    int apart;
    int holds;
    int failed;
    char *folder;
    word_list words;
    size_t input;
    command_list *out;
} reader;

static void read_commands(reader *r, const char *folder, int by_line);

/* Returns a malloc'd, zero-ended copy of the n bytes at s, or NULL when memory runs out. */
static char *copy_text(const char *s, size_t n)
{
    char *copy = malloc(n + 1);
    if (copy != NULL) {
        memcpy(copy, s, n);
        copy[n] = '\0';
    }
    return copy;
}

/* Returns word number i of the command at hand, or "" when there are fewer. */
static const char *word(const reader *r, size_t i)
{
    return i < r->words.count ? (const char *)r->words.text.data + r->words.starts[i] : "";
}

/* Returns 1 when the n bytes at s are one of the words of list, which ends with NULL, otherwise 0. */
static int is_one_of(const char *s, size_t n, const char *const *list)
{
    for (; *list != NULL; list++)
        if (strlen(*list) == n && memcmp(*list, s, n) == 0)
            return 1;
    return 0;
}

/* Returns 1 when s ends in end, whatever the case of its letters, otherwise 0. end is in lower case. */
static int ends_in(const char *s, const char *end)
{
    size_t len = strlen(s), n = strlen(end);
    if (len <= n)
        return 0;
    for (size_t i = 0; i < n; i++) {
        char c = s[len - n + i];
        if ((c >= 'A' && c <= 'Z' ? (char)(c + 32) : c) != end[i])
            return 0;
    }
    return 1;
}

/* Writes the program that the word s names into out: no folder, "@" or .exe and .cmd ending, in lower case; "" when long. */
static void program_name(const char *s, char out[NAME_ROOM])
{
    const char *name = s + (*s == '@');
    for (const char *p = name; *p != '\0'; p++)
        if ((*p == '/' || *p == '\\') && p[1] != '\0')
            name = p + 1;
    size_t n = strlen(name);
    if (ends_in(name, ".exe") || ends_in(name, ".cmd"))
        n -= 4;
    if (n >= NAME_ROOM)
        n = 0;
    for (size_t i = 0; i < n; i++)
        out[i] = name[i] >= 'A' && name[i] <= 'Z' ? (char)(name[i] + 32) : name[i];
    out[n] = '\0';
}

/* Returns 1 when the word s sets a variable, as in NAME=value, otherwise 0. */
static int is_assignment(const char *s)
{
    size_t n = 0;
    while ((s[n] >= 'a' && s[n] <= 'z') || (s[n] >= 'A' && s[n] <= 'Z') || s[n] == '_' || (n > 0 && s[n] >= '0' && s[n] <= '9'))
        n++;
    return n > 0 && s[n] == '=';
}

/* Returns 1 when the word s can name a file of the package: not empty, no flag, address or path from a root. */
static int is_local(const char *s)
{
    int is_drive = ((*s >= 'a' && *s <= 'z') || (*s >= 'A' && *s <= 'Z')) && s[1] == ':';
    return *s != '\0' && *s != '-' && *s != '/' && *s != '~' && !is_drive && strstr(s, "://") == NULL;
}

/* Appends a command that names target, which may be NULL, to the list. Sets r->failed when memory runs out. */
static void add_command(reader *r, command_kind kind, const char *target, size_t start, size_t end, int inner)
{
    command_list *out = r->out;
    if (kind != COMMAND_OTHER && out->starts >= COMMANDS_MAX_STARTS) {
        out->too_many = 1;
        kind = COMMAND_OTHER;
    }
    if (out->count == out->cap) {
        size_t cap = out->cap ? out->cap * 2 : 16;
        command *more = realloc(out->items, cap * sizeof *more);
        if (more == NULL) {
            r->failed = 1;
            return;
        }
        out->items = more;
        out->cap = cap;
    }
    command added = {.kind = kind, .start = start, .end = end, .inner = inner || r->depth > 0, .holds = r->holds,
                     .apart = r->apart};
    if (kind != COMMAND_OTHER) {
        added.target = copy_text(target, strlen(target));
        added.folder = copy_text(r->folder, strlen(r->folder));
        out->starts++;
    }
    r->failed |= kind != COMMAND_OTHER && (added.target == NULL || added.folder == NULL);
    out->items[out->count++] = added;
}

/* Sorts the n bytes of shell text at s, which stand inside the command at hand, unless they are nested too deep. */
static void read_inner(reader *r, const unsigned char *s, size_t n)
{
    if (r->depth >= MAX_NESTING || r->failed)
        return;
    reader inner = {.s = s, .len = n, .depth = r->depth + 1, .out = r->out};
    read_commands(&inner, r->folder, 0);
    r->failed |= inner.failed;
}

/* Returns 1 when the byte at the position of r ends a command, otherwise 0. */
static int ends_command(const reader *r)
{
    unsigned char c = r->s[r->pos];
    if (c == '&')
        return !((r->pos > 0 && r->s[r->pos - 1] == '>') || (r->pos + 1 < r->len && r->s[r->pos + 1] == '>'));
    return c == ';' || c == '|' || c == '\n' || c == '(' || c == ')';
}

/*
 * Copies the $(...) or `...` at the position of r into the word at hand, moves
 * past it and sorts the commands inside. Without an end it goes to the end of
 * the text.
 */
static void read_substitution(reader *r)
{
    size_t open = r->pos, from = open + (r->s[open] == '$' ? 2 : 1), end = from, level = 1;
    if (r->s[open] == '`') {
        while (end < r->len && r->s[end] != '`')
            end++;
    } else {
        for (; end < r->len; end++) {
            level += r->s[end] == '(';
            level -= r->s[end] == ')';
            if (level == 0)
                break;
        }
    }
    r->pos = end < r->len ? end + 1 : end;
    r->holds = 1;
    push_text(&r->words.text, r->s + open, r->pos - open);
    read_inner(r, r->s + from, end - from);
}

/* Reads one word with its quotes and backslashes taken off and appends it to the words of r. */
static void read_word(reader *r)
{
    word_list *w = &r->words;
    if (w->count == w->cap) {
        size_t cap = w->cap ? w->cap * 2 : 16;
        size_t *more = realloc(w->starts, cap * sizeof *more);
        if (more == NULL) {
            r->failed = 1;
            return;
        }
        w->starts = more;
        w->cap = cap;
    }
    w->starts[w->count++] = w->text.len;
    unsigned char quote = 0;
    while (r->pos < r->len) {
        unsigned char c = r->s[r->pos], next = r->pos + 1 < r->len ? r->s[r->pos + 1] : 0;
        if (quote == 0 && (c == ' ' || c == '\t' || c == '\r' || c == '<' || c == '>' || ends_command(r)))
            break;
        if (quote != '\'' && (c == '`' || (c == '$' && next == '('))) {
            read_substitution(r);
            continue;
        }
        r->pos++;
        if (quote != 0 && c == quote) {
            quote = 0;
        } else if (quote == 0 && (c == '"' || c == '\'')) {
            quote = c;
        } else if (c == '\\' && quote != '\'' && next != 0 && strchr("\n\"'\\$` ", next) != NULL) {
            r->pos++;
            if (next != '\n')
                push_byte(&w->text, next);
        } else {
            push_byte(&w->text, c);
        }
    }
    push_byte(&w->text, '\0');
    r->failed |= w->text.failed;
}

/* Moves r past a redirection and the word after it, which is kept as the command's input when it is one. */
static void read_redirection(reader *r)
{
    size_t from = r->pos;
    while (r->pos < r->len && (r->s[r->pos] == '<' || r->s[r->pos] == '>' || r->s[r->pos] == '&'))
        r->pos++;
    int is_input = r->pos - from == 1 && r->s[from] == '<';
    while (r->pos < r->len && (r->s[r->pos] == ' ' || r->s[r->pos] == '\t'))
        r->pos++;
    if (r->pos >= r->len || ends_command(r))
        return;
    size_t before = r->pos;
    read_word(r);
    if (r->failed)
        return;
    r->words.count--;
    if (is_input && r->pos > before)
        r->input = r->words.starts[r->words.count];
}

/*
 * Returns the number of the first word that is the program itself, past
 * variables, words such as "then" or "sudo" and the flags of those.
 */
static size_t first_word(const reader *r, int *is_quoted)
{
    size_t i = 0;
    for (; i < r->words.count; i++) {
        const char *s = word(r, i);
        char name[NAME_ROOM];
        program_name(s, name);
        int is_cmd = strcmp(name, "cmd") == 0;
        int is_switch = i > 0 && (s[0] == '-' || (s[0] == '/' && s[1] != '\0' && s[2] == '\0'));
        if (!is_cmd && !is_switch && !is_assignment(s) && !is_one_of(name, strlen(name), passed_over))
            break;
    }
    *is_quoted = i > 0 && i < r->words.count && strchr(word(r, i), ' ') != NULL;
    return i;
}

/* Returns the text of the input redirection of the command at hand, or NULL when it has none. */
static const char *input_file(const reader *r)
{
    return r->input != SIZE_MAX ? (const char *)r->words.text.data + r->input : NULL;
}

/* Adds the command that starts at word i with a program that runs JavaScript. */
static void add_js(reader *r, size_t i, const char *program, size_t start, size_t end)
{
    int is_node = strncmp(program, "node", 4) == 0;
    const char *file = NULL;
    for (i++; i < r->words.count && file == NULL; i++) {
        const char *s = word(r, i), *equals = strchr(s, '=');
        size_t n = equals != NULL ? (size_t)(equals - s) : strlen(s);
        if (s[0] != '-' || s[1] == '\0') {
            file = s;
        } else if (strcmp(s, "--") == 0) {
            file = word(r, i + 1);
        } else if (is_one_of(s, n, code_flags)) {
            add_command(r, COMMAND_CODE, equals != NULL ? equals + 1 : word(r, i + 1), start, end, 0);
            return;
        } else if (is_one_of(s, n, load_flags)) {
            const char *loaded = equals != NULL ? equals + 1 : word(r, ++i);
            if (*loaded == '.' && is_local(loaded))
                add_command(r, COMMAND_JS, loaded, start, end, 1);
        } else if (n == 5 && memcmp(s, "--run", 5) == 0) {
            add_command(r, COMMAND_SCRIPT, equals != NULL ? equals + 1 : word(r, i + 1), start, end, 0);
            return;
        } else if (equals == NULL && is_one_of(s, n, value_flags)) {
            i++;
        }
    }
    if (!is_node && file != NULL && strcmp(file, "run") == 0) {
        while (word(r, i)[0] == '-')
            i++;
        file = word(r, i);
        if (*file != '\0' && strpbrk(file, "./\\") == NULL) {
            add_command(r, COMMAND_SCRIPT, file, start, end, 0);
            return;
        }
    } else if (!is_node && file != NULL && is_one_of(file, strlen(file), own_words)) {
        file = "";
    }
    if (file == NULL)
        file = input_file(r);
    if (file != NULL && is_local(file))
        add_command(r, COMMAND_JS, file, start, end, 0);
    else
        add_command(r, COMMAND_OTHER, NULL, start, end, 0);
}

/* Adds the command that starts at word i with a shell: its file, or the text after -c. */
static void add_shell(reader *r, size_t i, size_t start, size_t end)
{
    const char *file = NULL;
    for (i++; i < r->words.count && file == NULL; i++) {
        const char *s = word(r, i);
        if (s[0] != '-' || s[1] == '\0') {
            file = s;
        } else if (s[1] != '-' && strchr(s, 'c') != NULL) {
            const char *text = word(r, i + 1);
            add_command(r, COMMAND_OTHER, NULL, start, end, 0);
            read_inner(r, (const unsigned char *)text, strlen(text));
            return;
        } else if (strcmp(s, "-o") == 0) {
            i++;
        }
    }
    if (file == NULL)
        file = input_file(r);
    if (file != NULL && is_local(file))
        add_command(r, COMMAND_SHELL, file, start, end, 0);
    else
        add_command(r, COMMAND_OTHER, NULL, start, end, 0);
}

/*
 * Adds the command that starts at word i with npm, pnpm or yarn: the script it
 * runs, if it runs one. "yarn x" can also run a program called x, so that
 * command stays in the text.
 */
static void add_package_command(reader *r, size_t i, const char *program, size_t start, size_t end)
{
    const char *script = NULL;
    for (i++; word(r, i)[0] == '-'; i++)
        if (strcmp(word(r, i), "--prefix") == 0 || strcmp(word(r, i), "-C") == 0 || strcmp(word(r, i), "--cwd") == 0)
            i = r->words.count;
    const char *s = word(r, i);
    if (is_one_of(s, strlen(s), run_words)) {
        for (i++; word(r, i)[0] == '-'; i++)
            ;
        script = word(r, i);
    } else if (is_one_of(s, strlen(s), short_scripts)) {
        script = s;
    } else if (is_one_of(s, strlen(s), test_words)) {
        script = "test";
    } else if (strcmp(program, "npm") != 0 && !is_one_of(s, strlen(s), own_words)) {
        script = s;
        r->holds = 1;
    }
    if (script != NULL && *script != '\0')
        add_command(r, COMMAND_SCRIPT, script, start, end, 0);
    else
        add_command(r, COMMAND_OTHER, NULL, start, end, 0);
}

/* Returns 1 when s is the PowerShell flag called name or a short form of it with at least shortest letters, else 0. */
static int is_power_flag(const char *s, const char *name, size_t shortest)
{
    size_t n = 0;
    if (*s++ != '-')
        return 0;
    while (s[n] != '\0' && (s[n] | 32) == name[n])
        n++;
    return s[n] == '\0' && n >= shortest;
}

/* Adds the command that starts at word i with PowerShell: its file, or the text after -Command. */
static void add_powershell(reader *r, size_t i, size_t start, size_t end)
{
    int is_file = 0;
    for (i++; word(r, i)[0] == '-' && !is_file; i++) {
        const char *s = word(r, i);
        is_file = is_power_flag(s, "file", 1);
        if (is_power_flag(s, "command", 1)) {
            const char *text = word(r, i + 1);
            add_command(r, COMMAND_OTHER, NULL, start, end, 0);
            read_inner(r, (const unsigned char *)text, strlen(text));
            return;
        }
        if (is_power_flag(s, "executionpolicy", 2) || is_power_flag(s, "ep", 2) || is_power_flag(s, "windowstyle", 1)
            || is_power_flag(s, "version", 1))
            i++;
    }
    const char *file = word(r, i);
    if (is_local(file) && (is_file || ends_in(file, ".ps1")))
        add_command(r, COMMAND_SHELL, file, start, end, 0);
    else
        add_command(r, COMMAND_OTHER, NULL, start, end, 0);
}

/* Adds the command that starts at word i with a program for another language: its file, when it is given one. */
static void add_unread(reader *r, size_t i, size_t start, size_t end)
{
    for (i++; word(r, i)[0] == '-'; i++) {
        const char *s = word(r, i);
        if (strcmp(s, "-c") == 0 || strcmp(s, "-m") == 0 || strcmp(s, "-e") == 0 || strcmp(s, "-r") == 0)
            i = r->words.count;
    }
    const char *file = word(r, i);
    if (is_local(file) && strpbrk(file, "./\\") != NULL)
        add_command(r, COMMAND_UNREAD, file, start, end, 0);
    else
        add_command(r, COMMAND_OTHER, NULL, start, end, 0);
}

/* Moves the folder of r as "cd to" does. A folder outside or one that is too long leaves it where it is. */
static void change_folder(reader *r, const char *to)
{
    size_t have = strlen(r->folder), more = strlen(to);
    if (!is_local(to) || have + more + 2 > COMMANDS_MAX_FOLDER)
        return;
    char *joined = malloc(have + more + 2);
    if (joined == NULL) {
        r->failed = 1;
        return;
    }
    memcpy(joined, r->folder, have);
    if (have > 0)
        joined[have++] = '/';
    memcpy(joined + have, to, more + 1);
    free(r->folder);
    r->folder = joined;
}

/* Sorts the command whose words are in r and that stands at start to end of the text, and adds it to the list. */
static void finish_command(reader *r, size_t start, size_t end)
{
    int is_quoted;
    size_t i = first_word(r, &is_quoted);
    const char *s = word(r, i);
    char program[NAME_ROOM];
    program_name(s, program);
    size_t n = strlen(program);
    if (is_quoted) {
        add_command(r, COMMAND_OTHER, NULL, start, end, 0);
        read_inner(r, (const unsigned char *)s, strlen(s));
    } else if (is_one_of(program, n, js_programs)) {
        add_js(r, i, program, start, end);
    } else if (is_one_of(program, n, shell_programs)) {
        add_shell(r, i, start, end);
    } else if (is_one_of(program, n, package_programs)) {
        add_package_command(r, i, program, start, end);
    } else if (is_one_of(program, n, power_programs)) {
        add_powershell(r, i, start, end);
    } else if (is_one_of(program, n, other_programs)) {
        add_unread(r, i, start, end);
    } else if (is_local(s) && (ends_in(s, ".js") || ends_in(s, ".cjs") || ends_in(s, ".mjs"))) {
        add_command(r, COMMAND_JS, s, start, end, 0);
    } else if (is_local(s) && (ends_in(s, ".sh") || ends_in(s, ".bash") || ends_in(s, ".bat") || ends_in(s, ".cmd")
                               || ends_in(s, ".ps1"))) {
        add_command(r, COMMAND_SHELL, s, start, end, 0);
    } else if (is_local(s) && strpbrk(s, "/\\") != NULL) {
        add_command(r, COMMAND_FILE, s, start, end, 0);
    } else {
        add_command(r, COMMAND_OTHER, NULL, start, end, 0);
        if (strcmp(program, "cd") == 0 || strcmp(program, "pushd") == 0)
            change_folder(r, word(r, i + (strcmp(word(r, i + 1), "/d") == 0 ? 2 : 1)));
    }
}

/* Puts r into folder. */
static void enter_folder(reader *r, const char *folder)
{
    free(r->folder);
    r->folder = copy_text(folder, strlen(folder));
    r->failed |= r->folder == NULL;
}

/* Reads every command of the text of r, which starts in folder, as sort_commands() describes, and frees what r holds. */
static void read_commands(reader *r, const char *folder, int by_line)
{
    enter_folder(r, folder);
    while (r->pos < r->len && !r->failed) {
        size_t start = r->pos, end = r->pos;
        r->words.text.len = r->words.count = 0;
        r->input = SIZE_MAX;
        r->holds = 0;
        while (r->pos < r->len && !r->failed && !ends_command(r)) {
            unsigned char c = r->s[r->pos];
            int is_joined = c == '\\' && r->pos + 1 < r->len && r->s[r->pos + 1] == '\n';
            if (c == ' ' || c == '\t' || c == '\r' || c == '&' || is_joined) {
                r->pos += is_joined ? 2 : 1;
                continue;
            }
            if (c == '#') {
                while (r->pos < r->len && r->s[r->pos] != '\n')
                    r->pos++;
                r->out->has_comments |= r->depth == 0;
                break;
            }
            if (r->words.count == 0)
                start = r->pos;
            if (c == '<' || c == '>') {
                read_redirection(r);
            } else {
                read_word(r);
                const char *s = r->failed ? "" : word(r, r->words.count - 1);
                int is_number = *s != '\0' && s[strspn(s, "0123456789")] == '\0';
                if (is_number && r->pos < r->len && (r->s[r->pos] == '<' || r->s[r->pos] == '>'))
                    r->words.count--;
            }
            end = r->pos;
        }
        int is_comment = r->pos > end && memchr(r->s + end, '#', r->pos - end) != NULL;
        if (r->words.count > 0 && !r->failed) {
            finish_command(r, start, end);
            r->apart = 0;
        }
        r->apart |= is_comment;
        if (r->pos < r->len && r->s[r->pos] == '\n' && by_line)
            enter_folder(r, folder);
        r->pos += r->pos < r->len;
    }
    free(r->folder);
    free(r->words.starts);
    free(r->words.text.data);
}

int sort_commands(const unsigned char *text, size_t len, const char *folder, int by_line, command_list *out)
{
    reader r = {.s = text, .len = len, .out = out};
    read_commands(&r, folder, by_line);
    return r.failed ? -1 : 0;
}

/* Returns 1 when c only starts something that is followed and judged by itself, otherwise 0. */
static int is_followed(const command *c)
{
    return !c->holds && (c->kind == COMMAND_JS || c->kind == COMMAND_SHELL || c->kind == COMMAND_SCRIPT);
}

unsigned char *judged_commands(const unsigned char *text, size_t len, const command_list *list, size_t *out_len)
{
    out_buffer out = {0};
    int is_whole = !list->has_comments;
    for (size_t i = 0; i < list->count; i++)
        is_whole &= list->items[i].inner || !is_followed(&list->items[i]);
    if (is_whole) {
        push_text(&out, text, len);
        return take_bytes(&out, out_len);
    }
    size_t from = SIZE_MAX, to = 0;
    for (size_t i = 0; i <= list->count; i++) {
        const command *c = i < list->count ? &list->items[i] : NULL;
        if (c != NULL && c->inner)
            continue;
        if (from != SIZE_MAX && (c == NULL || c->apart || is_followed(c))) {
            push_text(&out, text + from, to - from);
            push_byte(&out, '\n');
            from = SIZE_MAX;
        }
        if (c != NULL && !is_followed(c)) {
            from = from == SIZE_MAX ? c->start : from;
            to = c->end;
        }
    }
    return take_bytes(&out, out_len);
}

void free_commands(command_list *list)
{
    for (size_t i = 0; i < list->count; i++) {
        free(list->items[i].target);
        free(list->items[i].folder);
    }
    free(list->items);
    *list = (command_list){0};
}
