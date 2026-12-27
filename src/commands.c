#include "commands.h"

#include "outbuf.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_NESTING 8
#define MAX_FOLDERS 16u
#define MAX_OPEN    16
#define MAX_JOINED  32u
#define MAX_LISTED  100000u
#define NAME_ROOM   24u
#define HERE_ROOM   64u
#define MAX_JOINED_TEXT 1024u

static const char *const js_programs[] = {"node", "nodejs", "bun", "deno", "tsx", "ts-node", "babel-node", NULL};
static const char *const shell_programs[] = {"sh", "bash", "dash", "zsh", "ash", "ksh", "source", ".", NULL};
static const char *const other_programs[] = {"python", "python2", "python3", "py", "perl", "ruby", "php", "lua",
                                             "java", "osascript", "cscript", "wscript", "mshta", "rscript", "tclsh",
                                             NULL};
static const char *const build_programs[] = {"make", "gmake", "nmake", "cmake", "ninja", "msbuild", "go", "cargo",
                                             "dotnet", "gcc", "g++", "cc", "clang", "clang++", NULL};
static const char *const power_programs[] = {"powershell", "pwsh", NULL};
static const char *const package_programs[] = {"npm", "pnpm", "yarn", NULL};
static const char *const print_programs[] = {"cat", "type", NULL};
static const char *const folder_programs[] = {"cd", "chdir", "pushd", "popd", NULL};
static const char *const passed_over[] = {"if", "then", "else", "elif", "do", "while", "until", "!", "{", "time", "exec",
                                          "command", "call", "sudo", "nohup", "env", "cross-env", "cross-env-shell",
                                          "start", "npx", "pnpx", "bunx", "dlx", "x", "eval", "setsid", "timeout",
                                          "nice", "trap", "function", "%comspec%", NULL};
static const char *const runner_words[] = {"npx", "pnpx", "bunx", "dlx", "x", "exec", NULL};
static const char *const runner_values[] = {"-p", "--package", "-a", NULL};
static const char *const passed_values[] = {"-u", "-g", "-C", "--user", "--group", "--unset", "--chdir", NULL};
static const char *const counted_programs[] = {"timeout", "nice", NULL};
static const char *const condition_words[] = {"exist", "defined", "errorlevel", NULL};
static const char *const code_flags[] = {"-e", "--eval", "-p", "--print", "-pe", NULL};
static const char *const load_flags[] = {"-r", "--require", "--import", "--loader", "--experimental-loader",
                                         "--preload", NULL};
static const char *const value_flags[] = {
    "-C", "--allow-fs-read", "--allow-fs-write", "--build-snapshot-config", "--conditions", "--config-file",
    "--cpu-prof-dir", "--cpu-prof-interval", "--cpu-prof-name", "--debug-port", "--diagnostic-dir", "--disable-proto",
    "--disable-warning", "--dns-result-order", "--env-file", "--env-file-if-exists", "--experimental-config-file",
    "--experimental-default-type", "--experimental-package-map", "--experimental-sea-config", "--heap-prof-dir",
    "--heap-prof-interval", "--heap-prof-name", "--heapsnapshot-near-heap-limit", "--heapsnapshot-signal",
    "--icu-data-dir", "--input-type", "--inspect-port", "--inspect-publish-uid", "--localstorage-file",
    "--max-http-header-size", "--max-old-space-size-percentage", "--network-family-autoselection-attempt-timeout",
    "--openssl-config", "--process-timeout", "--redirect-warnings", "--report-dir", "--report-directory",
    "--report-filename", "--report-signal", "--secure-heap", "--secure-heap-min", "--snapshot-blob",
    "--stack-trace-limit", "--test-concurrency", "--test-global-setup", "--test-isolation", "--test-name-pattern",
    "--test-reporter", "--test-reporter-destination", "--test-shard", "--test-skip-pattern", "--test-timeout",
    "--title", "--tls-cipher-list", "--tls-keylog", "--trace-event-categories", "--trace-event-file-pattern",
    "--trace-require-module", "--unhandled-rejections", "--use-largepages", "--v8-pool-size", "--vfs-load",
    "--watch-kill-signal", "--watch-path", NULL};
static const char *const folder_flags[] = {"--prefix", "-C", "--cwd", "--dir", NULL};
static const char *const npm_far_flags[] = {"-w", "--workspace", NULL};
static const char *const npm_all_flags[] = {"-ws", "--workspaces", NULL};
static const char *const pnpm_far_flags[] = {"-F", "--filter", NULL};
static const char *const package_value_flags[] = {
    "-L", "--access", "--audit-level", "--before", "--ca", "--cache", "--cache-folder", "--cafile", "--cert", "--depth",
    "--editor", "--fetch-retries", "--fetch-timeout", "--git", "--globalconfig", "--https-proxy", "--include",
    "--install-strategy", "--key", "--location", "--loglevel", "--logs-dir", "--logs-max", "--maxsockets",
    "--modules-folder", "--mutex", "--network-concurrency", "--network-timeout", "--node-options", "--noproxy", "--omit",
    "--otp", "--proxy", "--registry", "--reporter", "--scope", "--script-shell", "--shell", "--store-dir", "--tag",
    "--use-yarnrc", "--user-agent", "--userconfig", "--workspace-concurrency", NULL};
static const char *const npm_start_words[] = {"exec", "x", NULL};
static const char *const start_words[] = {"exec", "dlx", NULL};
static const char *const yarn_words[] = {"add", "bin", "cache", "config", "info", "init", "install", "link", "pack",
                                         "remove", "run", "unlink", "version", "why", "workspace", "workspaces", NULL};
static const char *const pnpm_words[] = {
    "add", "audit", "bin", "config", "create", "dedupe", "env", "fetch", "i", "import", "init", "install", "licenses",
    "link", "list", "ln", "ls", "outdated", "pack", "patch", "prune", "publish", "rb", "rebuild", "remove", "rm", "root",
    "run", "server", "store", "un", "uninstall", "unlink", "up", "update", "upgrade", "why", NULL};
static const char *const run_words[] = {"run", "run-script", "rum", "urn", NULL};
static const char *const short_scripts[] = {"test", "start", "stop", "restart", NULL};
static const char *const test_words[] = {"t", "tst", NULL};
static const char *const own_words[] = {
    "add", "audit", "bin", "build", "cache", "check", "config", "create", "dedupe", "dlx", "eval", "exec", "fetch", "fmt",
    "global", "i", "import", "info", "init", "install", "link", "lint", "list", "login", "logout", "ls", "node", "outdated",
    "pack", "patch", "plugin", "pm", "policies", "prune", "publish", "rebuild", "remove", "rm", "root", "set", "store",
    "task", "test", "unlink", "up", "update", "upgrade", "version", "versions", "why", "whoami", "workspace", "workspaces",
    "x", NULL};
static const char *const never_own_words[] = {"build", "eval", "fmt", "lint", "task", NULL};

/* The words of the command at hand: their text, each ended by a zero byte, and where each one starts. */
typedef struct {
    out_buffer text;
    size_t *starts;
    size_t count;
    size_t cap;
} word_list;

/* Folders to come back to, the last one on top; count goes on past the ones that are kept. */
typedef struct {
    char *kept[MAX_FOLDERS];
    size_t count;
} folder_stack;

/* A reader of one part of a text: how far it goes, how it is read there, folders, words so far, input and the list to fill. */
typedef struct {
    const unsigned char *s;
    size_t len;
    size_t pos;
    size_t line_end;
    size_t hash_start;
    size_t hash_end;
    size_t rem_end;
    shell_text kind;
    int by_line;
    int is_guess;
    int depth;
    int apart;
    int holds;
    int failed;
    int open_count;
    char here[HERE_ROOM];
    int here_tabs;
    size_t here_end;
    char *here_folder;
    char *folder;
    folder_stack groups;
    folder_stack pushed;
    word_list words;
    size_t input;
    char *piped;
    command_list *out;
} reader;

static void read_commands(reader *r, const char *folder);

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

/*
 * Appends the command at start to end of the text, which names target and runs
 * in folder. One without a target is left out when it is inside another, and
 * otherwise joined to the one before it when that has none either and no
 * comment stands between them. A second reading leaves out files that are named
 * by their path alone, because cmd.exe runs none without a known ending. Sets
 * r->failed when memory runs out.
 */
static void push_command(reader *r, command_kind kind, const char *target, const char *folder, command added)
{
    command_list *out = r->out;
    added.holds = r->holds;
    added.apart = r->apart;
    added.guess |= r->is_guess;
    added.inner |= r->is_guess || r->depth > 0;
    if (kind != COMMAND_OTHER && out->starts >= COMMANDS_MAX_STARTS) {
        out->too_many = 1;
        kind = COMMAND_OTHER;
    }
    if ((kind == COMMAND_OTHER && added.inner) || (kind == COMMAND_FILE && r->is_guess))
        return;
    command *last = out->count > 0 ? &out->items[out->count - 1] : NULL;
    if (kind == COMMAND_OTHER && last != NULL && last->kind == COMMAND_OTHER && (!added.apart || out->count >= MAX_LISTED)) {
        last->end = added.end;
        return;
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
    added.kind = kind;
    if (kind != COMMAND_OTHER) {
        added.target = copy_text(target, strlen(target));
        added.folder = copy_text(folder, strlen(folder));
        out->starts++;
    }
    r->failed |= kind != COMMAND_OTHER && (added.target == NULL || added.folder == NULL);
    out->items[out->count++] = added;
}

/* Appends the command at start to end of the text that names target, which may be NULL, in the folder of r. */
static void add_command(reader *r, command_kind kind, const char *target, size_t start, size_t end, int inner)
{
    push_command(r, kind, target, r->folder, (command){.start = start, .end = end, .inner = inner});
}

/* Sorts the n bytes of shell text at s, which stand inside the command at hand, unless they are nested too deep or too many. */
static void read_inner(reader *r, const unsigned char *s, size_t n)
{
    if (r->depth >= MAX_NESTING || r->failed)
        return;
    if (n > r->out->inner_left) {
        r->out->too_many = 1;
        return;
    }
    r->out->inner_left -= n;
    reader inner = {.s = s, .len = n, .kind = r->kind, .is_guess = r->is_guess, .depth = r->depth + 1, .out = r->out};
    read_commands(&inner, r->folder);
    r->failed |= inner.failed;
}

/* Sorts the words of the command at hand from number i on as one text of their own, as "powershell -Command" does. */
static void read_rest(reader *r, size_t i)
{
    out_buffer text = {0};
    for (size_t first = i; i < r->words.count; i++) {
        if (i > first)
            push_byte(&text, ' ');
        push_text(&text, (const unsigned char *)word(r, i), strlen(word(r, i)));
    }
    r->failed |= text.failed;
    if (text.len > 0)
        read_inner(r, text.data, text.len);
    free(text.data);
}

/* Returns 1 when the byte at the position of r ends a command, otherwise 0. */
static int ends_command(const reader *r)
{
    unsigned char c = r->s[r->pos];
    return c == '&' || c == ';' || c == '|' || c == '\n' || c == '(' || c == ')';
}

/* Returns 1 when r reads as cmd.exe does at its position: a batch file, or a line of a script after "#". */
static int is_batch(const reader *r)
{
    return r->kind == TEXT_BATCH || r->pos < r->hash_end;
}

/*
 * Returns the number of the first word that is the program itself, past
 * variables, words such as "then" or "sudo" with their flags and numbers, the
 * condition of a batch "if" and the switches and window title of "start".
 */
static size_t first_word(const reader *r, int *is_quoted)
{
    size_t i = 0;
    int has_if = 0, has_number = 0, has_start = 0, has_runner = 0, can_be_title = 0;
    for (; i < r->words.count; i++) {
        const char *s = word(r, i);
        char name[NAME_ROOM];
        program_name(s, name);
        size_t n = strlen(name), len = strlen(s);
        int is_condition = has_if && is_one_of(name, n, condition_words);
        int is_slashed = s[0] == '/' && len > 1 && (len == 2 || (has_start && strchr(s + 1, '/') == NULL));
        int is_switch = i > 0 && (s[0] == '-' || is_slashed);
        int is_title = can_be_title && i + 1 < r->words.count && (len == 0 || strchr(s, ' ') != NULL);
        int is_test = has_if && (strcmp(name, "not") == 0 || strstr(s, "==") != NULL);
        int is_number = has_number && *s >= '0' && *s <= '9';
        if (strcmp(name, "cmd") != 0 && !is_condition && !is_switch && !is_title && !is_test && !is_number
            && !is_assignment(s) && !is_one_of(name, n, passed_over))
            break;
        i += is_condition || (is_switch && is_one_of(s, len, passed_values))
             || (is_switch && has_runner && is_one_of(s, len, runner_values))
             || (has_start && strcmp(s, "/d") == 0) || strcmp(name, "function") == 0;
        has_if |= strcmp(name, "if") == 0;
        has_number |= is_one_of(name, n, counted_programs);
        has_runner |= is_one_of(name, n, runner_words);
        can_be_title = strcmp(name, "start") == 0 || (can_be_title && is_switch);
        has_start |= strcmp(name, "start") == 0;
    }
    *is_quoted = i > 0 && i < r->words.count && strchr(word(r, i), ' ') != NULL;
    return i;
}

/*
 * Returns 1 when the "^" at the position of r, which ends a line for cmd.exe,
 * joins the next line to the command at hand, otherwise 0; in_word says that it
 * stands inside a word. After an open quote or a comment it does not. Once the
 * program is known to start nothing, or after MAX_JOINED words or
 * MAX_JOINED_TEXT bytes, the answer is 0 too: the next line is then read by
 * itself, so that nothing can hide there.
 */
static int joins_line(reader *r, int in_word)
{
    static const char *const *const lists[] = {js_programs, shell_programs, power_programs, package_programs, other_programs,
                                               build_programs, folder_programs, print_programs};
    int is_open = 0, is_quoted, is_known = 0;
    size_t at = r->pos;
    while (at > 0 && r->s[at - 1] != '\n')
        at--;
    for (; at < r->pos; at++) {
        is_open ^= r->s[at] == '"';
        at += r->s[at] == '^' && !is_open;
    }
    push_byte(&r->words.text, '\0');
    r->failed |= r->words.text.failed;
    if (r->failed)
        return 0;
    r->words.text.len--;
    if (is_open || r->pos < r->rem_end || r->words.count > MAX_JOINED || r->words.text.len > MAX_JOINED_TEXT)
        return 0;
    size_t first = first_word(r, &is_quoted);
    char program[NAME_ROOM];
    program_name(word(r, first), program);
    for (size_t i = 0; i < sizeof lists / sizeof lists[0]; i++)
        is_known |= is_one_of(program, strlen(program), lists[i]);
    int is_unfinished = in_word && first + 1 == r->words.count && strcmp(program, "rem") != 0 && program[0] != ':';
    return is_known || is_quoted || is_unfinished || *word(r, first) == '\0';
}

/*
 * Returns how many bytes at the position of r only join its line to the next
 * one: a backslash and a line break, or for cmd.exe a "^" and a line break, as
 * joins_line() says. 0 when there are none. For a shell a comment is never
 * joined to the next line.
 */
static size_t join_length(reader *r, int in_word)
{
    const unsigned char *s = r->s + r->pos;
    size_t left = r->len - r->pos;
    if (r->kind != TEXT_BATCH)
        return left >= 2 && s[0] == '\\' && s[1] == '\n' && !is_batch(r) ? 2 : 0;
    size_t n = left >= 2 && s[0] == '^' && s[1] == '\n' ? 2 : left >= 3 && memcmp(s, "^\r\n", 3) == 0 ? 3 : 0;
    return n > 0 && joins_line(r, in_word) ? n : 0;
}

/*
 * Returns where a quote or $(...) at the position of r has to end: with the
 * here-document it is in, where cmd.exe reads with the line, otherwise with
 * the text.
 */
static size_t find_limit(reader *r)
{
    if (r->pos < r->here_end)
        return r->here_end;
    if (!is_batch(r))
        return r->len;
    if (r->pos >= r->line_end) {
        const unsigned char *line_end = memchr(r->s + r->pos, '\n', r->len - r->pos);
        r->line_end = line_end != NULL ? (size_t)(line_end - r->s) : r->len;
    }
    return r->line_end;
}

/*
 * Copies the $(...) or `...` at the position of r into the word at hand, moves
 * past it, sorts the commands inside and returns 1. Returns 0 and does nothing
 * when it has no end, or after MAX_OPEN of those: what is inside is then read
 * like the text around it.
 */
static int read_substitution(reader *r)
{
    size_t open = r->pos, from = open + (r->s[open] == '$' ? 2 : 1), end = from, level = 1, limit = find_limit(r);
    if (r->kind == TEXT_BATCH || r->open_count >= MAX_OPEN)
        return 0;
    for (; end < limit; end++) {
        level += r->s[open] == '$' && r->s[end] == '(';
        level -= r->s[end] == (r->s[open] == '$' ? ')' : '`');
        if (level == 0)
            break;
    }
    if (end >= limit) {
        r->open_count++;
        return 0;
    }
    r->pos = end + 1;
    r->holds = 1;
    push_text(&r->words.text, r->s + open, r->pos - open);
    read_inner(r, r->s + from, end - from);
    return 1;
}

/* Returns 1 when the quote that stands before the position of r has a partner before limit, otherwise 0. */
static int has_partner(const reader *r, unsigned char quote, size_t limit)
{
    for (size_t i = r->pos; i < limit; i++) {
        if (r->s[i] == quote)
            return 1;
        i += r->s[i] == '\\' && quote != '\'' && !is_batch(r);
    }
    return 0;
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
    size_t limit = r->len;
    while (r->pos < r->len) {
        unsigned char c = r->s[r->pos], next = r->pos + 1 < r->len ? r->s[r->pos + 1] : 0;
        if (r->pos >= limit)
            quote = 0;
        if (quote == 0 && (c == ' ' || c == '\t' || c == '\r' || c == '<' || c == '>' || ends_command(r)))
            break;
        if (quote != '\'' && (c == '`' || (c == '$' && next == '(')) && read_substitution(r))
            continue;
        int is_plain = is_batch(r);
        size_t joined = quote == 0 || (quote == '"' && !is_plain) ? join_length(r, 1) : 0;
        if (joined > 0) {
            r->pos += joined;
            continue;
        }
        int is_marked = c == '\\' && quote != '\'' && !is_plain && next != 0 && strchr("\"'\\$` ", next) != NULL;
        is_marked |= c == '\\' && quote == 0 && !is_plain && (next == '<' || next == '>');
        is_marked |= c == '^' && quote == 0 && r->kind == TEXT_BATCH && next != 0 && next != '\r' && next != '\n';
        r->pos++;
        if (quote != 0 && c == quote) {
            quote = 0;
        } else if (quote == 0 && (c == '"' || (c == '\'' && !is_plain)) && has_partner(r, c, find_limit(r))) {
            quote = c;
            limit = find_limit(r);
        } else if (is_marked) {
            r->pos++;
            push_byte(&w->text, next);
        } else {
            push_byte(&w->text, c);
        }
    }
    push_byte(&w->text, '\0');
    r->failed |= w->text.failed;
}

/*
 * Marks the lines from the position of r up to the one that holds only the
 * word after "<<" as a here-document, and keeps the folder for the lines after
 * it. Without such a line there is none, as in "((x<<2))". What is searched
 * counts as text that is read once more, so many of these cannot take long.
 */
static void enter_document(reader *r)
{
    size_t n = strlen(r->here), at = r->pos, limit = r->len - r->pos;
    if (limit > r->out->inner_left)
        limit = r->out->inner_left;
    while (at < r->len && at - r->pos <= limit) {
        const unsigned char *line_end = memchr(r->s + at, '\n', r->len - at);
        size_t from = at, stop = line_end != NULL ? (size_t)(line_end - r->s) : r->len;
        while (r->here_tabs && from < stop && r->s[from] == '\t')
            from++;
        if (stop - from == n && memcmp(r->s + from, r->here, n) == 0)
            break;
        at = stop + 1;
    }
    r->here[0] = '\0';
    r->out->inner_left -= at - r->pos < limit ? at - r->pos : limit;
    r->out->too_many |= at < r->len && at - r->pos > limit;
    if (at >= r->len || at - r->pos > limit)
        return;
    r->here_end = at;
    free(r->here_folder);
    r->here_folder = copy_text(r->folder, strlen(r->folder));
    r->failed |= r->here_folder == NULL;
}

/* Puts r back into the folder it was in before the here-document that it has just left. */
static void leave_document(reader *r)
{
    free(r->folder);
    r->folder = r->here_folder;
    r->here_folder = NULL;
}

/*
 * Moves r past a redirection and the word after it, which is kept as the
 * command's input when it is one, or as the end of the here-document that
 * starts on the next line. For a shell a carriage return is part of that word.
 */
static void read_redirection(reader *r)
{
    size_t from = r->pos;
    while (r->pos < r->len && (r->s[r->pos] == '<' || r->s[r->pos] == '>'))
        r->pos++;
    unsigned char next = r->pos < r->len ? r->s[r->pos] : 0;
    int is_input = r->pos - from == 1 && r->s[from] == '<' && next != '&';
    int is_document = r->pos - from == 2 && memcmp(r->s + from, "<<", 2) == 0;
    r->pos += next == '&' || (next == '|' && r->s[from] == '>') || (next == '-' && is_document);
    while (r->pos < r->len && (r->s[r->pos] == ' ' || r->s[r->pos] == '\t'))
        r->pos++;
    if (r->pos >= r->len || ends_command(r))
        return;
    size_t before = r->pos;
    read_word(r);
    if (r->failed)
        return;
    r->words.count--;
    const char *s = (const char *)r->words.text.data + r->words.starts[r->words.count];
    if (is_input && r->pos > before)
        r->input = r->words.starts[r->words.count];
    if (is_document && !is_batch(r) && r->here[0] == '\0' && before >= r->here_end && strlen(s) < HERE_ROOM - 1) {
        snprintf(r->here, HERE_ROOM, "%s%s", s, r->pos < r->len && r->s[r->pos] == '\r' ? "\r" : "");
        r->here_tabs = next == '-';
    }
}

/* Returns the file that the command at hand reads by "<" or from a "cat" before "|", or NULL when there is none. */
static const char *input_file(const reader *r)
{
    return r->input != SIZE_MAX ? (const char *)r->words.text.data + r->input : r->piped;
}

/* Adds the command that starts at word i with a program that runs JavaScript. */
static void add_js(reader *r, size_t i, const char *program, size_t start, size_t end)
{
    int is_node = strncmp(program, "node", 4) == 0;
    const char *file = NULL;
    for (i++; i < r->words.count && file == NULL && strcmp(word(r, i), "-") != 0; i++) {
        const char *s = word(r, i), *equals = strchr(s, '=');
        size_t n = equals != NULL ? (size_t)(equals - s) : strlen(s);
        if (s[0] != '-') {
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
    } else if (!is_node && file != NULL && strcmp(file, "x") == 0) {
        add_command(r, COMMAND_OTHER, NULL, start, end, 0);
        read_rest(r, i - 1);
        return;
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
    int from_input = 0;
    for (i++; i < r->words.count && file == NULL && !from_input; i++) {
        const char *s = word(r, i);
        if (s[0] != '-') {
            file = s;
        } else if (s[1] != '-' && strchr(s, 'c') != NULL) {
            const char *text = word(r, i + 1);
            add_command(r, COMMAND_OTHER, NULL, start, end, 0);
            read_inner(r, (const unsigned char *)text, strlen(text));
            return;
        } else if (strcmp(s, "-o") == 0) {
            i++;
        } else {
            from_input = s[1] == '\0' || (s[1] != '-' && strchr(s, 's') != NULL);
        }
    }
    if (file == NULL)
        file = input_file(r);
    if (file != NULL && is_local(file))
        add_command(r, COMMAND_SHELL, file, start, end, 0);
    else
        add_command(r, COMMAND_OTHER, NULL, start, end, 0);
}

/* Moves *folder as "cd to" does. A folder outside or one that is too long leaves it where it is. */
static void change_folder(reader *r, char **folder, const char *to)
{
    size_t have = strlen(*folder), more = strlen(to);
    if (!is_local(to) || have + more + 2 > COMMANDS_MAX_FOLDER)
        return;
    char *joined = malloc(have + more + 2);
    if (joined == NULL) {
        r->failed = 1;
        return;
    }
    memcpy(joined, *folder, have);
    if (have > 0)
        joined[have++] = '/';
    memcpy(joined + have, to, more + 1);
    free(*folder);
    *folder = joined;
}

/* Puts the folder of r on stack, to come back to. */
static void keep_folder(reader *r, folder_stack *stack)
{
    if (stack->count < MAX_FOLDERS) {
        stack->kept[stack->count] = copy_text(r->folder, strlen(r->folder));
        r->failed |= stack->kept[stack->count] == NULL;
    }
    stack->count++;
}

/* Moves r back to the last folder on stack and takes it off. Without one, or without a copy of it, r stays where it is. */
static void restore_folder(reader *r, folder_stack *stack)
{
    if (stack->count == 0 || --stack->count >= MAX_FOLDERS || stack->kept[stack->count] == NULL)
        return;
    free(r->folder);
    r->folder = stack->kept[stack->count];
    stack->kept[stack->count] = NULL;
}

/* Moves r to another folder when program is one that does, such as cd, whose first argument is to. */
static void move_folder(reader *r, const char *program, const char *to)
{
    int is_push = strcmp(program, "pushd") == 0;
    if (is_push)
        keep_folder(r, &r->pushed);
    if (strcmp(program, "popd") == 0)
        restore_folder(r, &r->pushed);
    if ((is_push || strcmp(program, "cd") == 0 || strcmp(program, "chdir") == 0) && !r->failed)
        change_folder(r, &r->folder, to);
}

/* Frees the folders on stack and leaves it empty. */
static void clear_folders(folder_stack *stack)
{
    for (size_t i = 0; i < MAX_FOLDERS; i++)
        free(stack->kept[i]);
    *stack = (folder_stack){0};
}

/*
 * Adds the command that starts at word i with npm, pnpm or yarn: the script it
 * runs, if it runs one, in the folder that a flag such as --prefix names. A
 * script of a workspace is COMMAND_FAR_SCRIPT. npm takes flags up to "--",
 * the others only before the name of the script. "yarn x" can also run a
 * program called x, so that command stays in the text, and x is a guess when
 * some version of yarn or pnpm may have a command of that name. What "npm exec" and
 * "yarn node" run is sorted as a command of its own.
 */
static void add_package_command(reader *r, size_t i, const char *program, size_t start, size_t end)
{
    const char *found[2] = {"", ""}, *to = NULL, *script = "";
    size_t count = 0, rest = r->words.count;
    int is_npm = strcmp(program, "npm") == 0, is_pnpm = strcmp(program, "pnpm") == 0;
    int is_far = 0, is_near = 0, after_flag = 0, is_guess = 0;
    for (i++; i < r->words.count && strcmp(word(r, i), "--") != 0; i++) {
        const char *s = word(r, i), *equals = strchr(s, '=');
        size_t n = equals != NULL ? (size_t)(equals - s) : strlen(s);
        int is_script = is_one_of(s, n, run_words) || is_one_of(s, n, short_scripts) || is_one_of(s, n, test_words);
        if (s[0] != '-') {
            if (count == 0 && (is_one_of(s, n, is_npm ? npm_start_words : start_words)
                               || (!is_npm && is_one_of(s, n, js_programs)))) {
                rest = i;
                break;
            }
            if (count < 2 && (count > 0 || !is_npm || !after_flag || is_script))
                found[count++] = s;
            after_flag = 0;
            if (!is_npm && (count == 2 || !is_one_of(found[0], strlen(found[0]), run_words)))
                break;
            continue;
        }
        after_flag = equals == NULL;
        if (is_one_of(s, n, folder_flags)) {
            to = equals != NULL ? equals + 1 : word(r, ++i);
            after_flag = 0;
        } else if (is_one_of(s, n, is_npm ? npm_far_flags : pnpm_far_flags) && (is_npm || is_pnpm)) {
            is_far = 1;
            i += equals == NULL;
            after_flag = 0;
        } else if (equals == NULL && is_one_of(s, n, package_value_flags)) {
            i++;
            after_flag = 0;
        } else if (is_npm && is_one_of(s, n, npm_all_flags)) {
            is_far |= equals == NULL || strcmp(equals, "=false") != 0;
        } else if (n == 24 && memcmp(s, "--include-workspace-root", n) == 0) {
            is_near = 1;
        }
    }
    const char *s = found[0];
    if (is_one_of(s, strlen(s), run_words)) {
        script = found[1];
    } else if (is_one_of(s, strlen(s), short_scripts)) {
        script = s;
    } else if (is_one_of(s, strlen(s), test_words)) {
        script = "test";
    } else if (!is_npm && !is_one_of(s, strlen(s), is_pnpm ? pnpm_words : yarn_words)) {
        script = s;
        r->holds = 1;
        is_guess = is_one_of(s, strlen(s), own_words) && !is_one_of(s, strlen(s), never_own_words);
    }
    if (rest < r->words.count || *script == '\0') {
        add_command(r, COMMAND_OTHER, NULL, start, end, 0);
        read_rest(r, rest);
        return;
    }
    is_far |= to != NULL && *to != '\0' && !is_local(to);
    char *folder = copy_text(r->folder, strlen(r->folder));
    r->failed |= folder == NULL;
    if (to != NULL && !r->failed)
        change_folder(r, &folder, to);
    if (!r->failed)
        push_command(r, is_far && !is_near ? COMMAND_FAR_SCRIPT : COMMAND_SCRIPT, script, folder,
                     (command){.start = start, .end = end, .guess = is_guess});
    free(folder);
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
            add_command(r, COMMAND_OTHER, NULL, start, end, 0);
            read_rest(r, i + 1);
            return;
        }
        if (is_power_flag(s, "executionpolicy", 2) || is_power_flag(s, "ep", 2) || is_power_flag(s, "windowstyle", 1)
            || is_power_flag(s, "version", 1))
            i++;
    }
    const char *file = word(r, i);
    if (is_local(file) && (is_file || ends_in(file, ".ps1"))) {
        add_command(r, COMMAND_SHELL, file, start, end, 0);
    } else {
        add_command(r, COMMAND_OTHER, NULL, start, end, 0);
        if (!is_file)
            read_rest(r, i);
    }
}

/*
 * Adds the command that starts at word i with a program for another language:
 * its file, or the program itself when the command gives it code or a module.
 */
static void add_unread(reader *r, size_t i, const char *program, size_t start, size_t end)
{
    const char *file = NULL;
    for (i++; i < r->words.count && file == NULL; i++) {
        const char *s = word(r, i);
        if (strcmp(s, "-c") == 0 || strcmp(s, "-m") == 0 || strcmp(s, "-e") == 0 || strcmp(s, "-r") == 0)
            file = program;
        else if (s[0] != '-')
            file = s;
    }
    if (file == NULL)
        file = input_file(r);
    if (file != NULL && is_local(file))
        add_command(r, COMMAND_UNREAD, file, start, end, 0);
    else
        add_command(r, COMMAND_OTHER, NULL, start, end, 0);
}

/* Sorts the command whose words are in r and that stands at start to end of the text, and adds it to the list. */
static void finish_command(reader *r, size_t start, size_t end)
{
    int is_quoted;
    size_t i = first_word(r, &is_quoted);
    const char *s = word(r, i);
    char program[NAME_ROOM], *piped = NULL;
    program_name(s, program);
    size_t n = strlen(program);
    if (is_one_of(program, n, print_programs) && i + 2 == r->words.count && is_local(word(r, i + 1)) && r->pos + 1 < r->len
        && r->s[r->pos] == '|' && r->s[r->pos + 1] != '|') {
        piped = copy_text(word(r, i + 1), strlen(word(r, i + 1)));
        r->failed |= piped == NULL;
    }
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
        add_unread(r, i, program, start, end);
    } else if (is_one_of(program, n, build_programs) && strpbrk(s, "/\\") == NULL) {
        add_command(r, COMMAND_UNREAD, program, start, end, 0);
    } else if (is_local(s) && (ends_in(s, ".js") || ends_in(s, ".cjs") || ends_in(s, ".mjs"))) {
        add_command(r, COMMAND_JS, s, start, end, 0);
    } else if (is_local(s) && (ends_in(s, ".sh") || ends_in(s, ".bash") || ends_in(s, ".bat") || ends_in(s, ".cmd")
                               || ends_in(s, ".ps1"))) {
        add_command(r, COMMAND_SHELL, s, start, end, 0);
    } else if (is_local(s) && strpbrk(s, "/\\") != NULL) {
        add_command(r, COMMAND_FILE, s, start, end, 0);
    } else if (is_local(s) && (ends_in(s, ".exe") || ends_in(s, ".msi"))) {
        add_command(r, COMMAND_UNREAD, s, start, end, 0);
    } else {
        add_command(r, COMMAND_OTHER, NULL, start, end, 0);
        if (r->kind == TEXT_BATCH && (strcmp(program, "rem") == 0 || *s == ':'))
            r->rem_end = find_limit(r);
        if (start < r->hash_start || start >= r->hash_end)
            move_folder(r, program, word(r, i + (strcmp(word(r, i + 1), "/d") == 0 ? 2 : 1)));
    }
    free(r->piped);
    r->piped = piped;
}

/* Puts r into folder, with none to come back to. */
static void enter_folder(reader *r, const char *folder)
{
    clear_folders(&r->groups);
    clear_folders(&r->pushed);
    free(r->folder);
    r->folder = copy_text(folder, strlen(folder));
    r->failed |= r->folder == NULL;
}

/*
 * Moves r past the byte that ends a command: "(" and ")" keep and restore the
 * folder, except where cmd.exe reads or in a here-document, a new line starts
 * in folder again where every line is a script, and a here-document can start
 * there.
 */
static void pass_end(reader *r, const char *folder)
{
    int is_plain = is_batch(r) || r->pos < r->here_end;
    unsigned char c = r->s[r->pos++];
    if (c == '(' && !is_plain) {
        keep_folder(r, &r->groups);
    } else if (c == ')' && !is_plain) {
        restore_folder(r, &r->groups);
    } else if (c == '\n') {
        if (r->by_line)
            enter_folder(r, folder);
        if (r->here[0] != '\0')
            enter_document(r);
    }
}

/*
 * Returns 1 when the "#" at the position of r, where a word starts, begins a
 * comment, otherwise 0. In the scripts of a package.json it is none when "&"
 * or "|" follows on its line, because cmd.exe runs what comes after those. Up
 * to r->hash_end it is then read as cmd.exe does, so that no quote in it goes on
 * into the lines after it, and for those lines, which sh runs, no cd counts.
 */
static int starts_comment(reader *r)
{
    int is_run = 0;
    if (r->s[r->pos] != '#' || is_batch(r))
        return 0;
    if (r->kind == TEXT_SHELL)
        return 1;
    size_t end = r->pos;
    for (; end < r->len && r->s[end] != '\n'; end++)
        is_run |= r->s[end] == '&' || r->s[end] == '|';
    if (is_run) {
        r->hash_start = r->pos;
        r->hash_end = end;
    }
    return !is_run;
}

/* Reads every command of the text of r, which starts in folder, as sort_commands() describes, and frees what r holds. */
static void read_commands(reader *r, const char *folder)
{
    enter_folder(r, folder);
    while (r->pos < r->len && !r->failed) {
        if (r->here_folder != NULL && r->pos >= r->here_end)
            leave_document(r);
        size_t start = r->pos, end = r->pos;
        int is_comment = 0;
        r->words.text.len = r->words.count = 0;
        r->input = SIZE_MAX;
        r->holds = 0;
        while (r->pos < r->len && !r->failed && !ends_command(r)) {
            unsigned char c = r->s[r->pos];
            size_t joined = join_length(r, 0);
            if (c == ' ' || c == '\t' || c == '\r' || joined > 0) {
                r->pos += joined > 0 ? joined : 1;
                continue;
            }
            if (starts_comment(r)) {
                is_comment = 1;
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
        if (r->words.count > 0 && !r->failed) {
            finish_command(r, start, end);
            r->apart = 0;
        }
        r->apart |= is_comment;
        if (r->pos < r->len && !r->failed)
            pass_end(r, folder);
    }
    clear_folders(&r->groups);
    clear_folders(&r->pushed);
    free(r->folder);
    free(r->here_folder);
    free(r->piped);
    free(r->words.starts);
    free(r->words.text.data);
}

int sort_commands(const unsigned char *text, const text_part *parts, size_t count, const char *folder, command_list *out)
{
    size_t start = 0;
    int apart = 0, failed = 0;
    out->inner_left = COMMANDS_MIN_INNER + (count > 0 ? parts[count - 1].end : 0) * COMMANDS_MAX_INNER;
    for (size_t i = 0; i < count && !failed; i++) {
        reader first = {.s = text, .pos = start, .len = parts[i].end, .kind = parts[i].kind, .apart = apart, .out = out};
        first.by_line = first.kind == TEXT_LINES;
        reader second = first;
        read_commands(&first, folder);
        second.kind = TEXT_BATCH;
        second.is_guess = 1;
        if (first.kind != TEXT_SHELL && first.kind != TEXT_BATCH && !first.failed)
            read_commands(&second, folder);
        failed = first.failed || second.failed;
        apart = first.apart;
        start = parts[i].end;
    }
    return failed ? -1 : 0;
}

/* Returns 1 when c only starts something that is followed and judged by itself, otherwise 0. */
static int is_followed(const command *c)
{
    return !c->holds
           && (c->kind == COMMAND_JS || c->kind == COMMAND_SHELL || c->kind == COMMAND_SCRIPT || c->kind == COMMAND_FAR_SCRIPT);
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
