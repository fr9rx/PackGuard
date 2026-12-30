#include "jsloads.h"

#include "jslex.h"
#include "jsparse.h"
#include "outbuf.h"
#include "platform.h"

#include <stdlib.h>
#include <string.h>

#define MAX_NESTING 32
#define PROBE_MOST  ((size_t)8 << 20)

/* A name that code puts together: its text so far, if it starts at the folder of the file, and if "$x" may stand for unknown parts. */
typedef struct {
    out_buffer text;
    int from_file;
    int is_loose;
} built_name;

/* The code at hand and its tree. */
typedef struct {
    const unsigned char *code;
    const js_node *nodes;
} parsed_code;

/* Appends the code point code to b as UTF-8. */
static void push_code(out_buffer *b, uint32_t code)
{
    if (code < 0x80) {
        push_byte(b, (unsigned char)code);
    } else if (code < 0x800) {
        push_byte(b, (unsigned char)(0xC0 | code >> 6));
        push_byte(b, (unsigned char)(0x80 | (code & 0x3F)));
    } else {
        if (code < 0x10000) {
            push_byte(b, (unsigned char)(0xE0 | code >> 12));
        } else {
            push_byte(b, (unsigned char)(0xF0 | (code >> 18 & 0x07)));
            push_byte(b, (unsigned char)(0x80 | (code >> 12 & 0x3F)));
        }
        push_byte(b, (unsigned char)(0x80 | (code >> 6 & 0x3F)));
        push_byte(b, (unsigned char)(0x80 | (code & 0x3F)));
    }
}

/* Appends the text of a string or a piece of a template, n bytes at s without its quotes, to b with escapes decoded. */
static void push_literal(out_buffer *b, const unsigned char *s, size_t n)
{
    for (size_t i = 0; i < n;) {
        if (s[i] != '\\') {
            push_byte(b, s[i++]);
            continue;
        }
        uint32_t code;
        i += js_read_char(s + i, n - i, &code);
        if (code != UINT32_MAX)
            push_code(b, code);
    }
}

/* Returns 1 when node is a plain name and that name is one of the words of list, which ends with NULL, otherwise 0. */
static int is_named(const parsed_code *p, const js_node *node, const char *const *list)
{
    size_t n = node->end - node->start;
    if (node->type != JS_IDENTIFIER)
        return 0;
    for (; *list != NULL; list++)
        if (strlen(*list) == n && memcmp(p->code + node->start, *list, n) == 0)
            return 1;
    return 0;
}

/* Returns the name a call to callee goes by: the property of a member expression such as a.b, otherwise callee itself. */
static const js_node *called_name(const parsed_code *p, const js_node *callee)
{
    if (callee->type == JS_MEMBER_EXPRESSION && !(callee->flags & JS_COMPUTED))
        return &p->nodes[callee->last];
    return callee;
}

/* Returns 1 when node is new URL(x, import.meta.url), a name counted from the file itself, otherwise 0. */
static int is_own_url(const parsed_code *p, const js_node *node)
{
    static const char *const url_words[] = {"URL", NULL};
    static const char base[] = "import.meta.url";
    if (node->type != JS_NEW_EXPRESSION || node->first == 0 || !is_named(p, &p->nodes[node->first], url_words))
        return 0;
    uint32_t path = p->nodes[node->first].next, own = path != 0 ? p->nodes[path].next : 0;
    return own != 0 && p->nodes[own].end - p->nodes[own].start == sizeof base - 1
           && memcmp(p->code + p->nodes[own].start, base, sizeof base - 1) == 0;
}

/* Stands "$x" for a part of name that only running the code would show. Returns 1, or 0 when name has to be known in full. */
static int push_unknown(built_name *name)
{
    if (name->is_loose)
        push_text(&name->text, (const unsigned char *)"$x", 2);
    return name->is_loose;
}

/*
 * Appends the text that the expression node stands for to name, as far as it
 * is made of strings, __dirname, "+", templates, path.join(), path.resolve(),
 * require.resolve(), fileURLToPath() and new URL() with import.meta.url.
 * Returns 1 when it is, otherwise 0, unless name is loose.
 */
static int build_name(const parsed_code *p, const js_node *node, built_name *name, int depth)
{
    static const char *const folder_words[] = {"__dirname", NULL};
    static const char *const join_words[] = {"join", "resolve", "fileURLToPath", NULL};
    if (depth > MAX_NESTING)
        return push_unknown(name);
    if (node->type == JS_LITERAL && node->op == JS_LIT_STRING && node->end - node->start >= 2) {
        push_literal(&name->text, p->code + node->start + 1, node->end - node->start - 2);
        return 1;
    }
    if (is_named(p, node, folder_words)) {
        name->from_file = 1;
        push_byte(&name->text, '.');
        return 1;
    }
    if (node->type == JS_TEMPLATE_ELEMENT) {
        push_literal(&name->text, p->code + node->start, node->end - node->start);
        return 1;
    }
    if (is_own_url(p, node)) {
        name->from_file = 1;
        push_byte(&name->text, '.');
        push_byte(&name->text, '/');
        return build_name(p, &p->nodes[p->nodes[node->first].next], name, depth + 1);
    }
    int is_sum = node->type == JS_TEMPLATE_LITERAL || (node->type == JS_BINARY_EXPRESSION && node->op == P_ADD);
    int is_join = node->type == JS_CALL_EXPRESSION && node->first != 0
                  && is_named(p, called_name(p, &p->nodes[node->first]), join_words);
    if (!is_sum && !is_join)
        return push_unknown(name);
    uint32_t part = is_join ? p->nodes[node->first].next : node->first;
    for (int first = 1; part != 0; part = p->nodes[part].next, first = 0) {
        if (is_join && !first)
            push_byte(&name->text, '/');
        if (!build_name(p, &p->nodes[part], name, depth + 1))
            return 0;
    }
    return 1;
}

/*
 * Appends the file that the expression at index source names to out. With
 * is_module set only a name that starts with "." or __dirname is a file of
 * the package; otherwise any name is, counted from where the program runs
 * unless it starts with __dirname. Returns 0 on success, -1 when memory runs
 * out.
 */
static int add_load(const parsed_code *p, uint32_t source, int is_module, load_list *out)
{
    built_name name = {0};
    size_t len = 0;
    if (source == 0 || !build_name(p, &p->nodes[source], &name, 0)) {
        int failed = name.text.failed;
        free(name.text.data);
        return failed ? -1 : 0;
    }
    push_byte(&name.text, '\0');
    char *path = (char *)take_bytes(&name.text, &len);
    if (path == NULL)
        return -1;
    if (*path == '\0' || strlen(path) + 1 != len || (is_module && *path != '.')) {
        free(path);
        return 0;
    }
    if (out->count == LOADS_MAX_COUNT) {
        out->too_many = 1;
        free(path);
        return 0;
    }
    if (out->count == out->cap) {
        size_t cap = out->cap ? out->cap * 2 : 16;
        js_load *more = realloc(out->items, cap * sizeof *more);
        if (more == NULL) {
            free(path);
            return -1;
        }
        out->items = more;
        out->cap = cap;
    }
    out->items[out->count++] = (js_load){path, !is_module && !name.from_file};
    return 0;
}

/* Returns the index of the last string among the children of node, which is the source of an import or export. */
static uint32_t source_of(const parsed_code *p, const js_node *node)
{
    uint32_t source = 0;
    for (uint32_t child = node->first; child != 0; child = p->nodes[child].next)
        if (p->nodes[child].type == JS_LITERAL)
            source = child;
    return source;
}

/* Does what find_loads() promises, without waiting for other large files. */
static int list_loads(const unsigned char *code, size_t len, load_list *out)
{
    static const char *const module_words[] = {"require", NULL};
    static const char *const program_words[] = {"fork", "Worker", NULL};
    js_tree tree;
    if (js_parse(code, len, &tree) != 0)
        return -1;
    parsed_code p = {code, tree.nodes};
    int rc = 0;
    for (uint32_t i = 1; i < tree.count && rc == 0; i++) {
        const js_node *node = &tree.nodes[i];
        if (node->type == JS_IMPORT_EXPRESSION) {
            rc = add_load(&p, node->first, 1, out);
        } else if (node->type == JS_IMPORT_DECLARATION
                   || ((node->type == JS_EXPORT_NAMED_DECLARATION || node->type == JS_EXPORT_ALL_DECLARATION)
                       && (node->flags & JS_HAS_SOURCE))) {
            rc = add_load(&p, source_of(&p, node), 1, out);
        } else if ((node->type == JS_CALL_EXPRESSION || node->type == JS_NEW_EXPRESSION) && node->first != 0) {
            const js_node *callee = &tree.nodes[node->first];
            const js_node *name = called_name(&p, callee);
            if (is_named(&p, name, module_words))
                rc = add_load(&p, callee->next, 1, out);
            else if (is_named(&p, name, program_words))
                rc = add_load(&p, callee->next, 0, out);
        }
    }
    js_tree_free(&tree);
    return rc;
}

int find_loads(const unsigned char *code, size_t len, load_list *out)
{
    if (len > BIG_WORK_BYTES)
        big_work_begin();
    int rc = list_loads(code, len, out);
    if (len > BIG_WORK_BYTES)
        big_work_end();
    return rc;
}

/*
 * Shows sink every word in the text of the string or template piece node, with
 * word as room for one. Returns 1 when the text holds more than one word,
 * otherwise 0.
 */
static int show_words(const parsed_code *p, const js_node *node, out_buffer *word, mention_sink sink, void *context)
{
    static const char ends[] = "\"'`,;|&<>()[]{}=";
    size_t cut = node->type == JS_LITERAL ? 1 : 0, at = node->start + cut, end = node->end - cut;
    int is_split = 0;
    word->len = 0;
    for (; at <= end && !word->failed;) {
        uint32_t code = ' ';
        size_t n = 1;
        if (at < end && p->code[at] == '\\')
            n = js_read_char(p->code + at, end - at, &code);
        else if (at < end)
            code = p->code[at];
        at += n;
        if (code == UINT32_MAX)
            continue;
        if (code > ' ' && (code >= 0x80 || strchr(ends, (int)code) == NULL)) {
            if (n > 1)
                push_code(word, code);
            else
                push_byte(word, (unsigned char)code);
            continue;
        }
        if (word->len > 0 && word->len <= MENTION_MOST) {
            push_byte(word, '\0');
            if (!word->failed)
                sink(context, (const char *)word->data, 0, 0);
        }
        word->len = 0;
        is_split |= at <= end;
    }
    return is_split;
}

/* Shows sink the whole text that the expression node stands for, when build_name() can tell all of it. Returns 0, or -1 without memory. */
static int show_name(const parsed_code *p, const js_node *node, mention_sink sink, void *context)
{
    built_name name = {0};
    int is_known = build_name(p, node, &name, 0) && name.text.len > 0 && name.text.len <= MENTION_MOST;
    push_byte(&name.text, '\0');
    int failed = name.text.failed;
    if (is_known && !failed)
        sink(context, (const char *)name.text.data, 0, name.from_file);
    free(name.text.data);
    return failed ? -1 : 0;
}

/* Appends the expression node, one argument of a program, to a command, in quotes when it holds more than one word. */
static void push_argument(const parsed_code *p, const js_node *node, built_name *command)
{
    built_name one = {.is_loose = 1};
    build_name(p, node, &one, 0);
    const unsigned char *s = one.text.data;
    size_t n = one.text.len;
    int is_quoted = n > 0 && memchr(s, ' ', n) != NULL && memchr(s, '"', n) == NULL;
    command->from_file |= one.from_file;
    if (command->text.len > 0)
        push_byte(&command->text, ' ');
    if (is_quoted)
        push_byte(&command->text, '"');
    push_text(&command->text, s, n);
    if (is_quoted)
        push_byte(&command->text, '"');
    command->text.failed |= one.text.failed;
    free(one.text.data);
}

/* Shows sink the command that a function runs when it gets the program at node program and the arguments behind node first. */
static int show_command(const parsed_code *p, uint32_t program, uint32_t first, mention_sink sink, void *context)
{
    static const char *const own_words[] = {"execPath", NULL};
    built_name command = {.is_loose = 1};
    if (is_named(p, called_name(p, &p->nodes[program]), own_words))
        push_text(&command.text, (const unsigned char *)"node", 4);
    else if (p->nodes[program].type != JS_ARRAY_EXPRESSION)
        build_name(p, &p->nodes[program], &command, 0);
    uint32_t list = p->nodes[program].type == JS_ARRAY_EXPRESSION ? program : p->nodes[first].next;
    if (list != 0 && p->nodes[list].type == JS_ARRAY_EXPRESSION)
        for (uint32_t c = p->nodes[list].first; c != 0; c = p->nodes[c].next)
            push_argument(p, &p->nodes[c], &command);
    push_byte(&command.text, '\0');
    int failed = command.text.failed;
    if (!failed && command.text.len > 1)
        sink(context, (const char *)command.text.data, 1, command.from_file);
    free(command.text.data);
    return failed ? -1 : 0;
}

/* Shows sink what a function runs that gets the arguments from node first on. For a ? b : c in front that is a command with b and one with c. */
static int show_commands(const parsed_code *p, uint32_t first, mention_sink sink, void *context)
{
    if (first == 0)
        return 0;
    if (p->nodes[first].type != JS_CONDITIONAL_EXPRESSION)
        return show_command(p, first, first, sink, context);
    int rc = 0;
    for (uint32_t c = p->nodes[p->nodes[first].first].next; c != 0 && rc == 0; c = p->nodes[c].next)
        rc = show_command(p, c, first, sink, context);
    return rc;
}

/* Does what find_mentions() promises, without waiting for other large files. */
static int show_mentions(const unsigned char *code, size_t len, mention_sink sink, void *context)
{
    static const char *const run_words[] = {"exec", "execSync", "spawn", "spawnSync", "execFile", "execFileSync", "execa",
                                            "execaSync", "execaCommand", "execaCommandSync", "execPromise", "execAsync", NULL};
    js_tree tree;
    out_buffer word = {0};
    int rc = 0;
    if (js_parse(code, len, &tree) != 0)
        return -1;
    parsed_code p = {code, tree.nodes};
    for (uint32_t i = 1; i < tree.count && rc == 0; i++) {
        const js_node *node = &tree.nodes[i];
        int is_text = node->type == JS_TEMPLATE_ELEMENT
                      || (node->type == JS_LITERAL && node->op == JS_LIT_STRING && node->end - node->start > 2);
        int is_built = node->type == JS_TEMPLATE_LITERAL || (node->type == JS_BINARY_EXPRESSION && node->op == P_ADD);
        if (is_text)
            is_built = show_words(&p, node, &word, sink, context) && node->type == JS_LITERAL;
        if (node->type == JS_CALL_EXPRESSION && node->first != 0) {
            is_built = 1;
            if (is_named(&p, called_name(&p, &tree.nodes[node->first]), run_words))
                rc = show_commands(&p, tree.nodes[node->first].next, sink, context);
        }
        if (word.failed || (rc == 0 && is_built && show_name(&p, node, sink, context) != 0))
            rc = -1;
    }
    free(word.data);
    js_tree_free(&tree);
    return rc;
}

int find_mentions(const unsigned char *code, size_t len, mention_sink sink, void *context)
{
    if (len > BIG_WORK_BYTES)
        big_work_begin();
    int rc = show_mentions(code, len, sink, context);
    if (len > BIG_WORK_BYTES)
        big_work_end();
    return rc;
}

int is_javascript(const unsigned char *code, size_t len)
{
    js_tree tree;
    size_t most = len < PROBE_MOST ? len : PROBE_MOST, errors = 0;
    if (len > 0 && (code[0] == 0x7f || (code[0] < ' ' && (code[0] < '\t' || code[0] > '\r'))))
        return 0;
    if (len > BIG_WORK_BYTES)
        big_work_begin();
    int rc = js_parse(code, most, &tree);
    if (rc == 0) {
        for (uint32_t i = 1; i < tree.count && !tree.is_too_deep; i++)
            errors += tree.nodes[i].type == JS_ERROR && (most == len || tree.nodes[i].end < most);
        js_tree_free(&tree);
    }
    if (len > BIG_WORK_BYTES)
        big_work_end();
    return rc != 0 ? -1 : errors == 0;
}

void free_loads(load_list *list)
{
    for (size_t i = 0; i < list->count; i++)
        free(list->items[i].path);
    free(list->items);
    *list = (load_list){0};
}
