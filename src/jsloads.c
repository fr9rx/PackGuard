#include "jsloads.h"

#include "jslex.h"
#include "jsparse.h"
#include "outbuf.h"
#include "platform.h"

#include <stdlib.h>
#include <string.h>

#define MAX_NESTING 32

/* A name that code puts together: its text so far, and whether it starts at the folder of the file. */
typedef struct {
    out_buffer text;
    int from_file;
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

/*
 * Appends the text that the expression node stands for to name, as far as it
 * is made of strings, __dirname, "+", templates, path.join(), path.resolve(),
 * require.resolve(), fileURLToPath() and new URL() with import.meta.url.
 * Returns 1 when it is, otherwise 0.
 */
static int build_name(const parsed_code *p, const js_node *node, built_name *name, int depth)
{
    static const char *const folder_words[] = {"__dirname", NULL};
    static const char *const join_words[] = {"join", "resolve", "fileURLToPath", NULL};
    if (depth > MAX_NESTING)
        return 0;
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
        return 0;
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

void free_loads(load_list *list)
{
    for (size_t i = 0; i < list->count; i++)
        free(list->items[i].path);
    free(list->items);
    *list = (load_list){0};
}
