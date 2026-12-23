#include "clean_pass.h"

#include "jslex.h"

#include <string.h>

#define RANDOM_KEY_LENGTH 6u
#define COUNT_OF(list) (sizeof (list) / sizeof (list)[0])

/* Returns 1 when word is one of count words in list, otherwise 0. */
static int is_one_of(const char *const *list, size_t count, const char *word)
{
    for (size_t i = 0; i < count; i++)
        if (strcmp(list[i], word) == 0)
            return 1;
    return 0;
}

/* Returns 1 when identifier n is written as one of count words in list, otherwise 0. */
static int is_named_one_of(const clean_pass *c, uint32_t n, const char *const *list, size_t count)
{
    for (size_t i = 0; i < count; i++)
        if (js_name_is(&c->names, n, list[i]))
            return 1;
    return 0;
}

int clean_is_inert(clean_pass *c, uint32_t n)
{
    const js_names *names = &c->names;
    if (!clean_spend(c, names->rank[n] - names->low[n] + 1))
        return 0;
    for (uint32_t i = names->rank[n] + 1; i > names->low[n];) {
        uint32_t m = names->order[--i];
        switch (c->nodes[m].type) {
        case JS_FUNCTION_EXPRESSION: case JS_FUNCTION_DECLARATION: case JS_ARROW_FUNCTION_EXPRESSION:
            i = names->low[m];
            break;
        case JS_CALL_EXPRESSION: case JS_NEW_EXPRESSION: case JS_ASSIGNMENT_EXPRESSION: case JS_UPDATE_EXPRESSION:
        case JS_YIELD_EXPRESSION: case JS_AWAIT_EXPRESSION: case JS_TAGGED_TEMPLATE_EXPRESSION: case JS_IMPORT_EXPRESSION:
        case JS_CLASS_EXPRESSION: case JS_CLASS_DECLARATION: case JS_SPREAD_ELEMENT:
            return 0;
        case JS_UNARY_EXPRESSION:
            if (c->nodes[m].op == W_DELETE)
                return 0;
            break;
        default:
            break;
        }
    }
    return 1;
}

/* Returns 1 when expression n always gives a text that starts with the plain ASCII characters of start, otherwise 0. */
static int text_starts_with(clean_pass *c, uint32_t n, const char *start)
{
    size_t len;
    uint32_t v = clean_value(c, n);
    const uint16_t *units = v != 0 && const_is_text(&c->pool, v) ? const_text(&c->pool, v, &len) : NULL;
    if (units == NULL || len < strlen(start))
        return 0;
    for (size_t i = 0; start[i] != '\0'; i++)
        if (units[i] != (unsigned char)start[i])
            return 0;
    return 1;
}

/* Returns the entry of a lookup object that member expression n reads when it is an operator, call, text or number, or 0. */
static uint32_t known_entry(clean_pass *c, uint32_t n)
{
    if (c->nodes[n].type != JS_MEMBER_EXPRESSION || c->nodes[c->nodes[n].first].type != JS_IDENTIFIER)
        return 0;
    uint32_t e = clean_find_entry(c, n);
    return e != 0 && c->entries[e].kind != ENTRY_UNKNOWN ? e : 0;
}

/*
 * Returns 1 when identifier n means something that the tool's own code
 * whole may use: what it declares itself, the parts of table t and other
 * names for its decoders, binding self, constants, lookup objects, and the
 * few globals its decoders need. Otherwise returns 0.
 */
static int is_own_name(clean_pass *c, uint32_t n, uint32_t whole, uint32_t t, uint32_t self)
{
    static const char *const helpers[] = {"String", "Math", "RegExp", "Boolean", "Number", "parseInt", "decodeURIComponent",
                                          "undefined", "arguments"};
    static const char *const surroundings[] = {"window", "global", "globalThis", "self"};
    const js_names *names = &c->names;
    uint32_t b = names->binding[n];
    uint32_t p = names->parent[n];
    call_target target;
    if (b == 0) {
        if (names->use[n] == USE_WRITE)
            return 0;
        if ((c->nodes[p].type == JS_UNARY_EXPRESSION && c->nodes[p].op == W_TYPEOF)
            || is_named_one_of(c, n, helpers, COUNT_OF(helpers)))
            return 1;
        if (is_named_one_of(c, n, surroundings, COUNT_OF(surroundings)))
            return c->nodes[p].type != JS_MEMBER_EXPRESSION;
        return js_name_is(names, n, "Function") && c->nodes[p].type == JS_CALL_EXPRESSION && c->nodes[p].first == n
               && c->nodes[n].next == c->nodes[p].last && text_starts_with(c, c->nodes[n].next, "return (function() ");
    }
    if (b == self || js_is_inside(names, names->bindings[b].node, whole)
        || (t != 0 && (b == c->tables[t].binding || b == c->tables[t].turned)))
        return 1;
    if (names->use[n] == USE_WRITE)
        return 0;
    if (clean_call_target(c, b, &target) && (t == 0 || c->decoders[target.decoder].table == t))
        return 1;
    return (c->nodes[p].first == n && known_entry(c, p) != 0) || clean_value(c, n) != 0;
}

/* Returns 1 when all arguments of call n are names or the text the self-defending code builds a pattern from, otherwise 0. */
static int has_guard_arguments(clean_pass *c, uint32_t n)
{
    for (uint32_t a = c->nodes[c->nodes[n].first].next; a != 0; a = c->nodes[a].next)
        if (c->nodes[a].type != JS_IDENTIFIER && !text_starts_with(c, a, "return /\" + this + \"/"))
            return 0;
    return 1;
}

/*
 * Returns 1 when member expression m reads a property that the tool's own
 * code around table t uses, or with t 0 its self-defending code: a known
 * name, a random one of six letters, an element whose place is worked out,
 * or whatever the decoder self keeps in itself. Moving elements of the
 * table is only allowed as a turn of it.
 */
static int is_own_key(clean_pass *c, uint32_t m, uint32_t t, uint32_t self)
{
    static const char *const keys[] = {
        "charAt", "charCodeAt", "fromCharCode", "indexOf", "slice", "replace", "split", "join", "toString", "test", "length",
        "prototype", "round", "random", "apply", "data", "key", "value", "cookie", "initialized", "once", "rc4", "atob",
        "base64DecodeUnicode", "setCookie", "getCookie", "removeCookie", "updateCookie", "expires", "counter",
    };
    static const char *const guard_keys[] = {"search", "compile"};
    char key[KEY_BYTES];
    uint32_t call = c->names.parent[m];
    int is_called = c->nodes[call].type == JS_CALL_EXPRESSION && c->nodes[call].first == m;
    if (known_entry(c, m) != 0)
        return 1;
    if (!clean_key(c, m, key))
        return !is_called;
    if (strcmp(key, "push") == 0)
        return is_called && (clean_is_turn(c, call) || !clean_is_table(c, c->nodes[m].first, t));
    if (strcmp(key, "shift") == 0)
        return is_called && clean_is_turn(c, c->names.parent[call]);
    if (strcmp(key, "constructor") == 0 || strcmp(key, "__proto__") == 0)
        return t == 0 && key[0] == 'c' && is_called && has_guard_arguments(c, call);
    if (t != 0 && self != 0 && c->names.binding[c->nodes[m].first] == self)
        return 1;
    size_t letters = strspn(key, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ");
    return (letters == RANDOM_KEY_LENGTH && key[letters] == '\0') || strspn(key, "0123456789") == strlen(key)
           || is_one_of(keys, COUNT_OF(keys), key) || (t == 0 && is_one_of(guard_keys, COUNT_OF(guard_keys), key));
}

/* Returns 1 when member expression m, which is assigned, belongs to something of the tool's own but its table t, otherwise 0. */
static int may_change(clean_pass *c, uint32_t m, uint32_t t)
{
    uint32_t root = m;
    while (c->nodes[root].type == JS_MEMBER_EXPRESSION) {
        if (clean_is_table(c, root, t) || !clean_spend(c, 1))
            return 0;
        root = c->nodes[root].first;
    }
    if (c->nodes[root].type == JS_IDENTIFIER)
        return c->names.binding[root] != 0 && !clean_is_table(c, root, t);
    return c->nodes[root].type == JS_THIS_EXPRESSION;
}

int clean_is_own_code(clean_pass *c, uint32_t n, uint32_t t, uint32_t self)
{
    const js_names *names = &c->names;
    if (n == 0 || !clean_spend(c, names->rank[n] - names->low[n] + 1))
        return 0;
    for (uint32_t i = names->low[n]; i <= names->rank[n]; i++) {
        uint32_t m = names->order[i];
        switch (c->nodes[m].type) {
        case JS_IDENTIFIER:
            if ((names->use[m] == USE_READ || names->use[m] == USE_WRITE) && !is_own_name(c, m, n, t, self))
                return 0;
            break;
        case JS_MEMBER_EXPRESSION:
            if (!is_own_key(c, m, t, self) || (names->use[m] == USE_WRITE && !may_change(c, m, t)))
                return 0;
            break;
        case JS_UNARY_EXPRESSION:
            if (c->nodes[m].op == W_DELETE)
                return 0;
            break;
        case JS_TAGGED_TEMPLATE_EXPRESSION: case JS_IMPORT_EXPRESSION: case JS_YIELD_EXPRESSION: case JS_AWAIT_EXPRESSION:
        case JS_WITH_STATEMENT: case JS_DEBUGGER_STATEMENT: case JS_THROW_STATEMENT:
            return 0;
        default:
            break;
        }
    }
    return !c->limit;
}
