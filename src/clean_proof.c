#include "clean_pass.h"

#include "jslex.h"

#include <stdlib.h>
#include <string.h>

#define NUMBER_BYTES 24u
#define RANDOM_KEY_LENGTH 6u
#define LOOKUP_KEY_LENGTH 5u
#define SHORT_TEXT 8u
#define TINY_TEXT 4u
#define COUNT_OF(list) (sizeof (list) / sizeof (list)[0])

/* What the tool's own code is checked against: the code itself, the table it belongs to (0 for a guard), and its own name. */
typedef struct {
    uint32_t whole;
    uint32_t table;
    uint32_t self;
} own_scope;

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

/* Returns 1 for a function expression or arrow function, otherwise 0. */
static int is_function_value(const clean_pass *c, uint32_t n)
{
    return c->nodes[n].type == JS_FUNCTION_EXPRESSION || c->nodes[n].type == JS_ARROW_FUNCTION_EXPRESSION;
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

int clean_is_short(clean_pass *c, uint32_t v)
{
    size_t len;
    return !const_is_text(&c->pool, v) || (const_text(&c->pool, v, &len) != NULL && len <= SHORT_TEXT);
}

/* Returns 1 when the len bytes at s are a name such as _0x1a2b or a0_0x1a2b, or a shorter one of that kind, otherwise 0. */
static int is_hex_name(const char *s, size_t len)
{
    size_t at = 0;
    while (at < len && at < SHORT_TEXT && s[at] != '_')
        at++;
    if (len < at + 4 || len > at + 12 || memcmp(s + at, "_0x", 3) != 0)
        return 0;
    if (len <= at + 5)
        return 1;
    for (at += 3; at < len; at++)
        if (s[at] == '\0' || strchr("0123456789abcdef", s[at]) == NULL)
            return 0;
    return 1;
}

/* Returns 1 when property or member n has a name of at most SHORT_TEXT characters or one like _0x1a2b, otherwise 0. */
static int has_short_key(clean_pass *c, uint32_t n)
{
    char key[KEY_BYTES];
    return clean_key(c, n, key) && (strlen(key) <= SHORT_TEXT || is_hex_name(key, strlen(key)));
}

int clean_is_plain(clean_pass *c, uint32_t n)
{
    const js_names *names = &c->names;
    if (!clean_spend(c, names->rank[n] - names->low[n] + 1))
        return 0;
    for (uint32_t i = names->low[n]; i <= names->rank[n]; i++) {
        uint32_t m = names->order[i];
        const js_node *node = &c->nodes[m];
        uint32_t v;
        switch (node->type) {
        case JS_VARIABLE_DECLARATION: case JS_VARIABLE_DECLARATOR: case JS_ARRAY_EXPRESSION: case JS_OBJECT_EXPRESSION:
        case JS_NONE:
            break;
        case JS_IDENTIFIER:
            if (names->use[m] == USE_READ && names->binding[m] == 0 && !js_name_is(names, m, "undefined"))
                return 0;
            break;
        case JS_LITERAL:
            v = node->op == JS_LIT_STRING ? clean_value(c, m) : 0;
            if (node->op == JS_LIT_REGEX || (node->op == JS_LIT_STRING && (v == 0 || !clean_is_short(c, v))))
                return 0;
            break;
        case JS_PROPERTY:
            if ((node->flags & (JS_GETTER | JS_SETTER | JS_SHORTHAND)) || !has_short_key(c, m))
                return 0;
            break;
        case JS_MEMBER_EXPRESSION:
            if (!has_short_key(c, m))
                return 0;
            break;
        case JS_UNARY_EXPRESSION:
            if (node->op == W_DELETE)
                return 0;
            break;
        case JS_BINARY_EXPRESSION:
            if (node->op == W_IN || node->op == W_INSTANCEOF)
                return 0;
            break;
        default:
            return 0;
        }
    }
    return 1;
}

int clean_is_true(clean_pass *c, uint32_t n)
{
    int turned = 0;
    for (unsigned i = 0; i < MAX_DEPTH; i++) {
        const js_node *node = &c->nodes[n];
        uint32_t argument = c->nodes[node->first].next;
        if (node->type == JS_UNARY_EXPRESSION && node->op == P_NOT) {
            turned = !turned;
            n = node->first;
        } else if (node->type == JS_CALL_EXPRESSION && clean_is_global(c, node->first, "Boolean") && argument != 0) {
            n = argument;
        } else {
            break;
        }
    }
    double x;
    uint32_t v = clean_value(c, n);
    uint8_t type = c->nodes[n].type;
    if (type == JS_ARRAY_EXPRESSION || type == JS_OBJECT_EXPRESSION)
        return !turned;
    if (type == JS_LITERAL && (c->nodes[n].op == JS_LIT_TRUE || c->nodes[n].op == JS_LIT_FALSE))
        return (c->nodes[n].op == JS_LIT_TRUE) != turned;
    return v != 0 && c->pool.items[v].kind == CONST_NUMBER && const_to_number(&c->pool, v, &x) && (x != 0) != turned;
}

/* Returns 1 when text v is exactly one of count texts of plain ASCII in list, otherwise 0. */
static int is_text_of(clean_pass *c, uint32_t v, const char *const *list, size_t count)
{
    for (size_t i = 0; i < count; i++)
        if (const_equals(&c->pool, v, list[i]))
            return 1;
    return 0;
}

/*
 * Returns 1 when text v is one that the tool writes into its own code: the
 * two base64 alphabets, the few pieces its decoders, its rotation and its
 * self-defending code (table 0) are made of, a number, or a text too short
 * to be worth reading. Otherwise returns 0.
 */
static int is_own_text(clean_pass *c, uint32_t v, uint32_t t)
{
    static const char *const pieces[] = {
        "undefined", "object", "function", "string", "newState",
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/=",
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=",
        "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/",
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/",
        "return (function() {}.constructor(\"return this\")( ));", "return (function() ",
        "{}.constructor(\"return this\")( )", ");", "cookie", "timeout", "counter", "max-age=", "=true", "$1", "(?:^|; )", "=([^;]*)",
        "\\w+ *\\(\\) *{\\w+ *", "['|\"].+['|\"];? *}", "\\w+ *\\(\\) *{\\w+ *['|\"].+['|\"];? *}",
    };
    static const char *const guards[] = {
        "(((.+)+)+)+$", "^([^ ]+( +[^ ]+)+)+[^ ]}", "return /\" + this + \"/", "return /\" + this + \"/\"", "\n",
    };
    size_t len;
    double x;
    if (const_text(&c->pool, v, &len) == NULL)
        return 0;
    return len <= TINY_TEXT || (len <= SHORT_TEXT && const_to_number(&c->pool, v, &x))
           || is_text_of(c, v, pieces, COUNT_OF(pieces)) || (t == 0 && is_text_of(c, v, guards, COUNT_OF(guards)));
}

/* Returns 1 when key is a name of the kind the tool makes up, six letters, otherwise 0. */
static int is_random_key(const char *key)
{
    return strlen(key) == RANDOM_KEY_LENGTH
           && strspn(key, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ") == RANDOM_KEY_LENGTH;
}

/* Returns 1 when key is one that the tool's own code uses on anything, or on its self-defending code with t 0, otherwise 0. */
static int is_common_key(const char *key, uint32_t t)
{
    static const char *const keys[] = {
        "charAt", "charCodeAt", "fromCharCode", "indexOf", "slice", "replace", "split", "join", "toString", "test", "length",
        "prototype", "round", "random", "apply", "data", "key", "value", "cookie", "initialized", "once", "rc4", "atob",
        "base64DecodeUnicode", "setCookie", "getCookie", "removeCookie", "updateCookie", "expires", "counter",
    };
    static const char *const guard_keys[] = {"search", "compile", "bind"};
    return is_one_of(keys, COUNT_OF(keys), key) || (t == 0 && is_one_of(guard_keys, COUNT_OF(guard_keys), key));
}

/* Returns 1 when the name in the len bytes at s is one the tool writes, too short to be worth reading, or a global it needs. */
static int is_tool_word(const unsigned char *s, size_t len, uint32_t t)
{
    static const char *const globals[] = {"String", "Math", "RegExp", "Boolean", "parseInt", "decodeURIComponent",
        "undefined", "arguments", "window", "global", "globalThis", "self", "process", "require", "Function", "push", "shift",
        "constructor", "__proto__"};
    char word[KEY_BYTES];
    if (len <= TINY_TEXT)
        return memchr(s, '\\', len) == NULL;
    if (len >= KEY_BYTES)
        return 0;
    memcpy(word, s, len);
    word[len] = '\0';
    return is_hex_name(word, len) || is_random_key(word) || is_common_key(word, t)
           || is_one_of(globals, COUNT_OF(globals), word);
}

/* Returns 1 when text v, however it is written, is one the tool writes itself, as a text or as a name, otherwise 0. */
static int is_tool_value(clean_pass *c, uint32_t v, uint32_t t)
{
    unsigned char word[KEY_BYTES];
    size_t len;
    if (v == 0 || is_own_text(c, v, t))
        return v != 0;
    const uint16_t *units = const_text(&c->pool, v, &len);
    if (units == NULL || len >= KEY_BYTES)
        return 0;
    for (size_t i = 0; i < len; i++) {
        if (units[i] > 126)
            return 0;
        word[i] = (unsigned char)units[i];
    }
    return is_tool_word(word, len, t);
}

/* Returns the length of the regular expression that starts at s (left bytes) when it is one of the two the tool writes, or 0. */
static uint32_t own_pattern(const unsigned char *s, size_t left)
{
    static const char *const patterns[] = {"/=+$/", "/([.$?*|{}()[]\\/+^])/g"};
    for (size_t i = 0; i < COUNT_OF(patterns); i++)
        if (left >= strlen(patterns[i]) && memcmp(s, patterns[i], strlen(patterns[i])) == 0)
            return (uint32_t)strlen(patterns[i]);
    return 0;
}

int clean_is_tool_text(clean_pass *c, uint32_t from, uint32_t to, uint32_t t, int any_text)
{
    js_lexer lex = {.src = c->src + from, .len = to - from};
    js_token token = {0};
    int fine = clean_spend(c, to - from);
    uint32_t before = 0;
    while (fine) {
        js_lex_next(&lex, &token);
        for (uint32_t i = before; i < token.start && fine; i++)
            fine = c->src[from + i] == ' ' || (c->src[from + i] >= '\t' && c->src[from + i] <= '\r');
        const unsigned char *s = c->src + from + token.start;
        size_t len = token.end - token.start;
        uint32_t pattern = own_pattern(s, to - from - token.start);
        if (token.id == TOK_EOF || !fine)
            break;
        if (pattern != 0) {
            before = lex.pos = token.start + pattern;
            continue;
        }
        if (token.id == TOK_NAME) {
            fine = is_tool_word(s, len, t) || (any_text && len == LOOKUP_KEY_LENGTH && memchr(s, '\\', len) == NULL);
        } else if (token.id == TOK_STRING && !any_text) {
            fine = is_tool_value(c, len >= 2 ? const_literal(&c->pool, s + 1, len - 2, 0) : 0, t);
        } else if (token.id == TOK_NUMBER) {
            fine = len <= NUMBER_BYTES;
        } else if (token.id <= TOK_PRIVATE && token.id != TOK_STRING) {
            fine = 0;
        }
        before = token.end;
    }
    c->failed |= lex.failed || c->pool.failed;
    free(lex.braces);
    return fine && !c->failed;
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
 * Returns 1 when name n of a table is used as the tool does: to read or turn
 * it, to call its function, to keep it in a variable, to hand it to the
 * function that rotates it, or to return it. Otherwise returns 0.
 */
static int is_table_kept(const clean_pass *c, uint32_t n)
{
    const js_node *p = &c->nodes[c->names.parent[n]];
    switch (p->type) {
    case JS_MEMBER_EXPRESSION: case JS_ASSIGNMENT_EXPRESSION:
        return p->first == n;
    case JS_CALL_EXPRESSION:
        return p->first == n || is_function_value(c, p->first);
    case JS_ARROW_FUNCTION_EXPRESSION:
        return p->last == n && (p->flags & JS_EXPRESSION_BODY);
    case JS_SEQUENCE_EXPRESSION:
        return p->last == n && c->nodes[c->names.parent[c->names.parent[n]]].type == JS_RETURN_STATEMENT;
    default:
        return p->type == JS_VARIABLE_DECLARATOR || p->type == JS_RETURN_STATEMENT;
    }
}

/*
 * Returns 1 when identifier n means something that the tool's own code may
 * use: what it declares itself, the parts of its table and other names for
 * its decoders, its own name, constants, lookup objects, and the few
 * globals it needs, whose functions it calls but does not hand on.
 * Otherwise returns 0.
 */
static int is_own_name(clean_pass *c, uint32_t n, const own_scope *own)
{
    static const char *const helpers[] = {"String", "Math", "RegExp", "Boolean", "parseInt", "decodeURIComponent"};
    static const char *const surroundings[] = {"window", "global", "globalThis", "self"};
    static const char *const finder[] = {"return (function() {}.constructor(\"return this\")( ));"};
    const js_names *names = &c->names;
    uint32_t b = names->binding[n];
    uint32_t p = names->parent[n];
    uint32_t t = own->table;
    call_target target;
    if (b == 0) {
        if (names->use[n] == USE_WRITE)
            return 0;
        uint8_t type = c->nodes[p].type;
        if ((type == JS_UNARY_EXPRESSION && c->nodes[p].op == W_TYPEOF) || js_name_is(names, n, "undefined")
            || js_name_is(names, n, "arguments"))
            return 1;
        if (is_named_one_of(c, n, helpers, COUNT_OF(helpers)))
            return c->nodes[p].first == n && (type == JS_CALL_EXPRESSION || type == JS_NEW_EXPRESSION
                                              || type == JS_MEMBER_EXPRESSION);
        if (is_named_one_of(c, n, surroundings, COUNT_OF(surroundings)))
            return c->nodes[p].type != JS_MEMBER_EXPRESSION;
        uint32_t v = c->nodes[p].first == n && c->nodes[n].next == c->nodes[p].last ? clean_value(c, c->nodes[n].next) : 0;
        return js_name_is(names, n, "Function") && c->nodes[p].type == JS_CALL_EXPRESSION && v != 0
               && is_text_of(c, v, finder, 1);
    }
    if (t != 0 && (b == c->tables[t].binding || b == c->tables[t].turned || clean_is_table(c, n, t)))
        return is_table_kept(c, n);
    if (b == own->self || js_is_inside(names, names->bindings[b].node, own->whole))
        return 1;
    if (names->use[n] == USE_WRITE)
        return 0;
    if (clean_call_target(c, b, &target) && (t == 0 || c->decoders[target.decoder].table == t))
        return 1;
    return (c->nodes[p].first == n && known_entry(c, p) != 0) || clean_value(c, n) != 0;
}

/*
 * Returns the value that variable b, declared in the tool's own code, is
 * set to where it is declared and keeps, or 0. A declared function gives
 * itself.
 */
static uint32_t own_value(const clean_pass *c, uint32_t b, const own_scope *own)
{
    const js_binding *binding = &c->names.bindings[b];
    uint32_t holder = c->names.parent[binding->node];
    if (b == 0 || binding->writes != 0 || binding->flags != 0 || !js_is_inside(&c->names, binding->node, own->whole))
        return 0;
    if (binding->kind == USE_FUNCTION)
        return holder;
    return c->nodes[holder].type == JS_VARIABLE_DECLARATOR ? c->nodes[binding->node].next : 0;
}

/*
 * Returns 1 when expression n is arguments, or a variable of the own code
 * that is set to it once, where it is declared or later, otherwise 0.
 */
static int is_arguments(clean_pass *c, uint32_t n, const own_scope *own)
{
    const js_names *names = &c->names;
    uint32_t b = c->nodes[n].type == JS_IDENTIFIER ? names->binding[n] : 0;
    if (b != 0 && names->bindings[b].writes == 1 && js_is_inside(names, names->bindings[b].node, own->whole)) {
        uint32_t u = names->bindings[b].first_use;
        while (names->use[u] != USE_WRITE && clean_spend(c, 1))
            u = names->next_use[u];
        uint32_t p = names->parent[u];
        n = c->nodes[p].type == JS_ASSIGNMENT_EXPRESSION && c->nodes[p].op == P_ASSIGN ? c->nodes[u].next : 0;
    } else if (b != 0) {
        n = own_value(c, b, own);
    }
    return n != 0 && js_name_is(names, n, "arguments") && names->binding[n] == 0;
}

/* Returns 1 when expression n is the function or variable that the own code is named by, otherwise 0. */
static int is_self(const clean_pass *c, uint32_t n, const own_scope *own)
{
    return own->self != 0 && c->nodes[n].type == JS_IDENTIFIER && c->names.binding[n] == own->self;
}

/*
 * Returns 1 when this at node n is an object the own code made: it stands
 * in a function that is called with new, or in one put on a prototype.
 * Anywhere else it can be the global object, and 0 is returned.
 */
static int is_own_this(clean_pass *c, uint32_t n)
{
    const js_names *names = &c->names;
    char key[KEY_BYTES];
    uint32_t f = js_function_around(names, n);
    for (unsigned i = 0; i < MAX_DEPTH && c->nodes[f].type == JS_ARROW_FUNCTION_EXPRESSION; i++)
        f = js_function_around(names, f);
    uint32_t p = names->parent[f];
    uint32_t left = c->nodes[p].first;
    if (c->nodes[p].type == JS_ASSIGNMENT_EXPRESSION && c->nodes[left].type == JS_MEMBER_EXPRESSION)
        return c->nodes[c->nodes[left].first].type == JS_MEMBER_EXPRESSION && clean_key(c, c->nodes[left].first, key)
               && strcmp(key, "prototype") == 0;
    uint32_t b = 0;
    if (c->nodes[f].type == JS_FUNCTION_DECLARATION && (c->nodes[f].flags & JS_HAS_NAME))
        b = names->binding[c->nodes[f].first];
    else if (c->nodes[p].type == JS_VARIABLE_DECLARATOR)
        b = names->binding[left];
    for (uint32_t u = names->bindings[b].first_use; b != 0 && u != 0 && clean_spend(c, 1); u = names->next_use[u])
        if (c->nodes[names->parent[u]].type == JS_NEW_EXPRESSION && c->nodes[names->parent[u]].first == u)
            return 1;
    return 0;
}

/* Returns 1 when property n is __proto__: null, which leaves an object without inherited properties, otherwise 0. */
static int is_null_prototype(clean_pass *c, uint32_t n)
{
    char key[KEY_BYTES];
    const js_node *value = &c->nodes[c->nodes[c->nodes[n].first].next];
    return c->nodes[n].type == JS_PROPERTY && clean_key(c, n, key) && strcmp(key, "__proto__") == 0
           && value->type == JS_LITERAL && value->op == JS_LIT_NULL;
}

/*
 * Returns 1 when expression n is a new list, or an object with nothing in it
 * and nothing inherited, as newer versions of the tool use for one,
 * otherwise 0.
 */
static int is_new_list(clean_pass *c, uint32_t n)
{
    const js_node *node = &c->nodes[n];
    return node->type == JS_ARRAY_EXPRESSION
           || (node->type == JS_OBJECT_EXPRESSION && node->first != 0 && node->first == node->last
               && is_null_prototype(c, node->first));
}

/* Returns 1 when identifier n is a parameter in the rotation of a table, whose functions only the rotation calls, otherwise 0. */
static int is_rotation_parameter(const clean_pass *c, uint32_t n, const own_scope *own)
{
    uint32_t b = c->nodes[n].type == JS_IDENTIFIER ? c->names.binding[n] : 0;
    return own->table != 0 && own->self == 0 && b != 0 && c->names.bindings[b].kind == USE_PARAM
           && js_is_inside(&c->names, c->names.bindings[b].node, own->whole);
}

/*
 * Returns 1 when an element of expression n may be read with an index that
 * is worked out: the table, a list of the own code or handed around in the
 * rotation, arguments, an alphabet, or a list that the decoder keeps in
 * itself. Otherwise returns 0.
 */
static int may_index(clean_pass *c, uint32_t n, const own_scope *own)
{
    if (clean_is_table(c, n, own->table) || is_arguments(c, n, own) || is_rotation_parameter(c, n, own))
        return 1;
    if (c->nodes[n].type == JS_MEMBER_EXPRESSION)
        return is_self(c, c->nodes[n].first, own);
    if (c->nodes[n].type != JS_IDENTIFIER)
        return 0;
    uint32_t v = clean_value(c, n);
    return is_new_list(c, own_value(c, c->names.binding[n], own))
           || (v != 0 && const_is_text(&c->pool, v) && is_own_text(c, v, own->table));
}

/*
 * Returns 1 when a property with a random name of expression n is one of
 * the tool's: n is this, a new object, the decoder or a function of the own
 * code, or a property of one. Otherwise returns 0.
 */
static int is_own_object(clean_pass *c, uint32_t n, const own_scope *own)
{
    while (c->nodes[n].type == JS_MEMBER_EXPRESSION && clean_spend(c, 1))
        n = c->nodes[n].first;
    if (c->nodes[n].type != JS_IDENTIFIER)
        return c->nodes[n].type == JS_NEW_EXPRESSION || (c->nodes[n].type == JS_THIS_EXPRESSION && is_own_this(c, n));
    uint32_t value = own_value(c, c->names.binding[n], own);
    return is_self(c, n, own) || is_function_value(c, value) || c->nodes[value].type == JS_FUNCTION_DECLARATION
           || c->nodes[value].type == JS_OBJECT_EXPRESSION || c->nodes[value].type == JS_NEW_EXPRESSION;
}

/* Returns 1 when call n of a constructor property only gets the name of the own code or the text of its pattern, otherwise 0. */
static int has_guard_argument(clean_pass *c, uint32_t n, const own_scope *own)
{
    static const char *const pattern[] = {"return /\" + this + \"/", "return /\" + this + \"/\"", "^([^ ]+( +[^ ]+)+)+[^ ]}"};
    uint32_t a = c->nodes[c->nodes[n].first].next;
    uint32_t v = clean_value(c, a);
    return a != 0 && c->nodes[a].next == 0
           && (is_self(c, a, own) || (v != 0 && const_is_text(&c->pool, v) && is_text_of(c, v, pattern, COUNT_OF(pattern))));
}

/*
 * Returns 1 when member expression m reads a property that the tool's own
 * code uses, otherwise 0. The elements of the table are only moved by a
 * turn of it, only the first is read at a fixed place, and characters are
 * only made from codes that are worked out.
 */
static int is_own_key(clean_pass *c, uint32_t m, const own_scope *own)
{
    char key[KEY_BYTES];
    uint32_t object = c->nodes[m].first;
    uint32_t call = c->names.parent[m];
    uint32_t argument = c->nodes[m].next;
    int is_called = c->nodes[call].type == JS_CALL_EXPRESSION && c->nodes[call].first == m;
    if (known_entry(c, m) != 0)
        return 1;
    if (!clean_key(c, m, key))
        return !is_called && c->nodes[c->nodes[object].next].type != JS_LITERAL && may_index(c, object, own);
    if (strspn(key, "0123456789") == strlen(key))
        return !is_called && (key[0] == '0' || !clean_is_table(c, object, own->table));
    if (strcmp(key, "push") == 0)
        return is_called && (clean_is_turn(c, call) || (!clean_is_table(c, object, own->table)
                             && (is_own_object(c, object, own) || is_rotation_parameter(c, object, own)
                                 || c->nodes[own_value(c, c->names.binding[object], own)].type == JS_ARRAY_EXPRESSION)));
    if (strcmp(key, "shift") == 0)
        return is_called && clean_is_turn(c, c->names.parent[call]);
    if (strcmp(key, "constructor") == 0 || strcmp(key, "__proto__") == 0)
        return own->table == 0 && key[0] == 'c' && is_called && has_guard_argument(c, call, own);
    if (strcmp(key, "fromCharCode") == 0)
        return is_called && argument != 0 && c->nodes[argument].next == 0 && clean_value(c, argument) == 0;
    if (own->table != 0 && is_self(c, object, own))
        return strlen(key) <= SHORT_TEXT || is_common_key(key, own->table);
    return (is_random_key(key) && is_own_object(c, object, own)) || is_common_key(key, own->table);
}

/*
 * Returns 1 when member expression m, which is assigned, belongs to
 * something the own code made itself, otherwise 0. Of what it did not make
 * it may set atob to a function of its own, where there is none, and the
 * cookie that a rotation pretends to set.
 */
static int may_change(clean_pass *c, uint32_t m, const own_scope *own)
{
    char key[KEY_BYTES];
    uint32_t root = m;
    int has_key = clean_key(c, m, key);
    while (c->nodes[root].type == JS_MEMBER_EXPRESSION) {
        if (clean_is_table(c, root, own->table) || !clean_spend(c, 1))
            return 0;
        root = c->nodes[root].first;
    }
    if (c->nodes[root].type == JS_THIS_EXPRESSION)
        return is_own_this(c, root);
    if (is_self(c, root, own))
        return 1;
    uint32_t b = c->nodes[root].type == JS_IDENTIFIER ? c->names.binding[root] : 0;
    if (b == 0 || clean_is_table(c, root, own->table) || !js_is_inside(&c->names, c->names.bindings[b].node, own->whole))
        return 0;
    uint32_t value = own_value(c, b, own);
    uint8_t type = c->nodes[value].type;
    if (is_function_value(c, value) || type == JS_FUNCTION_DECLARATION || type == JS_ARRAY_EXPRESSION
        || type == JS_OBJECT_EXPRESSION || type == JS_NEW_EXPRESSION)
        return 1;
    if (is_arguments(c, root, own))
        return !has_key && c->nodes[m].first == root;
    return has_key && c->nodes[m].first == root
           && ((strcmp(key, "atob") == 0 && is_function_value(c, c->nodes[m].next))
               || (strcmp(key, "cookie") == 0 && own->self == 0));
}

/*
 * Returns 1 when call n is one that the own code around a table makes: of a
 * decoder in parseInt() of its checksum, as the result of a function wrapped
 * around it, or by the decoder itself; of the table's function; of a
 * function of its own; but of a parameter only in the rotation, which gives
 * itself all of them, or with a property of its own object, as newer
 * decoders do. Otherwise returns 0.
 */
static int is_own_call(clean_pass *c, uint32_t n, const own_scope *own)
{
    uint32_t callee = c->nodes[n].first;
    uint32_t p = c->names.parent[n];
    uint32_t argument = c->nodes[callee].next;
    call_target target;
    if (own->table == 0 || c->nodes[callee].type != JS_IDENTIFIER || is_self(c, callee, own))
        return 1;
    if (clean_is_table(c, n, own->table))
        return is_table_kept(c, n)
               || (c->nodes[p].type == JS_ASSIGNMENT_EXPRESSION && c->nodes[c->nodes[p].first].type == JS_IDENTIFIER);
    if (!clean_call_target(c, c->names.binding[callee], &target))
        return c->names.bindings[c->names.binding[callee]].kind != USE_PARAM || c->names.binding[callee] == 0
               || own->self == 0
               || (c->nodes[argument].next == 0 && c->nodes[argument].type == JS_MEMBER_EXPRESSION
                   && is_own_object(c, argument, own) && !is_self(c, c->nodes[argument].first, own));
    return (c->nodes[p].type == JS_CALL_EXPRESSION && clean_is_global(c, c->nodes[p].first, "parseInt"))
           || c->nodes[p].type == JS_RETURN_STATEMENT
           || (c->nodes[p].type == JS_ARROW_FUNCTION_EXPRESSION && (c->nodes[p].flags & JS_EXPRESSION_BODY));
}

/*
 * Returns 1 when the text n needs no look: it is the name of a property,
 * which is judged with that, or a short argument of a decoder, as its keys
 * are. Otherwise returns 0.
 */
static int is_judged_elsewhere(clean_pass *c, uint32_t n)
{
    uint32_t p = c->names.parent[n];
    uint32_t callee = c->nodes[p].first;
    call_target target;
    if (c->nodes[p].type == JS_CALL_EXPRESSION && callee != n && c->nodes[callee].type == JS_IDENTIFIER
        && clean_call_target(c, c->names.binding[callee], &target))
        return clean_is_short(c, clean_value(c, n));
    return (c->nodes[p].type == JS_MEMBER_EXPRESSION && callee != n) || (c->nodes[p].type == JS_PROPERTY && callee == n);
}

/* Returns 1 when node m may stand in the tool's own code, otherwise 0. */
static int is_own_node(clean_pass *c, uint32_t m, const own_scope *own)
{
    const js_node *node = &c->nodes[m];
    char key[KEY_BYTES];
    switch (node->type) {
    case JS_IDENTIFIER:
        return (c->names.use[m] != USE_READ && c->names.use[m] != USE_WRITE) || is_own_name(c, m, own);
    case JS_MEMBER_EXPRESSION:
        return is_own_key(c, m, own) && (c->names.use[m] != USE_WRITE || may_change(c, m, own));
    case JS_CALL_EXPRESSION:
        return is_own_call(c, m, own);
    case JS_PROPERTY:
        if (is_null_prototype(c, m))
            return 1;
        return !(node->flags & (JS_GETTER | JS_SETTER | JS_SHORTHAND | JS_COMPUTED)) && clean_key(c, m, key)
               && (is_random_key(key) || is_common_key(key, own->table) || is_hex_name(key, strlen(key)));
    case JS_UNARY_EXPRESSION:
        return node->op != W_DELETE;
    case JS_BINARY_EXPRESSION:
        return node->op != W_IN && node->op != W_INSTANCEOF;
    case JS_LITERAL:
        if (node->op == JS_LIT_STRING)
            return clean_value(c, m) != 0;
        return node->op != JS_LIT_REGEX
               || own_pattern(c->src + node->start, node->end - node->start) == node->end - node->start;
    case JS_FOR_IN_STATEMENT: case JS_FOR_OF_STATEMENT: case JS_OBJECT_PATTERN: case JS_ARRAY_PATTERN: case JS_ASSIGNMENT_PATTERN: case JS_REST_ELEMENT: case JS_SPREAD_ELEMENT:
    case JS_TEMPLATE_LITERAL: case JS_TAGGED_TEMPLATE_EXPRESSION: case JS_IMPORT_EXPRESSION: case JS_YIELD_EXPRESSION:
    case JS_AWAIT_EXPRESSION: case JS_WITH_STATEMENT: case JS_DEBUGGER_STATEMENT: case JS_THROW_STATEMENT:
    case JS_CLASS_DECLARATION: case JS_CLASS_EXPRESSION: case JS_META_PROPERTY: case JS_LABELED_STATEMENT:
        return 0;
    default:
        return 1;
    }
}

int clean_is_own_code(clean_pass *c, uint32_t n, uint32_t t, uint32_t self)
{
    const js_names *names = &c->names;
    const own_scope own = {.whole = n, .table = t, .self = self};
    uint32_t array = t != 0 && n != 0 && js_is_inside(names, c->tables[t].array, n) ? c->tables[t].array : 0;
    uint32_t start = c->nodes[n].start;
    if (n == 0 || !clean_spend(c, names->rank[n] - names->low[n] + 1))
        return 0;
    if (array != 0) {
        const js_node *a = &c->nodes[array];
        if (!clean_is_tool_text(c, start, a->start, t, 0) || !clean_is_tool_text(c, a->start, a->end, t, 1))
            return 0;
        start = a->end;
    }
    if (!clean_is_tool_text(c, start, c->nodes[n].end, t, 0))
        return 0;
    for (uint32_t i = names->rank[n] + 1; i > names->low[n];) {
        uint32_t m = names->order[--i];
        if (t != 0 && m == c->tables[t].array) {
            i = names->low[m];
            continue;
        }
        if (!is_own_node(c, m, &own))
            return 0;
        uint32_t v = c->state[m] & NODE_STRING && !is_judged_elsewhere(c, m) ? clean_value(c, m) : 0;
        if (v != 0 && const_is_text(&c->pool, v) && !is_own_text(c, v, t))
            return 0;
    }
    return !c->limit;
}
