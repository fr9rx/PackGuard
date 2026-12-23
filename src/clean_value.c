#include "clean_pass.h"

#include "jslex.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>

#define MAX_ITEMS 64u
#define ITEM_STEPS 8u
#define JOIN_STEPS 32u
#define EVAL_ROUNDS 4u

/* The element a function passed to map() is called with: its parameters, the element and its index. */
typedef struct {
    uint32_t element_name;
    uint32_t index_name;
    uint32_t element;
    double index;
} map_call;

int clean_spend(clean_pass *c, uint64_t amount)
{
    if (c->work < amount) {
        c->work = 0;
        c->limit = 1;
        return 0;
    }
    c->work -= amount;
    return 1;
}

/*
 * Takes the work of going through all of constant v, a list or a text, from
 * what is left, since one constant can be used any number of times. Returns
 * 1, or 0 with c->limit set when it is used up.
 */
static int spend_on(clean_pass *c, uint32_t v)
{
    return clean_spend(c, (uint64_t)c->pool.items[v].length * ITEM_STEPS + 1);
}

int clean_number(clean_pass *c, uint32_t v, double *x)
{
    return (c->pool.items[v].kind == CONST_NUMBER || spend_on(c, v)) && const_to_number(&c->pool, v, x);
}

int clean_grow(clean_pass *c, void **data, uint32_t *cap, uint32_t count, size_t size)
{
    if (count < *cap)
        return 0;
    uint32_t bigger_cap = *cap ? *cap * 2 : 16;
    void *bigger = realloc(*data, bigger_cap * size);
    if (bigger == NULL) {
        c->failed = 1;
        return -1;
    }
    *data = bigger;
    *cap = bigger_cap;
    return 0;
}

uint32_t clean_child(const clean_pass *c, uint32_t n, uint32_t index)
{
    uint32_t child = c->nodes[n].first;
    while (index-- > 0 && child != 0)
        child = c->nodes[child].next;
    return child;
}

/* Returns 1 for the three kinds of function node, otherwise 0. */
static int is_function(const clean_pass *c, uint32_t n)
{
    uint8_t type = c->nodes[n].type;
    return type == JS_FUNCTION_DECLARATION || type == JS_FUNCTION_EXPRESSION || type == JS_ARROW_FUNCTION_EXPRESSION;
}

/* Returns 1 when n is a template literal without expressions, otherwise 0. */
static int is_plain_template(const clean_pass *c, uint32_t n)
{
    return c->nodes[n].type == JS_TEMPLATE_LITERAL && c->nodes[n].first == c->nodes[n].last;
}

int clean_is_global(const clean_pass *c, uint32_t n, const char *name)
{
    return c->nodes[n].type == JS_IDENTIFIER && c->names.use[n] == USE_READ && c->names.binding[n] == 0
           && (c->guessing || !c->names.has_with) && js_name_is(&c->names, n, name);
}

/* Returns 1 for a kind of node whose children are statements that can come and go, otherwise 0. */
static int is_statement_list(uint8_t type)
{
    return type == JS_PROGRAM || type == JS_BLOCK_STATEMENT || type == JS_STATIC_BLOCK || type == JS_SWITCH_CASE;
}

int clean_in_list(const clean_pass *c, uint32_t n)
{
    uint32_t p = c->names.parent[n];
    return p != 0 && is_statement_list(c->nodes[p].type)
           && !(c->nodes[p].type == JS_SWITCH_CASE && c->nodes[p].first == n && (c->nodes[p].flags & JS_HAS_TEST));
}

/* Returns 1 when binding b is declared in one place that no other code can see in a second way, otherwise 0. */
static int is_plain_binding(const clean_pass *c, uint32_t b)
{
    return b != 0 && c->names.bindings[b].flags == 0 && (c->guessing || (!c->names.has_with && !c->info[b].in_eval));
}

uint32_t clean_initial(const clean_pass *c, uint32_t b)
{
    if (!is_plain_binding(c, b))
        return 0;
    const js_binding *binding = &c->names.bindings[b];
    if (binding->writes != 0 || (binding->kind != USE_VAR && binding->kind != USE_LET && binding->kind != USE_CONST))
        return 0;
    uint32_t d = c->names.parent[binding->node];
    if (c->nodes[d].type != JS_VARIABLE_DECLARATOR || c->nodes[d].first != binding->node)
        return 0;
    uint32_t around = c->names.parent[c->names.parent[d]];
    uint8_t type = c->nodes[around].type;
    if (type == JS_EXPORT_NAMED_DECLARATION || type == JS_FOR_IN_STATEMENT || type == JS_FOR_OF_STATEMENT)
        return 0;
    return c->nodes[binding->node].next;
}

/* Returns the innermost function around node n, not n itself, looking past static blocks, or 0 when there is none. */
static uint32_t function_around(const clean_pass *c, uint32_t n)
{
    const js_names *names = &c->names;
    uint32_t s = names->scopes[names->scope[n]].function;
    while (s != 0 && !is_function(c, names->scopes[s].node))
        s = names->scopes[names->scopes[s].parent].function;
    return names->scopes[s].node;
}

/*
 * Returns the function that node n stands in and that itself stands
 * directly in function outer (0 for the file), or 0 when n is directly in
 * outer. Sets *deep when there are too many functions between them to tell.
 */
static uint32_t function_below(const clean_pass *c, uint32_t n, uint32_t outer, int *deep)
{
    uint32_t below = 0;
    uint32_t f = function_around(c, n);
    for (unsigned i = 0; f != 0 && f != outer; i++) {
        if (i == MAX_DEPTH) {
            *deep = 1;
            return 0;
        }
        below = f;
        f = function_around(c, f);
    }
    return below;
}

/*
 * Returns where in the text the code of scope s, a function or the file,
 * first uses one of the functions declared in it, or UINT32_MAX when it
 * never does. Before that place none of them can run. Uses inside such
 * functions do not count, as they run only after another use; one inside a
 * function declared in a block counts from the start of that block. A
 * function named in an eval text can run at any time.
 */
static uint32_t first_call(clean_pass *c, uint32_t s)
{
    const js_names *names = &c->names;
    if (c->first_call[s] != 0)
        return c->first_call[s];
    uint32_t outer = is_function(c, names->scopes[s].node) ? names->scopes[s].node : 0;
    uint32_t first = UINT32_MAX;
    for (uint32_t b = names->scopes[s].first; b != 0; b = names->bindings[b].next) {
        if (names->bindings[b].kind != USE_FUNCTION)
            continue;
        if (c->info[b].in_eval)
            first = 0;
        for (uint32_t u = names->bindings[b].first_use; u != 0; u = names->next_use[u]) {
            int deep = 0;
            uint32_t f = function_below(c, u, outer, &deep);
            int is_declared = f != 0 && c->nodes[f].type == JS_FUNCTION_DECLARATION;
            if (is_declared && names->scope[f] == s)
                continue;
            uint32_t start = c->nodes[is_declared ? names->scopes[names->scope[f]].node : u].start;
            if (deep || start < first)
                first = deep ? 0 : start;
        }
    }
    c->first_call[s] = first ? first : 1;
    return c->first_call[s];
}

int clean_reaches(clean_pass *c, uint32_t b, uint32_t use)
{
    const js_names *names = &c->names;
    const js_binding *binding = &names->bindings[b];
    if (binding->kind != USE_VAR)
        return 1;
    uint32_t d = names->parent[binding->node];
    uint32_t declaration = names->parent[d];
    uint32_t list = names->parent[declaration];
    int in_head = c->nodes[list].type == JS_FOR_STATEMENT && c->nodes[list].first == declaration;
    if (in_head && clean_in_list(c, list))
        list = names->parent[list];
    if ((!in_head && !clean_in_list(c, declaration)) || !js_is_inside(names, use, list))
        return 0;
    uint32_t holder = names->scopes[binding->scope].node;
    int deep = 0;
    uint32_t f = function_below(c, use, is_function(c, holder) ? holder : 0, &deep);
    if (deep)
        return 0;
    if (f == 0)
        return c->nodes[use].start > c->nodes[d].end;
    if (c->nodes[f].type != JS_FUNCTION_DECLARATION)
        return c->nodes[f].start > c->nodes[d].end;
    return names->scope[f] == binding->scope && first_call(c, binding->scope) > c->nodes[d].end;
}

uint32_t clean_argument(const clean_pass *c, uint32_t b)
{
    if (!is_plain_binding(c, b) || c->names.bindings[b].kind != USE_PARAM
        || c->names.scopes[c->names.bindings[b].scope].has_arguments)
        return 0;
    uint32_t param = c->names.bindings[b].node;
    uint32_t f = c->names.parent[param];
    uint32_t call = c->names.parent[f];
    if (!is_function(c, f) || (c->nodes[f].flags & JS_HAS_NAME) || c->nodes[call].type != JS_CALL_EXPRESSION
        || c->nodes[call].first != f)
        return 0;
    uint32_t p = c->nodes[f].first;
    uint32_t a = c->nodes[f].next;
    for (unsigned i = 0; p != param && a != 0 && i < MAX_DEPTH; i++) {
        if (c->nodes[a].type == JS_SPREAD_ELEMENT)
            return 0;
        p = c->nodes[p].next;
        a = c->nodes[a].next;
    }
    return p == param && a != 0 && c->nodes[a].type != JS_SPREAD_ELEMENT ? a : 0;
}

uint32_t clean_function(const clean_pass *c, uint32_t b)
{
    if (!is_plain_binding(c, b))
        return 0;
    const js_binding *binding = &c->names.bindings[b];
    uint32_t f = binding->kind == USE_FUNCTION && binding->writes == 0 ? c->names.parent[binding->node]
                                                                      : clean_initial(c, b);
    return f != 0 && is_function(c, f) && !(c->nodes[f].flags & (JS_ASYNC | JS_GENERATOR)) ? f : 0;
}

uint32_t clean_returned(clean_pass *c, uint32_t f)
{
    uint32_t body = c->nodes[f].last;
    if (c->nodes[f].flags & JS_EXPRESSION_BODY)
        return body;
    uint32_t s = c->nodes[body].first;
    for (unsigned i = 0; i < MAX_DEPTH && c->nodes[s].type == JS_VARIABLE_DECLARATION; i++) {
        if (!clean_is_plain(c, s))
            return 0;
        s = c->nodes[s].next;
    }
    return s != 0 && c->nodes[s].type == JS_RETURN_STATEMENT && c->nodes[s].next == 0 ? c->nodes[s].first : 0;
}

int clean_has_plain_parameters(const clean_pass *c, uint32_t f)
{
    uint32_t p = c->nodes[f].flags & JS_HAS_NAME ? c->nodes[c->nodes[f].first].next : c->nodes[f].first;
    while (p != c->nodes[f].last && c->nodes[p].type == JS_IDENTIFIER)
        p = c->nodes[p].next;
    return p == c->nodes[f].last;
}

/*
 * Returns 1 when node f is a function that map() can call without handing
 * it the list itself: at most two plain parameters, no use of arguments.
 */
static int is_short_callback(const clean_pass *c, uint32_t f)
{
    if (f == 0 || !is_function(c, f) || (c->nodes[f].flags & (JS_HAS_NAME | JS_ASYNC | JS_GENERATOR))
        || !clean_has_plain_parameters(c, f) || c->names.scopes[c->names.scope[c->nodes[f].last]].has_arguments)
        return 0;
    uint32_t p = c->nodes[f].first;
    for (unsigned i = 0; i < 2 && p != c->nodes[f].last; i++)
        p = c->nodes[p].next;
    return p == c->nodes[f].last;
}

/* Returns 1 when node n runs at most once for each time binding b is set, with no loop or function between, otherwise 0. */
static int runs_once(clean_pass *c, uint32_t n, uint32_t b)
{
    uint32_t holder = c->names.scopes[c->names.bindings[b].scope].node;
    for (uint32_t p = c->names.parent[n]; p != 0 && clean_spend(c, 1); p = c->names.parent[p]) {
        uint8_t type = c->nodes[p].type;
        if (type == JS_FOR_STATEMENT || type == JS_FOR_IN_STATEMENT || type == JS_FOR_OF_STATEMENT
            || type == JS_WHILE_STATEMENT || type == JS_DO_WHILE_STATEMENT)
            return 0;
        if (p == holder)
            return 1;
        if (is_function(c, p) || type == JS_CLASS_EXPRESSION || type == JS_CLASS_DECLARATION)
            return 0;
    }
    return 0;
}

/* Returns 1 when n is String.fromCharCode, otherwise 0. */
static int is_from_char_code(clean_pass *c, uint32_t n)
{
    char key[KEY_BYTES];
    return c->nodes[n].type == JS_MEMBER_EXPRESSION && clean_is_global(c, c->nodes[n].first, "String")
           && clean_key(c, n, key) && strcmp(key, "fromCharCode") == 0;
}

/* Returns 1 when list u is only handed to String.fromCharCode, spread or by apply(), otherwise 0. */
static int is_code_list(clean_pass *c, uint32_t u)
{
    uint32_t p = c->names.parent[u];
    uint32_t object;
    if (c->nodes[p].type == JS_SPREAD_ELEMENT) {
        uint32_t call = c->names.parent[p];
        return c->nodes[call].type == JS_CALL_EXPRESSION && is_from_char_code(c, c->nodes[call].first);
    }
    return clean_is_method_call(c, p, "apply", &object) && is_from_char_code(c, object) && clean_child(c, p, 2) == u;
}

/*
 * Returns 1 when every use of binding b, whose value is a list, only reads
 * it: an element, its length, or a method that leaves it as it is and does
 * not hand it on to a callback. Turning it around is fine when that is the
 * only use and happens once.
 */
static int list_stays(clean_pass *c, uint32_t b)
{
    static const char *const harmless[] = {"join", "map", "concat", "slice", "length", "indexOf"};
    const js_names *names = &c->names;
    for (uint32_t u = names->bindings[b].first_use; u != 0; u = names->next_use[u]) {
        uint32_t m = names->parent[u];
        char key[KEY_BYTES];
        int found = 0;
        if (!clean_spend(c, 1))
            return 0;
        if (is_code_list(c, u))
            continue;
        if (c->nodes[m].type != JS_MEMBER_EXPRESSION || c->nodes[m].first != u || names->use[m] == USE_WRITE
            || c->nodes[names->parent[m]].type == JS_UNARY_EXPRESSION || !clean_key(c, m, key)
            || (strcmp(key, "map") == 0 && !is_short_callback(c, c->nodes[m].next)))
            return 0;
        if (strcmp(key, "reverse") == 0)
            return names->bindings[b].uses == 1 && runs_once(c, u, b);
        for (size_t i = 0; i < sizeof harmless / sizeof harmless[0]; i++)
            found |= strcmp(key, harmless[i]) == 0;
        if (!found && strspn(key, "0123456789") != strlen(key))
            return 0;
    }
    return 1;
}

/* Returns the constant that binding b always has once it is set, or 0. */
static uint32_t binding_value(clean_pass *c, uint32_t b)
{
    binding_info *info = &c->info[b];
    if (info->value_state == KNOWN_YES)
        return info->value;
    if (info->value_state != KNOWN_NOT_YET)
        return 0;
    uint32_t init = clean_initial(c, b);
    if (init == 0 && c->names.bindings[b].writes == 0)
        init = clean_argument(c, b);
    if (init == 0) {
        info->value_state = KNOWN_NO;
        return 0;
    }
    if (c->depth >= MAX_DEPTH || ((c->state[init] & (NODE_FUNCTION | NODE_SEEN)) == NODE_FUNCTION))
        return 0;
    info->value_state = KNOWN_BUSY;
    c->depth++;
    uint32_t v = clean_value(c, init);
    uint8_t kind = c->pool.items[v].kind;
    if ((kind == CONST_LIST || kind == CONST_CHARS) && !list_stays(c, b))
        v = 0;
    c->depth--;
    info->value = v;
    info->value_state = v ? KNOWN_YES : KNOWN_NO;
    return v;
}

/* Returns the list of constants that array literal n holds, or 0 when an element is none. */
static uint32_t array_value(clean_pass *c, uint32_t n)
{
    size_t count = 0;
    for (uint32_t e = c->nodes[n].first; e != 0; e = c->nodes[e].next) {
        uint8_t type = c->nodes[e].type;
        if (type == JS_NONE || type == JS_SPREAD_ELEMENT || clean_value(c, e) == 0)
            return 0;
        count++;
    }
    uint32_t *items = malloc((count ? count : 1) * sizeof *items);
    if (items == NULL) {
        c->failed = 1;
        return 0;
    }
    size_t i = 0;
    for (uint32_t e = c->nodes[n].first; e != 0; e = c->nodes[e].next)
        items[i++] = c->value[e];
    uint32_t v = const_list(&c->pool, items, count);
    free(items);
    return v;
}

/* Returns the constant that a node which clean_evaluate() left for later always gives, or 0. */
static uint32_t late_value(clean_pass *c, uint32_t n)
{
    const js_node *node = &c->nodes[n];
    double x;
    switch (node->type) {
    case JS_LITERAL:
        if (node->op == JS_LIT_STRING)
            return const_literal(&c->pool, c->src + node->start + 1, node->end - node->start - 2, 0);
        if (node->op == JS_LIT_NUMBER && js_number_value(c->src + node->start, node->end - node->start, &x))
            return const_number(&c->pool, x);
        return 0;
    case JS_TEMPLATE_LITERAL:
        if (!is_plain_template(c, n) || !(c->state[n] & NODE_STRING))
            return 0;
        node = &c->nodes[node->first];
        return const_literal(&c->pool, c->src + node->start, node->end - node->start, 1);
    case JS_ARRAY_EXPRESSION:
        return array_value(c, n);
    case JS_IDENTIFIER: {
        uint32_t b = c->names.binding[n];
        if (b == 0 || c->names.use[n] != USE_READ)
            return 0;
        uint32_t v = binding_value(c, b);
        return v != 0 && clean_reaches(c, b, n) ? v : 0;
    }
    default:
        return 0;
    }
}

static void evaluate_node(clean_pass *c, uint32_t n);

uint32_t clean_value(clean_pass *c, uint32_t n)
{
    const js_names *names = &c->names;
    if (n == 0)
        return 0;
    if (!(c->state[n] & NODE_SEEN)) {
        if ((c->state[n] & NODE_FUNCTION) || c->depth >= MAX_DEPTH)
            return 0;
        c->depth++;
        for (uint32_t i = names->low[n]; i <= names->rank[n]; i++)
            if (!(c->state[names->order[i]] & NODE_SEEN))
                evaluate_node(c, names->order[i]);
        c->depth--;
    }
    if ((c->state[n] & NODE_CONST) && c->value[n] != 0)
        return c->value[n];
    if (c->state[n] & (NODE_TRIED | NODE_TAIL))
        return 0;
    c->state[n] |= NODE_TRIED;
    uint32_t v = late_value(c, n);
    c->value[n] = v;
    if (v == 0)
        c->state[n] &= (uint8_t)~NODE_CONST;
    else
        c->state[n] |= const_is_text(&c->pool, v) ? NODE_CONST | NODE_STRING : NODE_CONST;
    return v;
}

/* Returns 1 when expression n is a constant, without working out a literal, otherwise 0. */
static int is_constant(clean_pass *c, uint32_t n)
{
    if (c->state[n] & NODE_CONST)
        return 1;
    return c->nodes[n].type == JS_IDENTIFIER && clean_value(c, n) != 0;
}

void clean_set_value(clean_pass *c, uint32_t n, uint32_t value, text_origin origin)
{
    if (value == 0)
        return;
    c->value[n] = value;
    c->state[n] = (uint8_t)((c->state[n] | NODE_CONST | NODE_PURE) & ~NODE_TAIL);
    if (!const_is_text(&c->pool, value))
        return;
    c->state[n] |= NODE_STRING;
    c->action[n] = ACT_TEXT;
    c->op[n] = (uint8_t)origin;
}

int clean_key(clean_pass *c, uint32_t n, char key[KEY_BYTES])
{
    const js_node *node = &c->nodes[n];
    uint32_t name = node->type == JS_MEMBER_EXPRESSION ? c->nodes[node->first].next : node->first;
    const js_node *k = &c->nodes[name];
    if (name == 0)
        return 0;
    if (!(node->flags & JS_COMPUTED) && k->type == JS_IDENTIFIER) {
        size_t len = k->end - k->start;
        if (len >= KEY_BYTES || memchr(c->src + k->start, '\\', len) != NULL)
            return 0;
        memcpy(key, c->src + k->start, len);
        key[len] = '\0';
        return 1;
    }
    size_t len;
    uint32_t v = k->type == JS_PRIVATE_IDENTIFIER ? 0 : const_as_text(&c->pool, clean_value(c, name));
    const uint16_t *units = v != 0 ? const_text(&c->pool, v, &len) : NULL;
    if (units == NULL || len >= KEY_BYTES)
        return 0;
    for (size_t i = 0; i < len; i++) {
        if (units[i] == 0 || units[i] > 126)
            return 0;
        key[i] = (char)units[i];
    }
    key[len] = '\0';
    return 1;
}

int clean_is_method_call(clean_pass *c, uint32_t n, const char *name, uint32_t *object)
{
    char key[KEY_BYTES];
    uint32_t callee = c->nodes[n].first;
    if (c->nodes[n].type != JS_CALL_EXPRESSION || c->nodes[callee].type != JS_MEMBER_EXPRESSION
        || (c->nodes[n].flags & JS_OPTIONAL) || (c->nodes[callee].flags & JS_OPTIONAL) || !clean_key(c, callee, key)
        || strcmp(key, name) != 0)
        return 0;
    *object = c->nodes[callee].first;
    return 1;
}

/* Returns item number index of list or character list v as a constant, or 0. */
static uint32_t list_item(clean_pass *c, uint32_t v, size_t index)
{
    const js_const *list = &c->pool.items[v];
    if (index >= list->length)
        return 0;
    if (list->kind == CONST_LIST)
        return c->pool.list[list->a + index];
    size_t len;
    const uint16_t *units = const_text(&c->pool, list->a, &len);
    if (units == NULL)
        return 0;
    uint16_t unit = units[list->reversed ? len - 1 - index : index];
    return const_units(&c->pool, &unit, 1);
}

/* Returns the text that joining the items of list v with separator between them gives, or 0. */
static uint32_t join_list(clean_pass *c, uint32_t v, uint32_t separator)
{
    const_pool *pool = &c->pool;
    size_t count = pool->items[v].length;
    uint32_t joined = const_units(pool, NULL, 0);
    if (pool->items[v].kind == CONST_CHARS && pool->items[separator].length == 0) {
        size_t len;
        uint32_t text = pool->items[v].a;
        if (!pool->items[v].reversed)
            return text;
        uint16_t *copy = malloc((count ? count : 1) * sizeof *copy);
        const uint16_t *units = const_text(pool, text, &len);
        for (size_t i = 0; copy != NULL && units != NULL && i < len; i++)
            copy[i] = units[len - 1 - i];
        joined = copy != NULL && units != NULL ? const_units(pool, copy, len) : 0;
        c->failed |= copy == NULL;
        free(copy);
        return joined;
    }
    if (!clean_spend(c, (uint64_t)count * JOIN_STEPS))
        return 0;
    for (size_t i = 0; i < count && joined != 0; i++) {
        uint32_t item = list_item(c, v, i);
        if (i > 0)
            joined = const_join(pool, joined, separator);
        joined = item != 0 && joined != 0 ? const_join(pool, joined, item) : 0;
    }
    return joined;
}

/* Returns the list of the pieces that splitting text v at every separator gives, or 0. */
static uint32_t split_text(clean_pass *c, uint32_t v, uint32_t separator)
{
    uint32_t items[MAX_ITEMS];
    size_t len, gap;
    size_t count = 0;
    if (const_text(&c->pool, v, &len) == NULL || const_text(&c->pool, separator, &gap) == NULL || gap > MAX_ITEMS)
        return 0;
    if (gap == 0)
        return const_chars(&c->pool, v, 0);
    if (!spend_on(c, v))
        return 0;
    for (size_t from = 0, i = 0; i <= len; i++) {
        const uint16_t *units = const_text(&c->pool, v, &len);
        const uint16_t *at = const_text(&c->pool, separator, &gap);
        if (i < len && (gap > len - i || memcmp(units + i, at, gap * sizeof *at) != 0))
            continue;
        uint16_t piece[256];
        if (count == MAX_ITEMS || i - from > sizeof piece / sizeof piece[0])
            return 0;
        memcpy(piece, units + from, (i - from) * sizeof *piece);
        items[count] = const_units(&c->pool, piece, i - from);
        if (items[count++] == 0)
            return 0;
        from = i + gap;
        i = from - (i < len ? 1 : 0);
    }
    return const_list(&c->pool, items, count);
}

/* Returns x cut to 32 bits as JavaScript's bitwise operators see it. */
static int32_t to_int32(double x)
{
    if (!isfinite(x))
        return 0;
    double m = fmod(trunc(x), 4294967296.0);
    if (m < 0)
        m += 4294967296.0;
    uint32_t u = (uint32_t)m;
    return u < UINT32_C(0x80000000) ? (int32_t)u : (int32_t)(u - UINT32_C(0x80000000)) + INT32_MIN;
}

/* Stores what a op b gives for two numbers in *out and returns 1, or returns 0 for an operator that gives no number. */
static int number_operator(uint8_t op, double a, double b, double *out)
{
    uint32_t shift = (uint32_t)to_int32(b) & 31u;
    switch (op) {
    case P_ADD:
        *out = a + b;
        return 1;
    case P_SUB:
        *out = a - b;
        return 1;
    case P_MUL:
        *out = a * b;
        return 1;
    case P_DIV:
        *out = a / b;
        return 1;
    case P_MOD:
        *out = fmod(a, b);
        return 1;
    case P_BIT_AND:
        *out = to_int32(a) & to_int32(b);
        return 1;
    case P_BIT_OR:
        *out = to_int32(a) | to_int32(b);
        return 1;
    case P_BIT_XOR:
        *out = to_int32(a) ^ to_int32(b);
        return 1;
    case P_SHL:
        *out = to_int32((double)((uint32_t)to_int32(a) << shift));
        return 1;
    case P_SHR: {
        int32_t v = to_int32(a);
        *out = v >= 0 ? v >> shift : ~(~v >> shift);
        return 1;
    }
    case P_USHR:
        *out = (uint32_t)to_int32(a) >> shift;
        return 1;
    default:
        return 0;
    }
}

/*
 * Stores the number that expression n gives inside a function passed to
 * map() in *out: arithmetic on the element, its index, constants and
 * charCodeAt() of a text. Returns 1, or 0 for anything else.
 */
static int map_number(clean_pass *c, uint32_t n, const map_call *call, unsigned depth, double *out)
{
    const js_node *node = &c->nodes[n];
    uint32_t object;
    double a, b;
    if (n == 0 || depth > MAX_DEPTH / 4 || !clean_spend(c, 1))
        return 0;
    if (node->type == JS_IDENTIFIER && c->names.binding[n] != 0) {
        if (c->names.binding[n] == call->element_name)
            return c->pool.items[call->element].kind == CONST_NUMBER && const_to_number(&c->pool, call->element, out);
        if (c->names.binding[n] == call->index_name) {
            *out = call->index;
            return 1;
        }
    }
    if (node->type == JS_BINARY_EXPRESSION) {
        uint32_t left = node->first;
        return map_number(c, left, call, depth + 1, &a) && map_number(c, c->nodes[left].next, call, depth + 1, &b)
               && number_operator(node->op, a, b, out);
    }
    if (clean_is_method_call(c, n, "charCodeAt", &object)) {
        size_t len;
        uint32_t at = c->nodes[node->first].next;
        uint32_t b_object = c->nodes[object].type == JS_IDENTIFIER ? c->names.binding[object] : 0;
        uint32_t v = b_object != 0 && b_object == call->element_name ? call->element : clean_value(c, object);
        a = 0;
        if (at != 0 && (c->nodes[at].next != 0 || !map_number(c, at, call, depth + 1, &a)))
            return 0;
        const uint16_t *units = v != 0 ? const_text(&c->pool, v, &len) : NULL;
        if (units == NULL || !(a >= 0 && a < (double)len) || floor(a) != a)
            return 0;
        *out = units[(size_t)a];
        return 1;
    }
    if (node->type == JS_MEMBER_EXPRESSION) {
        char key[KEY_BYTES];
        size_t len;
        uint32_t v = clean_value(c, node->first);
        if (v == 0 || !clean_key(c, n, key) || strcmp(key, "length") != 0 || const_text(&c->pool, v, &len) == NULL)
            return 0;
        *out = (double)len;
        return 1;
    }
    uint32_t v = clean_value(c, n);
    return v != 0 && c->pool.items[v].kind == CONST_NUMBER && const_to_number(&c->pool, v, out);
}

/* Returns 1 when parameter b, or 0 for none, is declared once and never assigned, otherwise 0. */
static int is_fixed_parameter(const clean_pass *c, uint32_t b)
{
    return b == 0 || (is_plain_binding(c, b) && c->names.bindings[b].writes == 0);
}

/* Returns the list that mapping list v through function f gives, when f turns numbers into characters, otherwise 0. */
static uint32_t map_list(clean_pass *c, uint32_t v, uint32_t f)
{
    size_t count = c->pool.items[v].length;
    if (!is_short_callback(c, f))
        return 0;
    uint32_t param = c->nodes[f].first;
    uint32_t second = c->nodes[param].next;
    uint32_t call = clean_returned(c, f);
    uint32_t body = c->nodes[f].last;
    if (!(c->nodes[f].flags & JS_EXPRESSION_BODY) && c->nodes[body].first != c->nodes[body].last)
        return 0;
    if (param == c->nodes[f].last || call == 0 || c->nodes[call].type != JS_CALL_EXPRESSION
        || !is_from_char_code(c, c->nodes[call].first))
        return 0;
    uint32_t code = c->nodes[c->nodes[call].first].next;
    map_call with = {.element_name = c->names.binding[param]};
    if (second != c->nodes[f].last)
        with.index_name = c->names.binding[second];
    if (code == 0 || c->nodes[code].next != 0 || !is_fixed_parameter(c, with.element_name)
        || !is_fixed_parameter(c, with.index_name))
        return 0;
    uint32_t *items = malloc((count ? count : 1) * sizeof *items);
    if (items == NULL) {
        c->failed = 1;
        return 0;
    }
    uint32_t result = 1;
    for (size_t i = 0; i < count && result != 0; i++) {
        double x;
        with.element = list_item(c, v, i);
        with.index = (double)i;
        result = with.element != 0 && map_number(c, code, &with, 0, &x);
        uint16_t unit = result ? (uint16_t)to_int32(x) : 0;
        items[i] = result ? const_units(&c->pool, &unit, 1) : 0;
        result = items[i];
    }
    if (count > 0 && result != 0)
        result = const_list(&c->pool, items, count);
    free(items);
    return count > 0 ? result : 0;
}

/* Returns the text of the characters whose codes are the arguments from node first on, or the items of list, or 0. */
static uint32_t text_of_codes(clean_pass *c, uint32_t first, uint32_t list)
{
    size_t count = list != 0 ? c->pool.items[list].length : 0;
    if (list != 0 && !spend_on(c, list))
        return 0;
    for (uint32_t a = first; list == 0 && a != 0; a = c->nodes[a].next) {
        if (clean_value(c, a) == 0)
            return 0;
        count++;
    }
    uint16_t *units = malloc((count ? count : 1) * sizeof *units);
    int ok = units != NULL;
    c->failed |= !ok;
    uint32_t a = first;
    for (size_t i = 0; ok && i < count; i++) {
        double x = 0;
        uint32_t v = list != 0 ? list_item(c, list, i) : c->value[a];
        ok = v != 0 && c->pool.items[v].kind == CONST_NUMBER && const_to_number(&c->pool, v, &x);
        units[i] = (uint16_t)to_int32(x);
        a = list != 0 ? 0 : c->nodes[a].next;
    }
    uint32_t text = ok ? const_units(&c->pool, units, count) : 0;
    free(units);
    return text;
}

/* Returns the constant that call n of String.fromCharCode gives, called directly, with a spread list or by apply(), or 0. */
static uint32_t code_call(clean_pass *c, uint32_t n)
{
    uint32_t object;
    uint32_t callee = c->nodes[n].first;
    uint32_t first = c->nodes[callee].next;
    if (is_from_char_code(c, callee)) {
        if (first != 0 && c->nodes[first].type == JS_SPREAD_ELEMENT && c->nodes[first].next == 0) {
            uint32_t v = clean_value(c, c->nodes[first].first);
            return v != 0 && c->pool.items[v].kind == CONST_LIST ? text_of_codes(c, 0, v) : 0;
        }
        return first != 0 ? text_of_codes(c, first, 0) : 0;
    }
    uint8_t type = c->nodes[first].type;
    if (clean_is_method_call(c, n, "apply", &object) && is_from_char_code(c, object) && clean_child(c, n, 3) == 0
        && (type == JS_IDENTIFIER || type == JS_THIS_EXPRESSION
            || (type == JS_LITERAL && c->nodes[first].op != JS_LIT_STRING))) {
        uint32_t v = clean_value(c, c->nodes[first].next);
        return v != 0 && c->pool.items[v].kind == CONST_LIST ? text_of_codes(c, 0, v) : 0;
    }
    return 0;
}

/* Returns text v with the arguments from node a on added to it, as concat() does, or 0. */
static uint32_t concat_texts(clean_pass *c, uint32_t v, uint32_t a)
{
    for (; a != 0 && v != 0; a = c->nodes[a].next)
        v = const_join(&c->pool, v, clean_value(c, a));
    return v;
}

/* Returns the list of the items of list v and of those of the lists among the arguments from node a on, or 0. */
static uint32_t concat_lists(clean_pass *c, uint32_t v, uint32_t a)
{
    for (; a != 0 && v != 0; a = c->nodes[a].next) {
        uint32_t w = clean_value(c, a);
        if (w == 0 || c->pool.items[w].kind != CONST_LIST)
            return 0;
        size_t left = c->pool.items[v].length;
        size_t right = c->pool.items[w].length;
        if (!spend_on(c, v) || !spend_on(c, w))
            return 0;
        uint32_t *items = malloc((left + right ? left + right : 1) * sizeof *items);
        if (items == NULL) {
            c->failed = 1;
            return 0;
        }
        if (left > 0)
            memcpy(items, c->pool.list + c->pool.items[v].a, left * sizeof *items);
        if (right > 0)
            memcpy(items + left, c->pool.list + c->pool.items[w].a, right * sizeof *items);
        v = const_list(&c->pool, items, left + right);
        free(items);
    }
    return v;
}

/* Returns the constant that call n gives when it is a text or list method on a constant, or 0. */
static uint32_t method_call(clean_pass *c, uint32_t n)
{
    uint32_t callee = c->nodes[n].first;
    uint32_t object = c->nodes[callee].first;
    uint32_t first = c->nodes[callee].next;
    char key[KEY_BYTES];
    if (c->nodes[callee].type != JS_MEMBER_EXPRESSION || ((c->nodes[callee].flags | c->nodes[n].flags) & JS_OPTIONAL)
        || !clean_key(c, callee, key))
        return 0;
    int is_join = strcmp(key, "join") == 0;
    int is_map = strcmp(key, "map") == 0;
    int is_split = strcmp(key, "split") == 0;
    int is_reverse = strcmp(key, "reverse") == 0;
    int is_concat = strcmp(key, "concat") == 0;
    if (!is_join && !is_map && !is_split && !is_reverse && !is_concat)
        return code_call(c, n);
    uint32_t v = clean_value(c, object);
    if (v == 0)
        return 0;
    uint8_t kind = c->pool.items[v].kind;
    int is_list = kind == CONST_LIST || kind == CONST_CHARS;
    int is_text = const_is_text(&c->pool, v);
    if (!is_text && !spend_on(c, v))
        return 0;
    if (is_concat)
        return is_text ? concat_texts(c, v, first) : kind == CONST_LIST ? concat_lists(c, v, first) : 0;
    if (first != 0 && c->nodes[first].next != 0)
        return 0;
    if (is_split && is_text && first != 0) {
        uint32_t s = clean_value(c, first);
        return s != 0 && const_is_text(&c->pool, s) ? split_text(c, v, s) : 0;
    }
    if (is_map && is_list)
        return map_list(c, v, first);
    if (is_reverse && is_list && first == 0) {
        if (c->nodes[object].type == JS_IDENTIFIER && c->names.bindings[c->names.binding[object]].uses != 1)
            return 0;
        if (kind == CONST_CHARS)
            return const_chars(&c->pool, c->pool.items[v].a, !c->pool.items[v].reversed);
        size_t count = c->pool.items[v].length;
        uint32_t *items = malloc((count ? count : 1) * sizeof *items);
        for (size_t i = 0; items != NULL && i < count; i++)
            items[i] = list_item(c, v, count - 1 - i);
        uint32_t r = items != NULL ? const_list(&c->pool, items, count) : 0;
        c->failed |= items == NULL;
        free(items);
        return r;
    }
    if (is_join && is_list) {
        const uint16_t comma = ',';
        uint32_t s = first != 0 ? clean_value(c, first) : const_units(&c->pool, &comma, 1);
        return s != 0 && const_is_text(&c->pool, s) ? join_list(c, v, s) : 0;
    }
    return 0;
}

/*
 * Works out n = left + right. When only the end of it is known, n keeps
 * that as its tail: link is the part before and value the text after it, or
 * 0 while that is just the right operand. Two such pieces in a row become
 * one, which needs the part before to be a string, or the first piece.
 */
static void evaluate_plus(clean_pass *c, uint32_t n, uint32_t left, uint32_t right)
{
    const_pool *pool = &c->pool;
    int known_left = is_constant(c, left);
    int known_right = is_constant(c, right);
    uint8_t either = (uint8_t)((c->state[left] | c->state[right]) & NODE_STRING);
    if (known_left && known_right) {
        uint32_t a = clean_value(c, left);
        uint32_t b = clean_value(c, right);
        double x, y;
        if (a != 0 && b != 0 && pool->items[a].kind == CONST_NUMBER && pool->items[b].kind == CONST_NUMBER) {
            const_to_number(pool, a, &x);
            const_to_number(pool, b, &y);
            clean_set_value(c, n, const_number(pool, x + y), FROM_JOIN);
            return;
        }
        uint32_t joined = a != 0 && b != 0 && (const_is_text(pool, a) || const_is_text(pool, b))
                              ? const_join(pool, a, b) : 0;
        if (joined != 0) {
            clean_set_value(c, n, joined, FROM_JOIN);
            return;
        }
    }
    c->state[n] |= either;
    if (!known_right)
        return;
    uint32_t end = 0;
    if ((c->state[left] & NODE_TAIL) && (c->state[left] & NODE_STRING)) {
        uint32_t before = c->value[left];
        if (before == 0)
            before = clean_value(c, c->action[left] == ACT_OPERATOR ? clean_child(c, left, 2)
                                                                   : c->nodes[c->nodes[left].first].next);
        uint32_t after = clean_value(c, right);
        end = before != 0 && after != 0 ? const_join(pool, before, after) : 0;
    }
    if (end != 0) {
        c->link[n] = c->link[left];
        c->value[n] = end;
        c->action[n] = ACT_TAIL;
    } else {
        uint32_t v = c->state[right] & NODE_STRING ? 1 : clean_value(c, right);
        if (v == 0 || (!(c->state[right] & NODE_STRING) && !(c->state[left] & NODE_STRING)))
            return;
        if (!(c->state[right] & NODE_STRING) && const_as_text(pool, v) == 0)
            return;
        c->link[n] = left;
        c->value[n] = 0;
    }
    c->state[n] |= NODE_TAIL;
}

void clean_operator(clean_pass *c, uint32_t n, uint8_t op, uint32_t left, uint32_t right)
{
    double a, b, x;
    if ((c->state[left] & c->state[right] & NODE_PURE) && op != W_IN && op != W_INSTANCEOF)
        c->state[n] |= NODE_PURE;
    if (op == P_ADD) {
        evaluate_plus(c, n, left, right);
        return;
    }
    if (op == P_AND || op == P_OR || op == P_NULLISH || op == P_POW || !is_constant(c, left) || !is_constant(c, right))
        return;
    uint32_t v = clean_value(c, left);
    uint32_t w = clean_value(c, right);
    if (v != 0 && w != 0 && clean_number(c, v, &a) && clean_number(c, w, &b)
        && number_operator(op, a, b, &x))
        clean_set_value(c, n, const_number(&c->pool, x), FROM_JOIN);
}

/* Returns 1 when all children of node n have no effect when they run, otherwise 0. */
static int children_pure(const clean_pass *c, uint32_t n)
{
    for (uint32_t child = c->nodes[n].first; child != 0; child = c->nodes[child].next)
        if (!(c->state[child] & NODE_PURE) && c->nodes[child].type != JS_NONE)
            return 0;
    return 1;
}

/* Works out a unary expression. */
static void evaluate_unary(clean_pass *c, uint32_t n)
{
    const js_node *node = &c->nodes[n];
    double x;
    if (node->op != W_DELETE && (c->state[node->first] & NODE_PURE))
        c->state[n] |= NODE_PURE;
    if (node->op == W_TYPEOF)
        c->state[n] |= NODE_STRING;
    if ((node->op != P_SUB && node->op != P_ADD && node->op != P_TILDE) || !is_constant(c, node->first))
        return;
    uint32_t v = clean_value(c, node->first);
    if (v == 0 || !clean_number(c, v, &x))
        return;
    x = node->op == P_SUB ? -x : node->op == P_TILDE ? ~to_int32(x) : x;
    clean_set_value(c, n, const_number(&c->pool, x), FROM_JOIN);
}

/*
 * Works out a template literal, whose text is known when all of its
 * expressions are. It is written as it stands unless it becomes part of a
 * longer text. One behind a tag is an argument of that function, no text.
 */
static void evaluate_template(clean_pass *c, uint32_t n)
{
    uint32_t p = c->names.parent[n];
    if (c->nodes[p].type == JS_TAGGED_TEMPLATE_EXPRESSION && c->nodes[p].first != n)
        return;
    c->state[n] |= NODE_STRING;
    if (is_plain_template(c, n)) {
        c->state[n] |= NODE_CONST | NODE_PURE;
        return;
    }
    for (uint32_t e = c->nodes[n].first; e != 0; e = c->nodes[e].next)
        if (c->nodes[e].type != JS_TEMPLATE_ELEMENT && !is_constant(c, e))
            return;
    uint32_t v = const_units(&c->pool, NULL, 0);
    for (uint32_t e = c->nodes[n].first; e != 0 && v != 0; e = c->nodes[e].next) {
        const js_node *piece = &c->nodes[e];
        uint32_t w = piece->type == JS_TEMPLATE_ELEMENT
                         ? const_literal(&c->pool, c->src + piece->start, piece->end - piece->start, 1)
                         : clean_value(c, e);
        v = w != 0 ? const_join(&c->pool, v, w) : 0;
    }
    clean_set_value(c, n, v, FROM_JOIN);
    c->action[n] = ACT_KEEP;
}

/* Returns the number that member expression n reads from an object literal of numbers, as in {a: 5}.a, or 0. */
static uint32_t literal_number(clean_pass *c, uint32_t n)
{
    char key[KEY_BYTES], other[KEY_BYTES];
    uint32_t found = 0;
    unsigned count = 0;
    if (!clean_key(c, n, key))
        return 0;
    for (uint32_t p = c->nodes[c->nodes[n].first].first; p != 0; p = c->nodes[p].next, count++) {
        uint32_t v = c->nodes[p].type == JS_PROPERTY && !(c->nodes[p].flags & JS_SHORTHAND) && count < MAX_ITEMS
                         ? clean_value(c, c->nodes[c->nodes[p].first].next) : 0;
        if (v == 0 || c->pool.items[v].kind != CONST_NUMBER || !clean_key(c, p, other))
            return 0;
        if (strcmp(key, other) == 0)
            found = v;
    }
    return found;
}

/* Works out a member expression that reads a constant from a lookup object, or a number from an object literal. */
static void evaluate_member(clean_pass *c, uint32_t n)
{
    if (c->names.use[n] == USE_WRITE)
        return;
    if (c->nodes[c->nodes[n].first].type == JS_OBJECT_EXPRESSION)
        clean_set_value(c, n, literal_number(c, n), FROM_LOOKUP);
    if (c->nodes[c->nodes[n].first].type != JS_IDENTIFIER)
        return;
    uint32_t e = clean_find_entry(c, n);
    if (e == 0 || (c->entries[e].kind != ENTRY_TEXT && c->entries[e].kind != ENTRY_NUMBER))
        return;
    int is_lookup = c->objects[c->entries[e].object].is_lookup;
    c->entries[e].used = 1;
    clean_set_value(c, n, clean_value(c, c->entries[e].node), FROM_LOOKUP);
    if (!is_lookup)
        c->action[n] = ACT_KEEP;
}

/* Works out node n after its children: its flags, and its constant or how it is to be written where that is known. */
static void evaluate_node(clean_pass *c, uint32_t n)
{
    const js_node *node = &c->nodes[n];
    uint32_t left = node->first;
    c->state[n] |= NODE_SEEN;
    switch (node->type) {
    case JS_LITERAL:
        c->state[n] |= NODE_PURE;
        if (node->op == JS_LIT_STRING)
            c->state[n] |= NODE_CONST | NODE_STRING;
        else if (node->op == JS_LIT_NUMBER)
            c->state[n] |= NODE_CONST;
        break;
    case JS_IDENTIFIER:
    case JS_THIS_EXPRESSION:
    case JS_FUNCTION_EXPRESSION:
    case JS_ARROW_FUNCTION_EXPRESSION:
        c->state[n] |= NODE_PURE;
        break;
    case JS_TEMPLATE_LITERAL:
        evaluate_template(c, n);
        break;
    case JS_ARRAY_EXPRESSION:
    case JS_OBJECT_EXPRESSION:
    case JS_PROPERTY:
    case JS_CONDITIONAL_EXPRESSION:
        if (children_pure(c, n))
            c->state[n] |= NODE_PURE;
        break;
    case JS_UNARY_EXPRESSION:
        evaluate_unary(c, n);
        break;
    case JS_BINARY_EXPRESSION:
    case JS_LOGICAL_EXPRESSION:
        clean_operator(c, n, node->op, left, c->nodes[left].next);
        break;
    case JS_MEMBER_EXPRESSION:
        evaluate_member(c, n);
        break;
    case JS_CALL_EXPRESSION:
        if (c->turn_count < MAX_TURNS && clean_is_turn(c, n))
            c->turns[c->turn_count++] = n;
        if (!clean_decode_call(c, n) && !clean_lookup_call(c, n))
            clean_set_value(c, n, method_call(c, n), FROM_JOIN);
        break;
    default:
        break;
    }
}

/*
 * Notes that the variable s (len bytes) that is visible at node n is named
 * in an eval text, or for arguments that every function around n may change
 * its parameters. Returns 1 when that was not known yet, otherwise 0.
 */
static int note_eval_name(clean_pass *c, uint32_t n, const unsigned char *s, size_t len)
{
    js_names *names = &c->names;
    int news = 0;
    int is_arguments = len == 9 && memcmp(s, "arguments", len) == 0;
    for (uint32_t scope = names->scope[n]; scope != 0; scope = names->scopes[scope].parent) {
        if (is_arguments) {
            news |= !names->scopes[scope].has_arguments;
            names->scopes[scope].has_arguments = 1;
        }
        for (uint32_t b = names->scopes[scope].first; b != 0; b = names->bindings[b].next) {
            const js_node *node = &c->nodes[names->bindings[b].node];
            if (!clean_spend(c, 1))
                return 0;
            if (node->end - node->start != len || memcmp(c->src + node->start, s, len) != 0)
                continue;
            news |= !c->info[b].in_eval;
            c->info[b].in_eval = 1;
            return news;
        }
    }
    return news;
}

/* Returns 1 when a byte can be part of a name, otherwise 0. */
static int is_name_byte(unsigned char b)
{
    return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '$' || b >= 0x80;
}

/*
 * Looks at the constant text a that call n runs as code and notes the
 * variables around the call that it names, anywhere, since the text can
 * hold strings that are run in turn. An escape such as \u0078 can stand for
 * any name, so then nothing is certain any more. Returns 1 when this
 * brought something new, otherwise 0.
 */
static int read_eval(clean_pass *c, uint32_t n, uint32_t a)
{
    out_buffer text = {0};
    int news = 0;
    uint32_t v = clean_value(c, a);
    if (v == 0 || !const_is_text(&c->pool, v) || !spend_on(c, v))
        return 0;
    const_write_utf8(&c->pool, v, &text);
    c->failed |= text.failed || c->pool.failed;
    for (size_t i = 0; i < text.len && !c->failed && !c->limit;) {
        size_t start = i;
        while (i < text.len && is_name_byte(text.data[i]))
            i++;
        if (i > start)
            news |= note_eval_name(c, n, text.data + start, i - start);
        else if (text.data[i++] == '\\' && i < text.len && (text.data[i] == 'u' || text.data[i] == 'x')
                 && !c->names.has_with)
            news = c->names.has_with = 1;
    }
    free(text.data);
    return news;
}

/* Reads every constant text that is run by eval() or made a function by Function(). Returns 1 when that brought news. */
static int read_evals(clean_pass *c)
{
    int news = 0;
    for (uint32_t n = 1; n < c->names.node_count && !c->failed && !c->limit; n++) {
        uint8_t type = c->nodes[n].type;
        uint32_t callee = c->nodes[n].first;
        if (type != JS_CALL_EXPRESSION && type != JS_NEW_EXPRESSION)
            continue;
        uint32_t called = c->nodes[callee].type == JS_SEQUENCE_EXPRESSION ? c->nodes[callee].last : callee;
        if (!clean_is_global(c, called, "eval") && !clean_is_global(c, called, "Function"))
            continue;
        for (uint32_t a = c->nodes[callee].next; a != 0; a = c->nodes[a].next)
            news |= read_eval(c, n, a);
    }
    return news;
}

void clean_start_again(clean_pass *c)
{
    size_t nodes = c->names.node_count;
    for (size_t n = 0; n < nodes; n++)
        c->state[n] &= NODE_FUNCTION;
    memset(c->value, 0, nodes * sizeof *c->value);
    memset(c->link, 0, nodes * sizeof *c->link);
    memset(c->action, 0, nodes * sizeof *c->action);
    memset(c->op, 0, nodes * sizeof *c->op);
    memset(c->first_call, 0, c->names.scope_count * sizeof *c->first_call);
    for (uint32_t b = 0; b < c->names.binding_count; b++)
        c->info[b] = (binding_info){.in_eval = c->info[b].in_eval};
    free(c->buckets);
    c->buckets = NULL;
    c->object_count = 1;
    c->entry_count = 1;
    c->group_count = 1;
    c->turn_count = 0;
    for (uint32_t d = 1; d < c->decoder_count; d++) {
        binding_info *info = &c->info[c->decoders[d].binding];
        info->call = c->decoders[d].call;
        info->call_state = KNOWN_YES;
    }
}

void clean_evaluate(clean_pass *c)
{
    const js_names *names = &c->names;
    for (unsigned round = 0; !c->guessing && read_evals(c) && !c->failed && !c->limit; round++) {
        if (round == EVAL_ROUNDS)
            c->names.has_with = 1;
        clean_start_again(c);
    }
    for (uint32_t i = 0; i <= names->rank[names->root] && !c->failed && !c->limit; i++) {
        if (!(c->state[names->order[i]] & NODE_SEEN))
            evaluate_node(c, names->order[i]);
        c->failed |= c->pool.failed;
        c->limit |= c->pool.full;
    }
}
