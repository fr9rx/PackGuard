#include "clean_pass.h"

#include "jslex.h"

#include <math.h>
#include <stdlib.h>
#include <string.h>

#define MAX_ARGUMENTS 16u
#define NUMBER_UNITS 40u
#define MAX_CALLERS 4u
#define SUM_LETTERS 8u
#define UNDECODABLE UINT32_MAX

typedef enum {
    STEP_NUMBER,
    STEP_PARSE,
    STEP_NEGATE,
    STEP_OPERATOR
} step_kind;

/* One step of a checksum in postfix order: a number, parseInt() of a decoder call, a sign change or an operator. */
typedef struct {
    double number;
    uint32_t decoder;
    uint32_t index;
    uint32_t stream;
    uint8_t kind;
    uint8_t op;
} checksum_step;

/* A checksum ready to be worked out for any rotation: its steps, and the RC4 stream of every key in it. */
typedef struct {
    checksum_step *steps;
    uint32_t count;
    uint32_t cap;
    unsigned char (*streams)[NUMBER_UNITS];
    uint32_t stream_count;
    uint32_t stream_cap;
    double *stack;
    uint32_t parses;
} checksum;

/* A number made of one argument of a function plus add (none if negative), whether a text will do for it, and is made one. */
typedef struct {
    double add;
    int argument;
    int text_works;
    int is_converted;
} shifted;

int clean_is_turn(clean_pass *c, uint32_t n)
{
    uint32_t to, from;
    if (!clean_is_method_call(c, n, "push", &to) || c->nodes[to].type != JS_IDENTIFIER)
        return 0;
    uint32_t moved = c->nodes[c->nodes[n].first].next;
    return moved != 0 && c->nodes[moved].next == 0 && clean_is_method_call(c, moved, "shift", &from)
           && c->nodes[from].type == JS_IDENTIFIER && c->names.binding[from] == c->names.binding[to]
           && c->names.binding[to] != 0;
}

/* Returns the number of parameter b among those of function f, or -1 when it is none of the first MAX_ARGUMENTS. */
static int argument_number(const clean_pass *c, uint32_t b, uint32_t f)
{
    uint32_t p = c->nodes[f].first;
    if (c->nodes[f].flags & JS_HAS_NAME)
        p = c->nodes[p].next;
    for (int i = 0; p != c->nodes[f].last && i < (int)MAX_ARGUMENTS; p = c->nodes[p].next, i++)
        if (p == c->names.bindings[b].node)
            return i;
    return -1;
}

static int read_shifted(clean_pass *c, uint32_t n, uint32_t f, unsigned depth, shifted *out);

/*
 * Reads what parameter b of function f, number index of them, holds after
 * the one assignment that changes it, as in i = i - 0x1a2, into *out.
 * Returns 1, or 0 when it is changed in any other way.
 */
static int read_adjusted(clean_pass *c, uint32_t b, int index, uint32_t f, unsigned depth, shifted *out)
{
    const js_names *names = &c->names;
    uint32_t u = names->bindings[b].first_use;
    while (u != 0 && names->use[u] != USE_WRITE && clean_spend(c, 1))
        u = names->next_use[u];
    uint32_t a = names->parent[u];
    if (u == 0 || c->nodes[a].type != JS_ASSIGNMENT_EXPRESSION || js_function_around(names, a) != f)
        return 0;
    uint32_t right = c->nodes[u].next;
    uint32_t left = c->nodes[right].first;
    uint8_t op = c->nodes[a].op == P_SUB_ASSIGN ? P_SUB : c->nodes[a].op == P_ADD_ASSIGN ? P_ADD : 0;
    if (c->nodes[a].op == P_ASSIGN) {
        op = c->nodes[right].type == JS_BINARY_EXPRESSION ? c->nodes[right].op : 0;
        if (c->nodes[left].type != JS_IDENTIFIER || names->binding[left] != b)
            return 0;
        right = c->nodes[left].next;
    }
    shifted by;
    if ((op != P_SUB && op != P_ADD) || !read_shifted(c, right, f, depth + 1, &by) || by.argument >= 0)
        return 0;
    *out = (shifted){.add = op == P_SUB ? -by.add : by.add, .argument = index, .text_works = op == P_SUB,
                     .is_converted = op == P_SUB};
    return 1;
}

/*
 * Reads expression n inside function f as a number that is a constant, or
 * an argument of f with constants added or taken away, into *out; n can be
 * the assignment that does this to the argument. Returns 1, or 0 when it is
 * anything else.
 */
static int read_shifted(clean_pass *c, uint32_t n, uint32_t f, unsigned depth, shifted *out)
{
    const js_node *node = &c->nodes[n];
    if (n == 0 || depth > MAX_DEPTH / 2 || !clean_spend(c, 1))
        return 0;
    uint32_t v = clean_value(c, n);
    if (v != 0) {
        *out = (shifted){.argument = -1, .text_works = 1};
        return clean_number(c, v, &out->add);
    }
    if (node->type == JS_ASSIGNMENT_EXPRESSION && c->nodes[node->first].type == JS_IDENTIFIER) {
        n = node->first;
        node = &c->nodes[n];
    }
    if (node->type == JS_IDENTIFIER) {
        uint32_t b = c->names.binding[n];
        const js_binding *binding = &c->names.bindings[b];
        if (b == 0 || binding->flags != 0)
            return 0;
        if (binding->kind != USE_PARAM)
            return read_shifted(c, clean_initial(c, b), f, depth + 1, out);
        int index = argument_number(c, b, f);
        if (index >= 0 && binding->writes == 1)
            return read_adjusted(c, b, index, f, depth, out);
        *out = (shifted){.argument = index, .text_works = 1};
        return index >= 0 && binding->writes == 0;
    }
    shifted a, b;
    if (node->type != JS_BINARY_EXPRESSION || (node->op != P_ADD && node->op != P_SUB)
        || !read_shifted(c, node->first, f, depth + 1, &a)
        || !read_shifted(c, c->nodes[node->first].next, f, depth + 1, &b) || (a.argument >= 0 && b.argument >= 0)
        || (b.argument >= 0 && node->op == P_SUB))
        return 0;
    *out = (shifted){.add = node->op == P_SUB ? a.add - b.add : a.add + b.add,
                     .argument = a.argument >= 0 ? a.argument : b.argument,
                     .text_works = node->op == P_SUB && a.text_works,
                     .is_converted = node->op == P_SUB};
    return 1;
}

/* Returns argument number index of call n, or 0 when it is not there or hidden behind a spread one. */
static uint32_t call_argument(const clean_pass *c, uint32_t n, int index)
{
    uint32_t a = c->nodes[c->nodes[n].first].next;
    for (; a != 0 && c->nodes[a].type != JS_SPREAD_ELEMENT; a = c->nodes[a].next)
        if (index-- == 0)
            return a;
    return 0;
}

/*
 * Returns 1 when working out argument a of a call does nothing but give its
 * value. A change of a parameter that is used nowhere else, as in f(i -= 5),
 * is fine too.
 */
static int is_plain_argument(clean_pass *c, uint32_t a)
{
    const js_node *node = &c->nodes[a];
    if (node->type != JS_ASSIGNMENT_EXPRESSION || c->nodes[node->first].type != JS_IDENTIFIER)
        return clean_is_plain(c, a);
    uint32_t b = c->names.binding[node->first];
    return b != 0 && c->names.bindings[b].kind == USE_PARAM
           && c->names.bindings[b].uses == (node->op == P_ASSIGN ? 2u : 1u) && clean_is_plain(c, c->nodes[node->first].next);
}

/*
 * Works out what calling function f gives when all it does is to call
 * another one that ends in a decoder, with its own arguments in any order
 * and constants added to the index. Returns 1, or 0 when it is no such
 * wrapper.
 */
static int read_wrapper(clean_pass *c, uint32_t f, call_target *out)
{
    uint32_t call = clean_returned(c, f);
    uint32_t callee = c->nodes[call].first;
    call_target inner;
    shifted index;
    if (call == 0 || c->nodes[call].type != JS_CALL_EXPRESSION || c->nodes[callee].type != JS_IDENTIFIER
        || !clean_has_plain_parameters(c, f) || !clean_call_target(c, c->names.binding[callee], &inner))
        return 0;
    for (uint32_t a = c->nodes[callee].next; a != 0; a = c->nodes[a].next)
        if (!is_plain_argument(c, a))
            return 0;
    *out = inner;
    if (inner.index_arg >= 0) {
        if (!read_shifted(c, call_argument(c, call, inner.index_arg), f, 0, &index))
            return 0;
        out->index_arg = index.argument;
        out->add = inner.add + index.add;
        out->text_index = inner.text_index && index.text_works;
    }
    if (inner.key_arg >= 0) {
        uint32_t key = call_argument(c, call, inner.key_arg);
        uint32_t b = c->nodes[key].type == JS_IDENTIFIER ? c->names.binding[key] : 0;
        out->key_arg = -1;
        out->key = 0;
        if (b != 0 && c->names.bindings[b].kind == USE_PARAM && c->names.bindings[b].writes == 0)
            out->key_arg = argument_number(c, b, f);
        else if (key != 0)
            out->key = clean_value(c, key);
    }
    return 1;
}

int clean_call_target(clean_pass *c, uint32_t b, call_target *out)
{
    if (b == 0 || c->decoder_count <= 1)
        return 0;
    binding_info *info = &c->info[b];
    if (info->call_state == KNOWN_NOT_YET) {
        if (c->depth >= MAX_DEPTH)
            return 0;
        info->call_state = KNOWN_BUSY;
        c->depth++;
        uint32_t f = clean_function(c, b);
        uint32_t source = f != 0 ? 0 : clean_initial(c, b);
        if (source == 0 && f == 0 && c->names.bindings[b].writes == 0)
            source = clean_argument(c, b);
        int known = f != 0 ? read_wrapper(c, f, &info->call) : 0;
        if (source != 0 && c->nodes[source].type == JS_IDENTIFIER)
            known = clean_call_target(c, c->names.binding[source], &info->call);
        c->depth--;
        info->call_state = known ? KNOWN_YES : KNOWN_NO;
    }
    if (info->call_state != KNOWN_YES)
        return 0;
    *out = info->call;
    return 1;
}

/*
 * Works out which entry call n reads through which decoder, with which key
 * (0 without one). Returns 1, or 0 when it is no such call or an argument
 * is not constant.
 */
static int read_call(clean_pass *c, uint32_t n, uint32_t *decoder, double *index, uint32_t *key)
{
    uint32_t callee = c->nodes[n].first;
    call_target t;
    if (c->nodes[n].type != JS_CALL_EXPRESSION || (c->nodes[n].flags & JS_OPTIONAL)
        || c->nodes[callee].type != JS_IDENTIFIER || !clean_call_target(c, c->names.binding[callee], &t)
        || !clean_reaches(c, c->names.binding[callee], callee))
        return 0;
    *decoder = t.decoder;
    *index = t.add;
    *key = t.key;
    if (t.index_arg >= 0) {
        double x;
        uint32_t v = clean_value(c, call_argument(c, n, t.index_arg));
        if (v == 0 || (!t.text_index && c->pool.items[v].kind != CONST_NUMBER) || !clean_number(c, v, &x))
            return 0;
        *index += x;
    }
    if (t.key_arg >= 0)
        *key = clean_value(c, call_argument(c, n, t.key_arg));
    return 1;
}

/* Returns 1 when call n runs before the code that rotates table t does, because it stands before it, otherwise 0. */
static int is_before_rotation(const clean_pass *c, uint32_t n, uint32_t t)
{
    uint32_t code = c->tables[t].rotation;
    return code != 0 && c->nodes[n].start < c->nodes[code].start
           && js_function_around(&c->names, n) == js_function_around(&c->names, code);
}

/* Returns what base64 makes of entry number index of the table of decoder d, or 0; RC4 is not undone. */
static uint32_t decoded_entry(clean_pass *c, table_decoder *d, uint32_t index)
{
    const string_table *t = &c->tables[d->table];
    uint32_t raw = c->pool.list[c->pool.items[t->list].a + index];
    if (!d->is_encoded)
        return raw;
    if (d->decoded == NULL) {
        d->decoded = calloc(t->count, sizeof *d->decoded);
        if (d->decoded == NULL) {
            c->failed = 1;
            return 0;
        }
    }
    if (d->decoded[index] == 0) {
        uint32_t v = const_base64(&c->pool, raw, d->lower_first);
        d->decoded[index] = v != 0 ? v : UNDECODABLE;
    }
    return d->decoded[index] != UNDECODABLE ? d->decoded[index] : 0;
}

/*
 * Returns 1 when text v is a number followed by a few letters, as the tool
 * makes them up for its checksum, otherwise 0.
 */
static int is_sum_text(clean_pass *c, uint32_t v)
{
    size_t len;
    size_t digits = 0;
    const uint16_t *units = const_text(&c->pool, v, &len);
    while (units != NULL && digits < len && units[digits] >= '0' && units[digits] <= '9')
        digits++;
    if (units == NULL || digits == 0 || len - digits > SUM_LETTERS)
        return 0;
    for (size_t i = digits; i < len; i++)
        if (!((units[i] >= 'a' && units[i] <= 'z') || (units[i] >= 'A' && units[i] <= 'Z')))
            return 0;
    return 1;
}

int clean_decode_call(clean_pass *c, uint32_t n)
{
    uint32_t decoder, key;
    double index;
    if (!read_call(c, n, &decoder, &index, &key))
        return 0;
    for (uint32_t a = c->nodes[c->nodes[n].first].next; a != 0; a = c->nodes[a].next) {
        uint32_t given = clean_value(c, a);
        if (given == 0 || !clean_is_short(c, given))
            return 0;
    }
    table_decoder *d = &c->decoders[decoder];
    const string_table *t = &c->tables[d->table];
    if (!t->solved || !(index >= 0 && index < t->count) || floor(index) != index || is_before_rotation(c, n, d->table))
        return 0;
    uint32_t entry = (uint32_t)(((uint64_t)index + t->shift) % t->count);
    uint32_t v = decoded_entry(c, d, entry);
    if (v != 0 && d->is_rc4)
        v = key != 0 && const_is_text(&c->pool, key) ? const_rc4(&c->pool, v, key) : 0;
    clean_set_value(c, n, v, FROM_TABLE);
    if (v != 0 && (t->rotation == 0 || !js_is_inside(&c->names, n, t->rotation) || is_sum_text(c, v)))
        t->used[entry] = 1;
    return v != 0;
}

uint32_t clean_unused_text(clean_pass *c, uint32_t t, uint32_t index)
{
    const string_table *table = &c->tables[t];
    uint32_t v = c->pool.list[c->pool.items[table->list].a + index];
    if (table->used[index] || c->pool.items[v].length <= UNUSED_TEXT)
        return 0;
    for (uint32_t d = 1; d < c->decoder_count; d++) {
        uint32_t decoded = c->decoders[d].table == t && !c->decoders[d].is_rc4 ? decoded_entry(c, &c->decoders[d], index) : 0;
        if (decoded != 0)
            return decoded;
    }
    return v;
}

/* Returns the list of texts that expression n is, with at least one text and nothing else in it, or 0. */
static uint32_t text_list(clean_pass *c, uint32_t n)
{
    uint32_t v = clean_value(c, n);
    if (v == 0 || c->pool.items[v].kind != CONST_LIST || c->pool.items[v].length == 0)
        return 0;
    for (size_t i = 0; i < c->pool.items[v].length; i++)
        if (!const_is_text(&c->pool, c->pool.list[c->pool.items[v].a + i]))
            return 0;
    return v;
}

/*
 * Returns the array literal that function f, called for the string table,
 * keeps in a variable of its own and gives back every time because it
 * replaces itself by a function that does and ends by calling that one, or
 * 0 when f is anything else.
 */
static uint32_t table_array(clean_pass *c, uint32_t f, uint32_t b)
{
    const js_names *names = &c->names;
    uint32_t u = names->bindings[b].first_use;
    while (u != 0 && names->use[u] != USE_WRITE)
        u = names->next_use[u];
    uint32_t a = names->parent[u];
    if (u == 0 || names->bindings[b].writes != 1 || !js_is_inside(names, u, f)
        || c->nodes[a].type != JS_ASSIGNMENT_EXPRESSION || c->nodes[a].op != P_ASSIGN)
        return 0;
    uint32_t g = c->nodes[u].next;
    uint8_t type = c->nodes[g].type;
    uint32_t first = c->nodes[g].flags & JS_HAS_NAME ? c->nodes[c->nodes[g].first].next : c->nodes[g].first;
    if ((type != JS_FUNCTION_EXPRESSION && type != JS_ARROW_FUNCTION_EXPRESSION) || first != c->nodes[g].last)
        return 0;
    uint32_t kept = clean_returned(c, g);
    uint32_t v = c->nodes[kept].type == JS_IDENTIFIER ? names->binding[kept] : 0;
    uint32_t init = v != 0 ? clean_initial(c, v) : 0;
    uint32_t last = c->nodes[c->nodes[f].last].last;
    uint32_t result = c->nodes[last].type == JS_RETURN_STATEMENT ? c->nodes[last].first : 0;
    if (c->nodes[result].type == JS_SEQUENCE_EXPRESSION)
        result = c->nodes[result].last;
    if (c->nodes[result].type != JS_CALL_EXPRESSION || c->nodes[c->nodes[result].first].next != 0
        || (c->nodes[result].first != a && names->binding[c->nodes[result].first] != b))
        return 0;
    return init != 0 && js_is_inside(names, init, f) && names->bindings[v].uses == 1 ? init : 0;
}

/* Adds a string table held by binding b as list, written at node array, and returns its index, or 0 if memory runs out. */
static uint32_t add_table(clean_pass *c, uint32_t b, uint32_t list, uint32_t array, int is_function)
{
    void *tables = c->tables;
    if (clean_grow(c, &tables, &c->table_cap, c->table_count, sizeof *c->tables) != 0)
        return 0;
    c->tables = tables;
    string_table t = {.binding = b, .array = array, .list = list, .count = (uint32_t)c->pool.items[list].length,
                      .is_function = is_function, .declaration = clean_declaration(c, b), .reason = CLEAN_NO_DECODER};
    t.used = calloc(t.count, 1);
    if (t.used == NULL) {
        c->failed = 1;
        return 0;
    }
    c->tables[c->table_count] = t;
    return c->table_count++;
}

/* Returns the binding that names function f: its own name, the variable it is the value of, or the one it is assigned to. */
static uint32_t name_of_function(const clean_pass *c, uint32_t f)
{
    uint32_t p = c->names.parent[f];
    uint32_t left = c->nodes[p].first;
    if (c->nodes[f].type == JS_FUNCTION_DECLARATION)
        return c->nodes[f].flags & JS_HAS_NAME ? c->names.binding[c->nodes[f].first] : 0;
    if (left != f && c->nodes[left].type == JS_IDENTIFIER
        && (c->nodes[p].type == JS_VARIABLE_DECLARATOR
            || (c->nodes[p].type == JS_ASSIGNMENT_EXPRESSION && c->nodes[p].op == P_ASSIGN)))
        return c->names.binding[left];
    return 0;
}

/*
 * Finds out from the code of decoder d, declared at node n, how it decodes:
 * the alphabet it holds tells of base64 and its order, and an XOR of RC4.
 * is_exact is set when it does nothing but look the text up, in one go.
 */
static void read_encoding(clean_pass *c, table_decoder *d, uint32_t n)
{
    static const char lower[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/";
    static const char upper[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    const js_names *names = &c->names;
    int has_xor = 0;
    d->is_exact = 1;
    if (!clean_spend(c, names->rank[n] - names->low[n]))
        return;
    for (uint32_t i = names->low[n]; i < names->rank[n]; i++) {
        uint32_t m = names->order[i];
        const js_node *node = &c->nodes[m];
        size_t len;
        switch (node->type) {
        case JS_BINARY_EXPRESSION:
            has_xor |= node->op == P_BIT_XOR;
            break;
        case JS_IF_STATEMENT: case JS_FOR_STATEMENT: case JS_WHILE_STATEMENT: case JS_DO_WHILE_STATEMENT:
        case JS_FOR_IN_STATEMENT: case JS_FOR_OF_STATEMENT: case JS_LABELED_STATEMENT: case JS_ASSIGNMENT_PATTERN:
        case JS_CONDITIONAL_EXPRESSION: case JS_LOGICAL_EXPRESSION: case JS_TRY_STATEMENT: case JS_SWITCH_STATEMENT:
        case JS_NEW_EXPRESSION: case JS_UPDATE_EXPRESSION: case JS_THROW_STATEMENT:
            d->is_exact = 0;
            break;
        case JS_UNARY_EXPRESSION:
            d->is_exact &= node->op == P_SUB || node->op == P_ADD;
            break;
        default:
            break;
        }
        if (!(c->state[m] & NODE_STRING) || (node->type == JS_LITERAL && node->end - node->start < sizeof lower + 1))
            continue;
        uint32_t v = clean_value(c, m);
        const uint16_t *units = v != 0 ? const_text(&c->pool, v, &len) : NULL;
        if (units == NULL || len < sizeof lower - 1)
            continue;
        size_t low = 0, up = 0;
        while (low < sizeof lower - 1 && units[low] == (unsigned char)lower[low])
            low++;
        while (up < sizeof upper - 1 && units[up] == (unsigned char)upper[up])
            up++;
        if (low == sizeof lower - 1 || up == sizeof upper - 1) {
            d->is_encoded = 1;
            d->lower_first = low == sizeof lower - 1;
        }
    }
    d->is_rc4 = d->is_encoded && has_xor;
    d->is_exact &= !d->is_encoded;
}

/*
 * Returns 1 when function f gives back element m of a table, directly or
 * from the variable it is kept in, at its end and nothing before, otherwise 0.
 */
static int returns_element(clean_pass *c, uint32_t f, uint32_t m)
{
    uint32_t body = c->nodes[f].last;
    uint32_t s = c->nodes[f].flags & JS_EXPRESSION_BODY ? 0 : c->nodes[body].last;
    for (uint32_t before = s != 0 ? c->nodes[body].first : 0; before != s; before = c->nodes[before].next)
        if (c->nodes[before].type == JS_RETURN_STATEMENT || c->nodes[before].type == JS_BLOCK_STATEMENT)
            return 0;
    uint32_t e = s == 0 ? body : c->nodes[s].type == JS_RETURN_STATEMENT ? c->nodes[s].first : 0;
    if (c->nodes[e].type == JS_SEQUENCE_EXPRESSION)
        e = c->nodes[e].last;
    return e == m || (e != 0 && c->nodes[e].type == JS_IDENTIFIER && c->names.binding[e] != 0
                      && clean_initial(c, c->names.binding[e]) == m);
}

/*
 * Returns 1 when argument number index of function f is changed at most
 * before element m of a table is read with it, otherwise 0.
 */
static int is_changed_before(clean_pass *c, uint32_t f, int index, uint32_t m)
{
    uint32_t p = c->nodes[f].flags & JS_HAS_NAME ? c->nodes[c->nodes[f].first].next : c->nodes[f].first;
    while (index-- > 0)
        p = c->nodes[p].next;
    for (uint32_t u = c->names.bindings[c->names.binding[p]].first_use; u != 0; u = c->names.next_use[u])
        if (!clean_spend(c, 1) || (c->names.use[u] == USE_WRITE && c->nodes[u].start > c->nodes[m].end))
            return 0;
    return 1;
}

/*
 * Adds the decoder around member expression m, which reads an element of
 * table t, when the index is an argument of the function it stands in.
 */
static void add_decoder(clean_pass *c, uint32_t t, uint32_t m)
{
    const js_names *names = &c->names;
    uint32_t f = js_function_around(names, m);
    uint32_t b = f != 0 ? name_of_function(c, f) : 0;
    shifted index;
    if (b == 0 || names->bindings[b].flags != 0 || c->info[b].in_eval || c->info[b].call_state == KNOWN_YES
        || !(c->nodes[m].flags & JS_COMPUTED) || names->use[m] == USE_WRITE
        || !read_shifted(c, c->nodes[c->nodes[m].first].next, f, 0, &index) || index.argument < 0
        || !is_changed_before(c, f, index.argument, m))
        return;
    uint32_t declaration = clean_declaration(c, b);
    uint32_t whole = names->parent[names->bindings[b].node];
    uint32_t assigned = c->nodes[names->parent[f]].type == JS_ASSIGNMENT_EXPRESSION;
    if (names->bindings[b].writes != assigned || !js_is_inside(names, f, whole))
        return;
    void *decoders = c->decoders;
    if (clean_grow(c, &decoders, &c->decoder_cap, c->decoder_count, sizeof *c->decoders) != 0)
        return;
    c->decoders = decoders;
    table_decoder d = {.binding = b, .declaration = declaration, .function = f, .table = t};
    read_encoding(c, &d, whole);
    d.is_exact &= returns_element(c, f, m);
    d.call = (call_target){.add = index.add, .decoder = c->decoder_count, .index_arg = index.argument, .key_arg = -1,
                           .text_index = index.text_works && index.is_converted};
    if (d.is_rc4)
        d.call.key_arg = index.argument == 0 ? 1 : 0;
    c->info[b].call = d.call;
    c->info[b].call_state = KNOWN_YES;
    c->decoders[c->decoder_count++] = d;
}

/* Adds the decoders that read table t, which is held by a variable or returned by a function. */
static void find_decoders(clean_pass *c, uint32_t t)
{
    const js_names *names = &c->names;
    uint32_t b = c->tables[t].binding;
    for (uint32_t u = names->bindings[b].first_use; u != 0 && !c->limit; u = names->next_use[u]) {
        uint32_t array = u;
        if (!clean_spend(c, 1))
            return;
        if (c->tables[t].is_function) {
            array = names->parent[u];
            if (c->nodes[array].type != JS_CALL_EXPRESSION || c->nodes[array].first != u)
                continue;
        }
        uint32_t around = names->parent[array];
        if (c->nodes[around].type == JS_MEMBER_EXPRESSION && c->nodes[around].first == array) {
            add_decoder(c, t, around);
            continue;
        }
        uint32_t kept = c->nodes[around].type == JS_VARIABLE_DECLARATOR ? names->binding[c->nodes[around].first] : 0;
        if (kept == 0 || clean_initial(c, kept) != array)
            continue;
        for (uint32_t w = names->bindings[kept].first_use; w != 0; w = names->next_use[w]) {
            uint32_t m = names->parent[w];
            if (c->nodes[m].type == JS_MEMBER_EXPRESSION && c->nodes[m].first == w)
                add_decoder(c, t, m);
        }
    }
}

/* Adds one step to checksum s. Returns 1, or 0 if memory runs out. */
static int add_step(clean_pass *c, checksum *s, checksum_step step)
{
    void *steps = s->steps;
    if (clean_grow(c, &steps, &s->cap, s->count, sizeof *s->steps) != 0)
        return 0;
    s->steps = steps;
    s->steps[s->count++] = step;
    return 1;
}

/* Adds the step for call n of parseInt() on a decoder call that reads table t. Returns 1, or 0 when it is none. */
static int add_parse(clean_pass *c, checksum *s, uint32_t n, uint32_t t)
{
    uint32_t callee = c->nodes[n].first;
    uint32_t text = c->nodes[callee].next;
    uint32_t decoder, key;
    double index;
    if (!clean_is_global(c, callee, "parseInt") || text == 0 || c->nodes[text].next != 0
        || !read_call(c, text, &decoder, &index, &key)
        || c->decoders[decoder].table != t || !(index >= 0 && index < c->tables[t].count) || floor(index) != index)
        return 0;
    checksum_step step = {.kind = STEP_PARSE, .decoder = decoder, .index = (uint32_t)index};
    if (c->decoders[decoder].is_rc4) {
        void *streams = s->streams;
        if (key == 0 || clean_grow(c, &streams, &s->stream_cap, s->stream_count, sizeof *s->streams) != 0)
            return 0;
        s->streams = streams;
        if (!rc4_stream(&c->pool, key, s->streams[s->stream_count], NUMBER_UNITS))
            return 0;
        step.stream = s->stream_count++;
    }
    s->parses++;
    return add_step(c, s, step);
}

/*
 * Turns expression n into the steps of checksum s: numbers, parseInt() of
 * decoder calls on table t, signs and + - * /. The nodes are visited from
 * the root back, skipping what is inside a call, which gives the steps in
 * reverse. Returns 1, or 0 when anything else is among them.
 */
static int read_checksum(clean_pass *c, checksum *s, uint32_t n, uint32_t t)
{
    const js_names *names = &c->names;
    s->count = 0;
    s->stream_count = 0;
    s->parses = 0;
    if (c->nodes[n].type == JS_IDENTIFIER && names->binding[n] != 0)
        n = clean_initial(c, names->binding[n]);
    if (n == 0)
        return 0;
    for (uint32_t i = names->rank[n] + 1; i > names->low[n];) {
        uint32_t m = names->order[--i];
        const js_node *node = &c->nodes[m];
        uint32_t v = 0;
        double x;
        if (!clean_spend(c, 1))
            return 0;
        if (node->type == JS_CALL_EXPRESSION) {
            if (!add_parse(c, s, m, t))
                return 0;
            i = names->low[m];
        } else if ((v = clean_value(c, m)) != 0 && c->pool.items[v].kind == CONST_NUMBER
                   && const_to_number(&c->pool, v, &x)) {
            if (!add_step(c, s, (checksum_step){.kind = STEP_NUMBER, .number = x}))
                return 0;
            i = names->low[m];
        } else if (node->type == JS_UNARY_EXPRESSION && (node->op == P_SUB || node->op == P_ADD)) {
            if (node->op == P_SUB && !add_step(c, s, (checksum_step){.kind = STEP_NEGATE}))
                return 0;
        } else if (node->type != JS_BINARY_EXPRESSION
                   || (node->op != P_ADD && node->op != P_SUB && node->op != P_MUL && node->op != P_DIV)
                   || !add_step(c, s, (checksum_step){.kind = STEP_OPERATOR, .op = node->op})) {
            return 0;
        }
    }
    return s->parses > 0;
}

/* Returns what parseInt() of step p gives when the table is rotated by shift, looking at NUMBER_UNITS characters. */
static double parse_entry(clean_pass *c, const checksum *s, const checksum_step *p, uint32_t shift)
{
    table_decoder *d = &c->decoders[p->decoder];
    uint32_t count = c->tables[d->table].count;
    uint32_t v = decoded_entry(c, d, (uint32_t)(((uint64_t)p->index + shift) % count));
    uint16_t plain[NUMBER_UNITS];
    size_t len;
    const uint16_t *units = v != 0 ? const_text(&c->pool, v, &len) : NULL;
    if (units == NULL)
        return NAN;
    if (len > NUMBER_UNITS)
        len = NUMBER_UNITS;
    if (!d->is_rc4)
        return js_parse_int(units, len);
    for (size_t i = 0; i < len; i++)
        plain[i] = (uint16_t)(units[i] ^ s->streams[p->stream][i]);
    return js_parse_int(plain, len);
}

/*
 * Works out checksum s, whose steps are in reverse, for a table rotated by
 * shift. The first text that is no number settles it, since the result then
 * is none either.
 */
static double work_out(clean_pass *c, checksum *s, uint32_t shift)
{
    uint32_t top = 0;
    for (uint32_t i = s->count; i-- > 0;) {
        const checksum_step *p = &s->steps[i];
        if (!clean_spend(c, 1))
            return NAN;
        if (p->kind == STEP_NUMBER) {
            s->stack[top++] = p->number;
        } else if (p->kind == STEP_PARSE) {
            double x = parse_entry(c, s, p, shift);
            if (isnan(x))
                return NAN;
            s->stack[top++] = x;
        } else if (p->kind == STEP_NEGATE) {
            s->stack[top - 1] = -s->stack[top - 1];
        } else {
            double b = s->stack[--top];
            double a = s->stack[top - 1];
            s->stack[top - 1] = p->op == P_ADD ? a + b : p->op == P_SUB ? a - b : p->op == P_MUL ? a * b : a / b;
        }
    }
    return s->stack[0];
}

/* Rotates table t until checksum s gives sum. Returns 1 with the rotation stored, or 0 when it never does. */
static int fit(clean_pass *c, checksum *s, uint32_t t, double sum)
{
    s->stack = malloc(((size_t)s->count + 1) * sizeof *s->stack);
    if (s->stack == NULL) {
        c->failed = 1;
        return 0;
    }
    int fits = 0;
    for (uint32_t shift = 0; shift < c->tables[t].count && !fits && !c->limit && !c->failed; shift++) {
        c->limit |= c->pool.full;
        fits = work_out(c, s, shift) == sum;
        if (fits)
            c->tables[t].shift = shift;
    }
    free(s->stack);
    s->stack = NULL;
    return fits && !c->limit;
}

/* Returns the innermost loop around node n within its function, or 0. */
static uint32_t loop_around(const clean_pass *c, uint32_t n)
{
    uint32_t p = c->names.parent[n];
    for (; p != 0; p = c->names.parent[p]) {
        uint8_t type = c->nodes[p].type;
        if (type == JS_WHILE_STATEMENT || type == JS_FOR_STATEMENT || type == JS_DO_WHILE_STATEMENT)
            return p;
        if (type == JS_FUNCTION_EXPRESSION || type == JS_ARROW_FUNCTION_EXPRESSION || type == JS_FUNCTION_DECLARATION)
            return 0;
    }
    return 0;
}

/*
 * Counts the places in the code of node n that turn an array: those in a
 * catch clause in *caught, the others in *turns. Returns 1 when all of them
 * stand directly in loop, otherwise 0.
 */
static int count_turns(clean_pass *c, uint32_t n, uint32_t loop, unsigned *turns, unsigned *caught)
{
    const js_names *names = &c->names;
    *turns = *caught = 0;
    if (!clean_spend(c, names->rank[n] - names->low[n]))
        return 0;
    for (uint32_t i = names->low[n]; i < names->rank[n]; i++) {
        uint32_t p = names->order[i];
        if (!clean_is_turn(c, p))
            continue;
        if (loop_around(c, p) != loop)
            return 0;
        while (p != loop && c->nodes[p].type != JS_CATCH_CLAUSE)
            p = names->parent[p];
        ++*(p != loop ? caught : turns);
    }
    return 1;
}

/*
 * Returns 1 when nothing in code but statement then, which follows test,
 * can end loop or keep it from running: it is endless, and there is no
 * other condition, break or return in its function. Otherwise returns 0.
 */
static int is_only_way_out(clean_pass *c, uint32_t code, uint32_t loop, uint32_t test, uint32_t then)
{
    const js_names *names = &c->names;
    uint32_t condition = c->nodes[loop].first;
    uint32_t home = js_function_around(names, loop);
    if (c->nodes[loop].type == JS_FOR_STATEMENT)
        condition = c->nodes[condition].next;
    if (c->nodes[loop].type == JS_DO_WHILE_STATEMENT
        || (c->nodes[condition].type != JS_NONE && !clean_is_true(c, condition))
        || !clean_spend(c, names->rank[code] - names->low[code]))
        return 0;
    for (uint32_t i = names->low[code]; i < names->rank[code]; i++) {
        uint32_t m = names->order[i];
        switch (c->nodes[m].type) {
        case JS_IF_STATEMENT:
            if (m != test)
                return 0;
            break;
        case JS_BREAK_STATEMENT: case JS_CONTINUE_STATEMENT: case JS_SWITCH_STATEMENT:
            if (m != then)
                return 0;
            break;
        case JS_RETURN_STATEMENT:
            if (m != then && js_function_around(names, m) == home)
                return 0;
            break;
        case JS_CONDITIONAL_EXPRESSION: case JS_LOGICAL_EXPRESSION:
            return 0;
        default:
            break;
        }
    }
    return 1;
}

/*
 * Returns 1 when the loop around comparison n ends as soon as it holds, as
 * in if (n === sum) break, and in no other way, and code turns the table
 * once each time it does not: there or where an error is caught. Otherwise
 * returns 0.
 */
static int stops_when_fit(clean_pass *c, uint32_t n, uint32_t code)
{
    uint32_t test = c->names.parent[n];
    uint32_t then = c->nodes[n].next;
    unsigned turns, caught;
    if (c->nodes[test].type != JS_IF_STATEMENT || c->nodes[test].first != n)
        return 0;
    if (c->nodes[then].type == JS_BLOCK_STATEMENT)
        then = c->nodes[then].first;
    if (c->nodes[then].type != JS_BREAK_STATEMENT && c->nodes[then].type != JS_RETURN_STATEMENT)
        return 0;
    uint32_t loop = loop_around(c, n);
    return loop != 0 && is_only_way_out(c, code, loop, test, then) && count_turns(c, code, loop, &turns, &caught)
           && turns == 1 && caught <= 1;
}

/*
 * Looks inside function f for the comparison of a checksum over table t
 * with a constant, and rotates the table until it holds. Returns the
 * outcome: fine, misfit, or no checksum when there is none it can read.
 */
static clean_reason solve_checksum(clean_pass *c, uint32_t t, uint32_t f)
{
    const js_names *names = &c->names;
    checksum s = {0};
    clean_reason reason = CLEAN_NO_CHECKSUM;
    if (!clean_spend(c, names->rank[f] - names->low[f]))
        return CLEAN_LIMIT;
    for (uint32_t i = names->low[f]; i < names->rank[f] && reason != CLEAN_FINE && !c->limit; i++) {
        const js_node *node = &c->nodes[names->order[i]];
        double sum;
        if (node->type != JS_BINARY_EXPRESSION || (node->op != P_STRICT_EQ && node->op != P_EQ)
            || !stops_when_fit(c, names->order[i], f))
            continue;
        uint32_t left = node->first;
        uint32_t right = c->nodes[left].next;
        for (int swap = 0; swap < 2 && reason != CLEAN_FINE; swap++) {
            uint32_t v = clean_value(c, swap ? left : right);
            if (v == 0 || c->pool.items[v].kind != CONST_NUMBER || !const_to_number(&c->pool, v, &sum)
                || !read_checksum(c, &s, swap ? right : left, t))
                continue;
            reason = fit(c, &s, t, sum) ? CLEAN_FINE : CLEAN_MISFIT;
        }
    }
    free(s.steps);
    free(s.streams);
    return c->limit ? CLEAN_LIMIT : reason;
}

/* Stores the number that argument n of a call has, counting a ++ before a parameter that is changed only there. */
static int counted_argument(clean_pass *c, uint32_t n, double *x)
{
    const js_node *node = &c->nodes[n];
    uint32_t b = c->nodes[node->first].type == JS_IDENTIFIER ? c->names.binding[node->first] : 0;
    if (node->type != JS_UPDATE_EXPRESSION || !(node->flags & JS_PREFIX) || node->op != P_INCREMENT || b == 0) {
        uint32_t v = clean_value(c, n);
        return v != 0 && c->pool.items[v].kind == CONST_NUMBER && const_to_number(&c->pool, v, x);
    }
    uint32_t v = c->names.bindings[b].writes == 1 ? clean_value(c, clean_argument(c, b)) : 0;
    if (v == 0 || c->pool.items[v].kind != CONST_NUMBER || !const_to_number(&c->pool, v, x))
        return 0;
    *x += 1;
    return 1;
}

/*
 * Stores in *x the number that a function handed as argument u to call n is
 * called with, when all that the called function does is f(++count), where
 * count is the other argument. Returns 1, or 0 for anything else. This is
 * how the self-defending rotation of older versions starts.
 */
static int counted_callback(clean_pass *c, uint32_t n, uint32_t u, double *x)
{
    uint32_t callee = c->nodes[n].first;
    uint32_t g = c->nodes[callee].type == JS_IDENTIFIER ? clean_function(c, c->names.binding[callee]) : 0;
    uint32_t body = g != 0 && !(c->nodes[g].flags & (JS_EXPRESSION_BODY | JS_HAS_NAME)) ? c->nodes[g].last : 0;
    uint32_t p = c->nodes[g].first;
    uint32_t q = c->nodes[p].next;
    uint32_t s = c->nodes[body].first;
    uint32_t call = c->nodes[s].first;
    uint32_t count = c->nodes[c->nodes[call].first].next;
    if (body == 0 || p == body || q == body || c->nodes[q].next != body || call_argument(c, n, 0) != u
        || c->nodes[s].type != JS_EXPRESSION_STATEMENT || c->nodes[s].next != 0
        || c->nodes[call].type != JS_CALL_EXPRESSION || c->nodes[p].type != JS_IDENTIFIER
        || c->nodes[c->nodes[call].first].type != JS_IDENTIFIER
        || c->names.binding[c->nodes[call].first] != c->names.binding[p]
        || c->nodes[count].type != JS_UPDATE_EXPRESSION || c->nodes[count].op != P_INCREMENT
        || !(c->nodes[count].flags & JS_PREFIX) || c->nodes[c->nodes[count].first].type != JS_IDENTIFIER
        || c->names.binding[c->nodes[count].first] != c->names.binding[q])
        return 0;
    uint32_t v = clean_value(c, call_argument(c, n, 1));
    if (v == 0 || c->pool.items[v].kind != CONST_NUMBER || !const_to_number(&c->pool, v, x))
        return 0;
    *x += 1;
    return 1;
}

/*
 * Returns 1 when expression n is the array of table t: its variable, a call
 * of its function, or a variable or parameter that holds either. called is
 * set when n itself is being called. *handed becomes the call in which the
 * table is handed over as an argument, the outermost one if there are more.
 */
static int is_table(const clean_pass *c, uint32_t n, uint32_t t, int called, unsigned depth, uint32_t *handed)
{
    const string_table *table = &c->tables[t];
    if (c->nodes[n].type == JS_CALL_EXPRESSION)
        return !called && table->is_function && c->nodes[n].first == c->nodes[n].last
               && is_table(c, c->nodes[n].first, t, 1, depth, handed);
    uint32_t b = c->nodes[n].type == JS_IDENTIFIER ? c->names.binding[n] : 0;
    if (b == 0 || depth > MAX_DEPTH / 8)
        return 0;
    if (b == table->binding)
        return called == table->is_function;
    uint32_t from = c->names.bindings[b].writes == 0 ? clean_argument(c, b) : 0;
    if (from != 0)
        *handed = c->names.parent[from];
    else
        from = clean_initial(c, b);
    return from != 0 && is_table(c, from, t, called, depth + 1, handed);
}

int clean_is_table(const clean_pass *c, uint32_t n, uint32_t t)
{
    uint32_t handed = 0;
    return t != 0 && is_table(c, n, t, 0, 0, &handed);
}

/*
 * Returns 1 when call n, as in a.push(a.shift()), turns the array of table
 * t, otherwise 0. *handed becomes the call that hands the table over, or 0.
 */
static int turns_table(const clean_pass *c, uint32_t n, uint32_t t, uint32_t *handed)
{
    *handed = 0;
    return is_table(c, c->nodes[c->nodes[n].first].first, t, 0, 0, handed);
}

/*
 * Returns the condition of the loop around call n, a while loop or a for
 * loop with nothing else in its head, whose node goes to *loop, or 0.
 */
static uint32_t loop_condition(const clean_pass *c, uint32_t n, uint32_t *loop)
{
    uint32_t p = c->names.parent[n];
    while (p != 0 && c->nodes[p].type != JS_WHILE_STATEMENT && c->nodes[p].type != JS_FOR_STATEMENT)
        p = c->names.parent[p];
    *loop = p;
    uint32_t first = c->nodes[p].first;
    if (c->nodes[p].type != JS_FOR_STATEMENT)
        return first;
    uint32_t test = c->nodes[first].next;
    return c->nodes[first].type == JS_NONE && c->nodes[c->nodes[test].next].type == JS_NONE ? test : 0;
}

/*
 * Reads how often function f turns table t with a loop such as
 * while(--n) a.push(a.shift()), where n comes from a constant. Returns 1
 * with the rotation stored, otherwise 0.
 */
static int solve_count(clean_pass *c, uint32_t t, uint32_t f)
{
    const js_names *names = &c->names;
    for (uint32_t i = 0; i < c->turn_count; i++) {
        uint32_t n = c->turns[i];
        uint32_t loop, handed;
        uint32_t test = loop_condition(c, n, &loop);
        uint32_t counter = c->nodes[test].first;
        unsigned turns, caught;
        if (!js_is_inside(names, n, f) || !turns_table(c, n, t, &handed) || test == 0
            || c->nodes[test].type != JS_UPDATE_EXPRESSION || !(c->nodes[test].flags & JS_PREFIX)
            || c->nodes[test].op != P_DECREMENT || c->nodes[counter].type != JS_IDENTIFIER
            || names->rank[loop] - names->low[loop] > MAX_DEPTH || !count_turns(c, f, loop, &turns, &caught)
            || turns != 1 || caught != 0)
            continue;
        uint32_t b = names->binding[counter];
        uint32_t inner = js_function_around(names, loop);
        double x;
        if (b == 0 || names->bindings[b].kind != USE_PARAM || names->bindings[b].writes != 1)
            continue;
        uint32_t given = clean_argument(c, b);
        int known = given != 0 && counted_argument(c, given, &x);
        if (given == 0) {
            uint32_t name = name_of_function(c, inner);
            uint32_t u = name != 0 && names->bindings[name].uses == 1 ? names->bindings[name].first_use : 0;
            uint32_t call = names->parent[u];
            if (u == 0 || clean_function(c, name) != inner || c->nodes[call].type != JS_CALL_EXPRESSION
                || !js_is_inside(names, call, f))
                continue;
            given = c->nodes[call].first == u ? call_argument(c, call, argument_number(c, b, inner)) : 0;
            known = given != 0 ? counted_argument(c, given, &x) : counted_callback(c, call, u, &x);
        }
        if (!known || !(x >= 1 && x < 1e9) || floor(x) != x)
            continue;
        c->tables[t].shift = (uint32_t)(((uint64_t)x - 1) % c->tables[t].count);
        return 1;
    }
    return 0;
}

uint32_t clean_call_statement(const clean_pass *c, uint32_t n)
{
    uint32_t p = c->names.parent[n];
    while (c->nodes[p].type == JS_UNARY_EXPRESSION && c->nodes[p].op != W_DELETE) {
        n = p;
        p = c->names.parent[n];
    }
    if (c->nodes[p].type == JS_EXPRESSION_STATEMENT)
        return clean_in_list(c, p) ? p : 0;
    uint32_t around = c->names.parent[p];
    return c->nodes[p].type == JS_SEQUENCE_EXPRESSION && c->nodes[around].type == JS_EXPRESSION_STATEMENT
           && clean_in_list(c, around) ? n : 0;
}

/*
 * Returns the code around turn n that rotates a table which is not handed
 * over: the call of a function where it stands, or a loop outside any such
 * function, with the statement to drop in *statement. Returns 0 when there
 * is neither.
 */
static uint32_t rotating_code(const clean_pass *c, uint32_t n, uint32_t *statement)
{
    const js_names *names = &c->names;
    uint32_t loop = 0;
    for (uint32_t f = js_function_around(names, n); f != 0; f = js_function_around(names, f)) {
        uint32_t call = names->parent[f];
        if (c->nodes[call].type != JS_CALL_EXPRESSION || c->nodes[call].first != f)
            continue;
        *statement = clean_call_statement(c, call);
        if (*statement != 0 && names->rank[call] - names->low[call] < names->rank[names->root] / 2 + MAX_DEPTH * 16)
            return call;
    }
    uint32_t home = js_function_around(names, n);
    for (uint32_t p = names->parent[n]; p != 0 && js_function_around(names, p) == home; p = names->parent[p])
        if (clean_in_list(c, p) && (c->nodes[p].type == JS_FOR_STATEMENT || c->nodes[p].type == JS_WHILE_STATEMENT))
            loop = p;
    *statement = loop;
    return loop;
}

/* Returns the list of statements that statement, or part of a declaration or comma list, n stands in, or 0. */
static uint32_t list_around(const clean_pass *c, uint32_t n)
{
    while (n != 0 && !clean_in_list(c, n))
        n = c->names.parent[n];
    return c->names.parent[n];
}

/* Returns 1 when every use of binding b of kind use, or any use with USE_NONE, is inside node n, otherwise 0. */
static int used_only_in(const clean_pass *c, uint32_t b, uint32_t n, js_use use)
{
    for (uint32_t u = c->names.bindings[b].first_use; u != 0; u = c->names.next_use[u])
        if ((use == USE_NONE || c->names.use[u] == use) && !js_is_inside(&c->names, u, n))
            return 0;
    return 1;
}

/*
 * Returns 1 when the code of node n may read table t: it names the table,
 * one of its decoders, or a function outside n that may do so, looked at up
 * to MAX_CALLERS functions deep. Otherwise returns 0.
 */
static int may_read_table(clean_pass *c, uint32_t n, uint32_t t, unsigned depth)
{
    const js_names *names = &c->names;
    call_target target;
    for (uint32_t i = names->low[n]; i <= names->rank[n]; i++) {
        uint32_t m = names->order[i];
        uint32_t b = c->nodes[m].type == JS_IDENTIFIER && names->use[m] < USE_VAR ? names->binding[m] : 0;
        if (!clean_spend(c, 1))
            return 1;
        if (b == 0 || js_is_inside(names, names->bindings[b].node, n))
            continue;
        if (b == c->tables[t].binding || b == c->tables[t].turned
            || (clean_call_target(c, b, &target) && c->decoders[target.decoder].table == t))
            return 1;
        uint32_t f = clean_function(c, b);
        uint32_t init = f == 0 ? clean_initial(c, b) : 0;
        uint32_t declared = names->bindings[b].kind == USE_FUNCTION ? names->parent[names->bindings[b].node] : 0;
        if (init != 0 && c->nodes[init].type != JS_LITERAL && (depth == MAX_CALLERS || may_read_table(c, init, t, depth + 1)))
            return 1;
        if (f == 0 && declared == 0)
            continue;
        if (f == 0 && names->bindings[b].flags == 0 && used_only_in(c, b, declared, USE_WRITE))
            f = declared;
        if (f == 0 || depth == MAX_CALLERS || may_read_table(c, f, t, depth + 1))
            return 1;
    }
    return 0;
}

/* Returns 1 when nothing that stands before the code that rotates table t in its list of statements reads the table, or 0. */
static int runs_first(clean_pass *c, uint32_t t)
{
    uint32_t n = c->tables[t].statement;
    while (n != 0) {
        uint32_t p = c->names.parent[n];
        for (uint32_t before = c->nodes[p].first; before != n; before = c->nodes[before].next)
            if (!clean_is_inert(c, before) && may_read_table(c, before, t, 0))
                return 0;
        if (clean_in_list(c, n))
            return 1;
        n = p;
    }
    return 0;
}

/*
 * Returns 1 when the code that rotates table t surely runs, once, and
 * before the table is used, because it stands in the same list of
 * statements as the table, and all parts of the table can be dropped with
 * it. Otherwise returns 0.
 */
static int is_rotated_once(clean_pass *c, uint32_t t)
{
    const string_table *table = &c->tables[t];
    if (table->statement == 0 || table->declaration == 0
        || list_around(c, table->statement) != list_around(c, table->declaration)
        || (table->turned != 0 && clean_declaration(c, table->turned) == 0) || !runs_first(c, t))
        return 0;
    for (uint32_t d = 1; d < c->decoder_count; d++)
        if (c->decoders[d].table == t && c->decoders[d].declaration == 0)
            return 0;
    return 1;
}

/*
 * Finds the code that turns table t until it is in order, and turns it
 * likewise. Returns the outcome; a table that nothing turns counts as fine
 * and is left as it is.
 */
static clean_reason rotate(clean_pass *c, uint32_t t)
{
    const js_names *names = &c->names;
    uint32_t code = 0;
    uint32_t statement = 0;
    uint32_t turned = 0;
    for (uint32_t i = 0; i < c->turn_count; i++) {
        uint32_t n = c->turns[i];
        uint32_t handed;
        if (!turns_table(c, n, t, &handed))
            continue;
        uint32_t found = handed;
        if (handed != 0)
            statement = clean_call_statement(c, handed);
        else
            found = rotating_code(c, n, &statement);
        if (found == 0 || (code != 0 && found != code) || names->rank[found] - names->low[found] > MAX_ROTATION_NODES)
            return CLEAN_TABLE_USED;
        code = found;
        turned = names->binding[c->nodes[c->nodes[n].first].first];
    }
    if (code == 0)
        return CLEAN_FINE;
    c->tables[t].rotation = code;
    c->tables[t].statement = statement;
    uint32_t init = turned != c->tables[t].binding ? clean_initial(c, turned) : 0;
    if (init != 0 && !js_is_inside(names, init, code))
        c->tables[t].turned = turned;
    if (!is_rotated_once(c, t))
        return CLEAN_TABLE_USED;
    clean_reason reason = solve_checksum(c, t, code);
    return reason == CLEAN_NO_CHECKSUM && solve_count(c, t, code) ? CLEAN_FINE : reason;
}

/* Returns 1 when every use of table t is in its own function, in a decoder or in its rotation, otherwise 0. */
static int uses_explained(clean_pass *c, uint32_t t)
{
    const js_names *names = &c->names;
    const string_table *table = &c->tables[t];
    uint32_t own = table->is_function ? names->parent[names->bindings[table->binding].node] : 0;
    uint32_t turned = table->turned != 0 ? names->parent[names->bindings[table->turned].node] : 0;
    if (turned != 0 && !used_only_in(c, table->turned, table->rotation, USE_NONE))
        return 0;
    for (uint32_t u = names->bindings[table->binding].first_use; u != 0; u = names->next_use[u]) {
        int found = (own != 0 && js_is_inside(names, u, own)) || (turned != 0 && js_is_inside(names, u, turned))
                    || (table->rotation != 0 && js_is_inside(names, u, table->rotation));
        for (uint32_t d = 1; d < c->decoder_count && !found; d++)
            found = c->decoders[d].table == t
                    && js_is_inside(names, u, names->parent[names->bindings[c->decoders[d].binding].node]);
        if (!found || !clean_spend(c, c->decoder_count))
            return 0;
    }
    return 1;
}

/* Returns 1 when an element of the variable b is read somewhere with an index that is not written out, otherwise 0. */
static int is_indexed(const clean_pass *c, uint32_t b)
{
    for (uint32_t u = c->names.bindings[b].first_use; u != 0; u = c->names.next_use[u]) {
        uint32_t m = c->names.parent[u];
        if (c->nodes[m].type == JS_MEMBER_EXPRESSION && c->nodes[m].first == u && (c->nodes[m].flags & JS_COMPUTED)
            && c->nodes[c->nodes[u].next].type != JS_LITERAL)
            return 1;
    }
    return 0;
}

/* Returns 1 when binding b has a name such as javascript-obfuscator gives, like _0x1a2b or a0_0x1a2b, otherwise 0. */
static int has_tool_name(const clean_pass *c, uint32_t b)
{
    const js_node *node = &c->nodes[c->names.bindings[b].node];
    const unsigned char *s = c->src + node->start;
    size_t len = node->end - node->start;
    size_t digits = 0;
    size_t at = 0;
    if (len > KEY_BYTES)
        return 0;
    while (at + 3 <= len && memcmp(s + at, "_0x", 3) != 0)
        at++;
    while (at + 3 + digits < len && strchr("0123456789abcdef", s[at + 3 + digits]) != NULL)
        digits++;
    return at <= 8 && digits >= 2 && at + 3 + digits == len;
}

/*
 * Returns 1 when the code of decoder d treats every index alike: it returns
 * in one place, and uses its index only to look the text up, to add or take
 * away an offset, and to make the key it remembers the text by. Otherwise
 * returns 0.
 */
static int treats_all_alike(clean_pass *c, const table_decoder *d)
{
    const js_names *names = &c->names;
    uint32_t f = d->function;
    uint32_t p = c->nodes[f].flags & JS_HAS_NAME ? c->nodes[c->nodes[f].first].next : c->nodes[f].first;
    unsigned returns = 0;
    if (!clean_spend(c, names->rank[f] - names->low[f]))
        return 0;
    for (uint32_t i = names->low[f]; i < names->rank[f]; i++)
        returns += c->nodes[names->order[i]].type == JS_RETURN_STATEMENT && js_function_around(names, names->order[i]) == f;
    for (int i = 0; i < d->call.index_arg; i++)
        p = c->nodes[p].next;
    for (uint32_t u = names->bindings[names->binding[p]].first_use; u != 0; u = names->next_use[u]) {
        const js_node *around = &c->nodes[names->parent[u]];
        int is_offset = around->type == JS_BINARY_EXPRESSION && (around->op == P_ADD || around->op == P_SUB);
        int is_index = around->type == JS_MEMBER_EXPRESSION && around->first != u;
        if (!clean_spend(c, 1) || (!is_offset && !is_index && around->type != JS_ASSIGNMENT_EXPRESSION))
            return 0;
    }
    return returns <= 1;
}

/*
 * Returns 1 when the functions and the rotation around table t, whose
 * decoders are those from number first on, hold nothing but what the tool
 * writes, otherwise 0.
 */
static int is_all_own_code(clean_pass *c, uint32_t t, uint32_t first)
{
    const js_names *names = &c->names;
    const string_table *table = &c->tables[t];
    if (table->is_function && !clean_is_own_code(c, names->parent[names->bindings[table->binding].node], t, 0))
        return 0;
    const js_node *declared = &c->nodes[names->parent[names->bindings[table->binding].node]];
    if (!table->is_function && !clean_is_tool_text(c, declared->start, declared->end, t, 1))
        return 0;
    if (table->rotation != 0
        && (!clean_is_own_code(c, table->rotation, t, 0)
            || !clean_is_tool_text(c, c->nodes[table->statement].start, c->nodes[table->statement].end, t, 0)))
        return 0;
    for (uint32_t d = first; d < c->decoder_count; d++) {
        uint32_t b = c->decoders[d].binding;
        if (!(c->decoders[d].is_exact || (c->decoders[d].is_encoded && treats_all_alike(c, &c->decoders[d])))
            || !clean_is_own_code(c, names->parent[names->bindings[b].node], t, b))
            return 0;
    }
    return 1;
}

/*
 * Solves table t: finds its decoders and rotation. A checksum that fits
 * proves that all was read correctly; without one the table must have the
 * tool's kind of name. Either way its code must leave no doubt about what
 * it does.
 */
static void solve_table(clean_pass *c, uint32_t t)
{
    uint32_t before = c->decoder_count;
    find_decoders(c, t);
    if (c->decoder_count == before)
        return;
    clean_reason reason = rotate(c, t);
    if (reason == CLEAN_FINE && !uses_explained(c, t))
        reason = CLEAN_TABLE_USED;
    if (reason == CLEAN_FINE && c->tables[t].rotation == 0 && !has_tool_name(c, c->tables[t].binding))
        reason = CLEAN_NO_CHECKSUM;
    if (reason == CLEAN_FINE && !is_all_own_code(c, t, before))
        reason = c->limit ? CLEAN_LIMIT : CLEAN_OTHER_CODE;
    c->tables[t].reason = reason;
    c->tables[t].solved = reason == CLEAN_FINE && !c->limit && !c->failed;
}

uint32_t clean_find_tables(clean_pass *c)
{
    const js_names *names = &c->names;
    uint32_t solved = 0;
    for (uint32_t b = 1; b < names->binding_count && !c->limit && !c->failed; b++) {
        const js_binding *binding = &names->bindings[b];
        uint32_t holder = names->parent[binding->node];
        uint32_t f = binding->kind == USE_FUNCTION ? holder : c->nodes[binding->node].next;
        uint8_t type = c->nodes[f].type;
        uint32_t array = 0;
        int is_function = type == JS_FUNCTION_DECLARATION || type == JS_FUNCTION_EXPRESSION;
        if (binding->flags != 0 || names->has_with || c->info[b].in_eval || binding->uses == 0)
            continue;
        if (is_function) {
            uint32_t first = c->nodes[f].flags & JS_HAS_NAME ? c->nodes[c->nodes[f].first].next : c->nodes[f].first;
            if (first == c->nodes[f].last && binding->writes == 1)
                array = table_array(c, f, b);
        } else if ((type == JS_ARRAY_EXPRESSION || type == JS_CALL_EXPRESSION) && is_indexed(c, b)) {
            array = clean_initial(c, b);
        }
        uint32_t list = array != 0 ? text_list(c, array) : 0;
        uint32_t t = list != 0 ? add_table(c, b, list, array, is_function) : 0;
        if (t != 0) {
            solve_table(c, t);
            solved += (uint32_t)c->tables[t].solved;
        }
    }
    return solved;
}
