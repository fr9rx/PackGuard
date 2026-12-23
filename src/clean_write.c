#include "clean_pass.h"

#include "jslex.h"

#include <stdlib.h>
#include <string.h>

#define NOT_IN_SOURCE UINT32_MAX

typedef enum {
    LEVEL_ANY,
    LEVEL_SEQUENCE,
    LEVEL_ASSIGN,
    LEVEL_CONDITIONAL,
    LEVEL_NULLISH,
    LEVEL_OR,
    LEVEL_AND,
    LEVEL_BIT_OR,
    LEVEL_BIT_XOR,
    LEVEL_BIT_AND,
    LEVEL_EQUALITY,
    LEVEL_RELATION,
    LEVEL_SHIFT,
    LEVEL_ADD,
    LEVEL_MULTIPLY,
    LEVEL_POWER,
    LEVEL_UNARY,
    LEVEL_POSTFIX,
    LEVEL_NEW,
    LEVEL_CALL,
    LEVEL_PRIMARY,
    LEVEL_BRACKETS
} bind_level;

typedef enum {
    DO_NODE,
    DO_RANGE,
    DO_TOKEN,
    DO_TEXT,
    DO_GUARD
} write_kind;

/* One thing still to be written: node a if it binds as tightly as level, bytes a to b of the source, a token, or text a. */
typedef struct {
    const char *token;
    uint32_t a;
    uint32_t b;
    uint8_t kind;
    uint8_t level;
} write_task;

/* The writer: the output and its limit, what is still to be written, where the last piece ended in the source, and a guard. */
typedef struct {
    clean_pass *c;
    out_buffer *out;
    size_t limit;
    write_task *tasks;
    uint32_t count;
    uint32_t cap;
    uint32_t source_end;
    int after_open_line;
} clean_writer;

/* Returns 1 when table t is solved and all of its parts, decoders included, can be dropped, otherwise 0. */
static int can_drop_table(const clean_pass *c, uint32_t t)
{
    const string_table *table = &c->tables[t];
    if (!table->solved || table->declaration == 0 || (table->rotation != 0 && table->statement == 0)
        || (table->turned != 0 && clean_declaration(c, table->turned) == 0))
        return 0;
    for (uint32_t d = 1; d < c->decoder_count; d++)
        if (c->decoders[d].table == t && c->decoders[d].declaration == 0)
            return 0;
    return 1;
}

/* Ties the names that are declared in statement n, but can be seen outside it, to group. */
static void tie_names(clean_pass *c, uint32_t n, uint32_t group)
{
    const js_names *names = &c->names;
    for (uint32_t i = names->low[n]; i < names->rank[n]; i++) {
        uint32_t m = names->order[i];
        uint32_t b = names->use[m] >= USE_VAR ? names->binding[m] : 0;
        if (b != 0 && c->info[b].group == 0 && !js_is_inside(names, names->scopes[names->bindings[b].scope].node, n))
            c->info[b].group = group;
    }
}

/* Marks the solved tables with their decoders and rotations to be dropped, each table with all that belongs to it. */
static void drop_tables(clean_pass *c)
{
    for (uint32_t t = 1; t < c->table_count; t++) {
        string_table *table = &c->tables[t];
        uint32_t group = can_drop_table(c, t) ? clean_add_group(c) : 0;
        if (group == 0)
            continue;
        table->group = group;
        c->groups[group].is_table = 1;
        clean_drop(c, table->declaration, group);
        c->info[table->binding].group = group;
        if (table->statement != 0) {
            clean_drop(c, table->statement, group);
            tie_names(c, table->statement, group);
        }
        if (table->turned != 0) {
            clean_drop(c, clean_declaration(c, table->turned), group);
            c->info[table->turned].group = group;
        }
        for (uint32_t d = 1; d < c->decoder_count; d++) {
            if (c->decoders[d].table != t)
                continue;
            clean_drop(c, c->decoders[d].declaration, group);
            c->info[c->decoders[d].binding].group = group;
        }
    }
}

/* Marks every other name for a decoder of a solved table, and every function wrapped around one, to be dropped. */
static void drop_wrappers(clean_pass *c)
{
    call_target t;
    for (uint32_t b = 1; b < c->names.binding_count; b++) {
        uint8_t kind = c->names.bindings[b].kind;
        if (c->info[b].group != 0 || kind == USE_PARAM || !clean_call_target(c, b, &t)
            || !c->tables[c->decoders[t.decoder].table].solved || c->decoders[t.decoder].binding == b)
            continue;
        uint32_t declaration = clean_declaration(c, b);
        const js_node *node = &c->nodes[declaration];
        uint32_t group = declaration != 0 && clean_is_tool_text(c, node->start, node->end, 1, 0) ? clean_add_group(c) : 0;
        clean_drop(c, declaration, group);
        c->info[b].group = group;
    }
}

/* Returns 1 when the constant that n gives is the pattern the tool's self-defending code searches itself for, otherwise 0. */
static int is_guard_pattern(clean_pass *c, uint32_t n)
{
    static const char *const patterns[] = {"(((.+)+)+)+$", "^([^ ]+( +[^ ]+)+)+[^ ]}"};
    if (!(c->state[n] & NODE_CONST) || !(c->state[n] & NODE_STRING)
        || (c->nodes[n].type == JS_LITERAL && c->nodes[n].end - c->nodes[n].start < 12))
        return 0;
    uint32_t v = clean_value(c, n);
    return v != 0 && (const_equals(&c->pool, v, patterns[0]) || const_equals(&c->pool, v, patterns[1]));
}

/*
 * Returns 1 when binding a is the tool's function that runs another one only
 * once, as in a = (function () { ... return function (context, f) ... })(),
 * otherwise 0.
 */
static int is_once_maker(clean_pass *c, uint32_t a)
{
    uint32_t init = clean_initial(c, a);
    uint32_t maker = c->nodes[init].first;
    return init != 0 && clean_declaration(c, a) != 0 && c->nodes[init].type == JS_CALL_EXPRESSION
           && c->nodes[maker].type == JS_FUNCTION_EXPRESSION && c->nodes[maker].next == 0
           && c->nodes[clean_returned(c, maker)].type == JS_FUNCTION_EXPRESSION && clean_is_own_code(c, init, 0, a);
}

/*
 * Marks the self-defending code around node n to be dropped: a variable set
 * to once(this, function) whose only use outside itself is to be called as
 * a statement, and the function once itself. The code only checks whether
 * its own text was reformatted; one that does anything else stays.
 */
static void drop_guard(clean_pass *c, uint32_t n)
{
    const js_names *names = &c->names;
    uint32_t f = js_function_around(names, n);
    uint32_t call = names->parent[f];
    for (unsigned i = 0; f != 0 && i < MAX_DEPTH; i++) {
        if (c->nodes[call].type == JS_CALL_EXPRESSION && c->nodes[clean_child(c, call, 1)].type == JS_THIS_EXPRESSION
            && clean_child(c, call, 2) == f)
            break;
        f = js_function_around(names, f);
        call = names->parent[f];
    }
    uint32_t once = c->nodes[call].first;
    uint32_t d = names->parent[call];
    if (f == 0 || c->nodes[call].type != JS_CALL_EXPRESSION || clean_child(c, call, 2) != f
        || c->nodes[once].type != JS_IDENTIFIER || c->nodes[d].type != JS_VARIABLE_DECLARATOR
        || c->nodes[c->nodes[d].first].type != JS_IDENTIFIER)
        return;
    uint32_t b = names->binding[c->nodes[d].first];
    uint32_t statement = 0;
    if (clean_initial(c, b) != call || clean_declaration(c, b) == 0 || c->info[b].group != 0)
        return;
    for (uint32_t u = names->bindings[b].first_use; u != 0; u = names->next_use[u]) {
        uint32_t s = names->parent[names->parent[u]];
        if (!clean_spend(c, 1))
            return;
        if (js_is_inside(names, u, f))
            continue;
        if (statement != 0 || c->nodes[names->parent[u]].type != JS_CALL_EXPRESSION || c->nodes[u].next != 0
            || c->nodes[s].type != JS_EXPRESSION_STATEMENT || !clean_in_list(c, s))
            return;
        statement = s;
    }
    uint32_t a = names->binding[once];
    if (statement == 0 || !is_once_maker(c, a) || !clean_is_own_code(c, f, 0, b))
        return;
    uint32_t group = clean_add_group(c);
    if (group == 0)
        return;
    clean_drop(c, clean_declaration(c, b), group);
    clean_drop(c, statement, group);
    c->info[b].group = group;
    if (c->info[a].group != 0)
        return;
    c->info[a].group = clean_add_group(c);
    clean_drop(c, clean_declaration(c, a), c->info[a].group);
}

void clean_mark_drops(clean_pass *c)
{
    drop_tables(c);
    drop_wrappers(c);
    for (uint32_t n = 1; c->tool && n < c->names.node_count; n++)
        if (c->state[n] & NODE_SEEN && is_guard_pattern(c, n))
            drop_guard(c, n);
}

/* Returns 1 when key can stand after a dot, otherwise 0. */
static int is_plain_name(const char *key)
{
    static const char letters[] = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ_$0123456789";
    return key[0] != '\0' && strspn(key, letters) == strlen(key) && !(key[0] >= '0' && key[0] <= '9');
}

/* Returns 1 when n is an empty array literal, otherwise 0. */
static int is_empty_array(const clean_pass *c, uint32_t n)
{
    return n != 0 && c->nodes[n].type == JS_ARRAY_EXPRESSION && c->nodes[n].first == 0;
}

/* Marks what the tool wrote in a roundabout way: a["b"], !![] and ![], and letters written as escapes. */
static void tidy_node(clean_pass *c, uint32_t n)
{
    const js_node *node = &c->nodes[n];
    uint32_t first = node->first;
    char key[KEY_BYTES];
    if (c->action[n] != ACT_KEEP)
        return;
    if (node->type == JS_MEMBER_EXPRESSION && (node->flags & JS_COMPUTED)) {
        uint32_t name = c->nodes[first].next;
        int is_number = c->nodes[first].type == JS_LITERAL && c->nodes[first].op == JS_LIT_NUMBER
                        && !(c->nodes[first].flags & JS_BRACKETS);
        int is_text = (c->nodes[name].type == JS_LITERAL && c->nodes[name].op == JS_LIT_STRING)
                      || c->action[name] == ACT_TEXT;
        if (is_text && !is_number && clean_key(c, n, key) && is_plain_name(key))
            c->action[n] = ACT_DOT;
    } else if (node->type == JS_UNARY_EXPRESSION && node->op == P_NOT) {
        if (is_empty_array(c, first))
            c->action[n] = ACT_FALSE;
        else if (c->nodes[first].type == JS_UNARY_EXPRESSION && c->nodes[first].op == P_NOT
                 && is_empty_array(c, c->nodes[first].first))
            c->action[n] = ACT_TRUE;
    } else if (node->type == JS_LITERAL && node->op == JS_LIT_STRING
               && c->nodes[c->names.parent[n]].type != JS_EXPRESSION_STATEMENT) {
        for (uint32_t i = node->start; i + 1 < node->end; i++) {
            if (c->src[i] != '\\')
                continue;
            i++;
            if ((c->src[i] == 'x' || c->src[i] == 'u') && clean_value(c, n) != 0) {
                c->action[n] = ACT_TEXT;
                c->op[n] = FROM_ESCAPE;
                return;
            }
        }
    }
}

/*
 * Calls visit for every child of node n that will be written, in order:
 * those the action of n leaves, or all of them.
 */
static void each_written(const clean_pass *c, uint32_t n, void (*visit)(void *, uint32_t), void *with)
{
    uint32_t child = c->nodes[n].first;
    switch (c->action[n]) {
    case ACT_TEXT:
    case ACT_TRUE:
    case ACT_FALSE:
        return;
    case ACT_TAIL:
        visit(with, c->link[n]);
        return;
    case ACT_DOT:
        visit(with, child);
        return;
    case ACT_OPERATOR:
    case ACT_CALL:
        child = c->nodes[child].next;
        break;
    default:
        break;
    }
    for (; child != 0; child = c->nodes[child].next)
        visit(with, child);
}

/* The nodes the sweep still has to visit, and a mark for each it has reached. */
typedef struct {
    clean_pass *c;
    uint32_t *stack;
    unsigned char *reached;
    size_t count;
} keep_sweep;

/* Adds node n to those the sweep visits, unless it was reached already or is still marked to be dropped. */
static void reach(void *with, uint32_t n)
{
    keep_sweep *s = with;
    if (n == 0 || s->reached[n] || s->c->action[n] == ACT_DROP)
        return;
    s->reached[n] = 1;
    s->stack[s->count++] = n;
}

/*
 * Keeps everything in group after all, because something refers to it. The
 * parts of a string table go back to what they were, down to the calls in
 * its checksum, since these must run on the table as it stands in the file.
 */
static void keep_group(keep_sweep *s, uint32_t group)
{
    clean_pass *c = s->c;
    int is_table = c->groups[group].is_table;
    c->groups[group].kept = 1;
    for (uint32_t n = c->groups[group].first_node; n != 0;) {
        uint32_t next = c->link[n];
        c->action[n] = ACT_KEEP;
        for (uint32_t i = c->names.low[n]; is_table && i < c->names.rank[n]; i++)
            c->action[c->names.order[i]] = ACT_KEEP;
        reach(s, n);
        n = next;
    }
}

/*
 * Finds out what of the parts marked to be dropped is still needed: starting
 * from the file without them and the code in its eval texts, every name that
 * is used brings back the group that declares it, with all that this uses in
 * turn. Counts the decoder calls that stay. Returns 0 on success, -1 if
 * memory runs out.
 */
static int sweep(clean_pass *c)
{
    size_t count = c->names.node_count;
    keep_sweep s = {.c = c, .stack = malloc(count * sizeof *s.stack), .reached = calloc(count, 1)};
    int rc = s.stack != NULL && s.reached != NULL ? 0 : -1;
    if (rc == 0)
        reach(&s, c->names.root);
    for (uint32_t b = 1; rc == 0 && b < c->names.binding_count; b++) {
        if (!c->info[b].in_eval || c->info[b].group == 0)
            continue;
        c->stats->calls_left += c->info[b].call_state == KNOWN_YES;
        if (!c->groups[c->info[b].group].kept)
            keep_group(&s, c->info[b].group);
    }
    while (rc == 0 && s.count > 0) {
        uint32_t n = s.stack[--s.count];
        uint32_t b = c->names.binding[n];
        if (c->nodes[n].type == JS_IDENTIFIER) {
            uint32_t group = b != 0 && c->names.use[n] < USE_VAR ? c->info[b].group : 0;
            if (group != 0 && !c->groups[group].kept)
                keep_group(&s, group);
            continue;
        }
        each_written(c, n, reach, &s);
        uint32_t callee = c->nodes[n].type == JS_CALL_EXPRESSION && c->action[n] == ACT_KEEP ? c->nodes[n].first : 0;
        uint32_t called = c->nodes[callee].type == JS_IDENTIFIER ? c->names.binding[callee] : 0;
        c->stats->calls_left += called != 0 && c->info[called].call_state == KNOWN_YES
                                && c->tables[c->decoders[c->info[called].call.decoder].table].solved;
    }
    free(s.stack);
    free(s.reached);
    return rc;
}

/*
 * Marks every node that has something to change in it, and drops the
 * declarations and lists of which every part is dropped.
 */
static void mark_changes(clean_pass *c)
{
    for (uint32_t i = 0; i <= c->names.rank[c->names.root]; i++) {
        uint32_t n = c->names.order[i];
        uint8_t type = c->nodes[n].type;
        int all_dropped = c->nodes[n].first != 0;
        int dirty = c->action[n] != ACT_KEEP;
        for (uint32_t child = c->nodes[n].first; child != 0; child = c->nodes[child].next) {
            dirty |= (c->state[child] & NODE_DIRTY) != 0;
            all_dropped &= c->action[child] == ACT_DROP;
        }
        if (all_dropped && (type == JS_VARIABLE_DECLARATION || type == JS_SEQUENCE_EXPRESSION
                            || type == JS_EXPRESSION_STATEMENT))
            c->action[n] = ACT_DROP;
        c->state[n] = (uint8_t)(dirty ? c->state[n] | NODE_DIRTY : c->state[n] & ~NODE_DIRTY);
    }
}

/* Returns how tightly a binary operator binds. */
static bind_level operator_level(uint8_t op)
{
    switch (op) {
    case P_NULLISH:
        return LEVEL_NULLISH;
    case P_OR:
        return LEVEL_OR;
    case P_AND:
        return LEVEL_AND;
    case P_BIT_OR:
        return LEVEL_BIT_OR;
    case P_BIT_XOR:
        return LEVEL_BIT_XOR;
    case P_BIT_AND:
        return LEVEL_BIT_AND;
    case P_EQ: case P_NE: case P_STRICT_EQ: case P_STRICT_NE:
        return LEVEL_EQUALITY;
    case P_SHL: case P_SHR: case P_USHR:
        return LEVEL_SHIFT;
    case P_ADD: case P_SUB:
        return LEVEL_ADD;
    case P_MUL: case P_DIV: case P_MOD:
        return LEVEL_MULTIPLY;
    case P_POW:
        return LEVEL_POWER;
    default:
        return LEVEL_RELATION;
    }
}

/* Returns how tightly an operand of op must bind to stand without brackets, on its left or on its right. */
static bind_level operand_level(uint8_t op, int is_right)
{
    if (op == P_NULLISH)
        return LEVEL_BIT_OR;
    if (op == P_POW)
        return is_right ? LEVEL_POWER : LEVEL_POSTFIX;
    return (bind_level)(operator_level(op) + (is_right ? 1 : 0));
}

/* Returns how tightly node n binds as it will be written. */
static bind_level written_level(const clean_pass *c, uint32_t n)
{
    const js_node *node = &c->nodes[n];
    switch (c->action[n]) {
    case ACT_TAIL:
        return LEVEL_ADD;
    case ACT_OPERATOR:
        return operator_level(c->op[n]);
    case ACT_TEXT: case ACT_TRUE: case ACT_FALSE:
        return LEVEL_PRIMARY;
    default:
        break;
    }
    switch (node->type) {
    case JS_SEQUENCE_EXPRESSION:
        return LEVEL_SEQUENCE;
    case JS_ASSIGNMENT_EXPRESSION: case JS_ARROW_FUNCTION_EXPRESSION: case JS_YIELD_EXPRESSION:
        return LEVEL_ASSIGN;
    case JS_CONDITIONAL_EXPRESSION:
        return LEVEL_CONDITIONAL;
    case JS_BINARY_EXPRESSION: case JS_LOGICAL_EXPRESSION:
        return operator_level(node->op);
    case JS_UNARY_EXPRESSION: case JS_AWAIT_EXPRESSION:
        return LEVEL_UNARY;
    case JS_UPDATE_EXPRESSION:
        return node->flags & JS_PREFIX ? LEVEL_UNARY : LEVEL_POSTFIX;
    case JS_NEW_EXPRESSION: {
        uint32_t end = c->nodes[node->first].end;
        return memchr(c->src + end, '(', node->end - end) != NULL ? LEVEL_CALL : LEVEL_NEW;
    }
    case JS_CHAIN_EXPRESSION:
        return LEVEL_NEW;
    case JS_CALL_EXPRESSION: case JS_MEMBER_EXPRESSION: case JS_TAGGED_TEMPLATE_EXPRESSION: case JS_IMPORT_EXPRESSION:
        return LEVEL_CALL;
    default:
        return LEVEL_PRIMARY;
    }
}

/* Returns how tightly child n of a node p that keeps its text must bind to stand there without brackets. */
static bind_level place_level(const clean_pass *c, uint32_t p, uint32_t n)
{
    const js_node *parent = &c->nodes[p];
    int first = parent->first == n;
    switch (parent->type) {
    case JS_BINARY_EXPRESSION: case JS_LOGICAL_EXPRESSION:
        return operand_level(parent->op, !first);
    case JS_UNARY_EXPRESSION: case JS_AWAIT_EXPRESSION:
        return LEVEL_UNARY;
    case JS_MEMBER_EXPRESSION: case JS_TAGGED_TEMPLATE_EXPRESSION:
        return first ? LEVEL_CALL : LEVEL_ANY;
    case JS_CALL_EXPRESSION:
        return first ? LEVEL_CALL : LEVEL_ASSIGN;
    case JS_NEW_EXPRESSION:
        return first ? LEVEL_PRIMARY : LEVEL_ASSIGN;
    case JS_CLASS_DECLARATION: case JS_CLASS_EXPRESSION:
        return LEVEL_CALL;
    case JS_CONDITIONAL_EXPRESSION:
        return first ? LEVEL_NULLISH : LEVEL_ASSIGN;
    default:
        return LEVEL_ANY;
    }
}

/* Returns 1 when n is a function, class or object, which cannot start a statement as an expression, otherwise 0. */
static int is_block_like(const clean_pass *c, uint32_t n)
{
    uint8_t type = c->nodes[n].type;
    return type == JS_FUNCTION_EXPRESSION || type == JS_CLASS_EXPRESSION || type == JS_OBJECT_EXPRESSION
           || type == JS_OBJECT_PATTERN;
}

/* Returns the first child of node n that is not dropped, or 0. */
static uint32_t first_kept(const clean_pass *c, uint32_t n)
{
    uint32_t child = c->nodes[n].first;
    while (child != 0 && c->action[child] == ACT_DROP)
        child = c->nodes[child].next;
    return child;
}

/* Returns 1 when some child of node n is dropped, otherwise 0. */
static int has_dropped(const clean_pass *c, uint32_t n)
{
    for (uint32_t child = c->nodes[n].first; child != 0; child = c->nodes[child].next)
        if (c->action[child] == ACT_DROP)
            return 1;
    return 0;
}

/* Returns 1 when expression n, as it will be written, starts with something is_block_like() tells of, otherwise 0. */
static int starts_like_block(const clean_pass *c, uint32_t n)
{
    for (unsigned i = 0; i < MAX_DEPTH; i++) {
        uint32_t next = 0;
        if (c->action[n] == ACT_TAIL)
            next = c->link[n];
        else if (c->action[n] == ACT_OPERATOR || c->action[n] == ACT_CALL)
            next = c->nodes[c->nodes[n].first].next;
        else if (c->nodes[n].type == JS_SEQUENCE_EXPRESSION && has_dropped(c, n))
            next = first_kept(c, n);
        else if (c->action[n] == ACT_KEEP || c->action[n] == ACT_DOT)
            next = c->nodes[n].first != 0 && c->nodes[c->nodes[n].first].start == c->nodes[n].start ? c->nodes[n].first
                                                                                                   : 0;
        if (is_block_like(c, n) && (c->action[n] == ACT_KEEP))
            return 1;
        if (next == 0)
            return 0;
        n = next;
    }
    return 1;
}

/* Returns 1 when expression n stands in the first part of a for loop's head, where an "in" would end it, otherwise 0. */
static int is_in_for_head(const clean_pass *c, uint32_t n)
{
    for (unsigned i = 0; i < MAX_DEPTH; i++) {
        uint32_t p = c->names.parent[n];
        uint8_t type = c->nodes[p].type;
        if (type == JS_FOR_STATEMENT)
            return c->nodes[p].first == n;
        if (type <= JS_CLASS_DECLARATION && type != JS_VARIABLE_DECLARATION && type != JS_VARIABLE_DECLARATOR)
            return 0;
        n = p;
    }
    return 1;
}

/* Adds a task after those the current one has added. */
static void push_task(clean_writer *w, write_task t)
{
    void *tasks = w->tasks;
    if (clean_grow(w->c, &tasks, &w->cap, w->count, sizeof *w->tasks) != 0)
        return;
    w->tasks = tasks;
    w->tasks[w->count++] = t;
}

/* Adds a token to be written. */
static void push_word(clean_writer *w, const char *token)
{
    push_task(w, (write_task){.kind = DO_TOKEN, .token = token});
}

/* Adds bytes a to b of the source to be written. */
static void push_range(clean_writer *w, uint32_t a, uint32_t b)
{
    if (a < b)
        push_task(w, (write_task){.kind = DO_RANGE, .a = a, .b = b});
}

/* Adds node n to be written, in brackets when it binds less tightly than level. */
static void push_node(clean_writer *w, uint32_t n, bind_level level)
{
    push_task(w, (write_task){.kind = DO_NODE, .a = n, .level = (uint8_t)level});
}

/* Adds the first operand of something that is written anew, in brackets when it cannot start a statement. */
static void push_first(clean_writer *w, uint32_t n, bind_level level)
{
    push_node(w, n, is_block_like(w->c, n) && w->c->action[n] == ACT_KEEP ? LEVEL_BRACKETS : level);
}

/* Returns 1 when a byte can be part of a name or number, otherwise 0. */
static int is_word_byte(unsigned char b)
{
    return (b >= 'a' && b <= 'z') || (b >= 'A' && b <= 'Z') || (b >= '0' && b <= '9') || b == '_' || b == '$'
           || b == '\\' || b >= 0x80;
}

/*
 * Appends len bytes of s to the output, which stand at position at of the
 * source, or are new when that is NOT_IN_SOURCE. A space goes before them
 * when they would run together with a piece they did not follow there, and a
 * ';' when they start a statement that was rewritten and would now carry on
 * the one before it, which has none.
 */
static void write_bytes(clean_writer *w, const unsigned char *s, size_t len, uint32_t at)
{
    unsigned char last = w->out->len > 0 ? w->out->data[w->out->len - 1] : 0;
    if (len == 0)
        return;
    if (w->after_open_line && s[0] != '\0' && strchr("([`+-/", s[0]) != NULL)
        push_byte(w->out, ';');
    w->after_open_line = 0;
    if ((at == NOT_IN_SOURCE || at != w->source_end)
        && ((is_word_byte(last) && is_word_byte(s[0])) || ((last == '+' || last == '-') && s[0] == last)
            || (last == '/' && (s[0] == '/' || s[0] == '*' || is_word_byte(s[0]))) || (last == '<' && s[0] == '!')))
        push_byte(w->out, ' ');
    push_text(w->out, s, len);
    w->source_end = at == NOT_IN_SOURCE ? NOT_IN_SOURCE : at + (uint32_t)len;
}

/* Returns the kind of quote that the first string in expression n has, or a single one when there is none near. */
static char quote_of(const clean_pass *c, uint32_t n)
{
    for (unsigned i = 0; n != 0 && i < MAX_DEPTH; i++, n = c->nodes[n].first)
        if (c->nodes[n].type == JS_LITERAL)
            return c->nodes[n].op == JS_LIT_STRING ? (char)c->src[c->nodes[n].start] : '\'';
    return '\'';
}

/* Writes text v, the constant of node n, as a string literal. */
static void write_text(clean_writer *w, uint32_t n, uint32_t v)
{
    clean_pass *c = w->c;
    size_t len;
    out_buffer text = {0};
    if (const_text(&c->pool, v, &len) == NULL || len > w->limit || w->out->len > w->limit - len) {
        c->limit = 1;
        return;
    }
    char quote = c->op[n] == FROM_TABLE || c->op[n] == FROM_LOOKUP ? '\'' : quote_of(c, n);
    const_print(&c->pool, v, quote, &text);
    if (text.failed)
        c->failed = 1;
    else
        write_bytes(w, text.data, text.len, NOT_IN_SOURCE);
    free(text.data);
}

/* Counts what is written for node n in the statistics. */
static void count_change(clean_stats *stats, node_action action, uint8_t origin)
{
    if (action == ACT_OPERATOR || action == ACT_CALL || (action == ACT_TEXT && origin == FROM_LOOKUP))
        stats->lookups++;
    else if (action == ACT_TEXT && origin == FROM_TABLE)
        stats->strings++;
    else if (action == ACT_TAIL || (action == ACT_TEXT && origin == FROM_JOIN))
        stats->joins++;
}

/* Returns the position of the '[' of a member expression, between the end of its object and its name, past comments. */
static uint32_t find_bracket(const clean_pass *c, uint32_t from, uint32_t to)
{
    while (from < to && c->src[from] != '[') {
        if (c->src[from] == '/' && from + 1 < to && c->src[from + 1] == '*') {
            from += 2;
            while (from + 1 < to && !(c->src[from] == '*' && c->src[from + 1] == '/'))
                from++;
            from += 2;
        } else if (c->src[from] == '/' && from + 1 < to && c->src[from + 1] == '/') {
            while (from < to && c->src[from] != '\n' && c->src[from] != '\r')
                from++;
        } else {
            from++;
        }
    }
    return from;
}

/* Writes the name of property n, which has just been found to be plain. */
static void write_key(clean_writer *w, uint32_t n)
{
    char key[KEY_BYTES];
    uint32_t name = w->c->nodes[w->c->nodes[n].first].next;
    if (!clean_key(w->c, n, key))
        return;
    write_bytes(w, (const unsigned char *)key, strlen(key), NOT_IN_SOURCE);
    if (w->c->action[name] == ACT_TEXT)
        count_change(w->c->stats, ACT_TEXT, w->c->op[name]);
}

/* Returns 1 when statement n needs a ';' after it once what follows it on the next line is gone, otherwise 0. */
static int lacks_semicolon(const clean_pass *c, uint32_t n)
{
    for (;;) {
        switch (c->nodes[n].type) {
        case JS_IF_STATEMENT: case JS_FOR_STATEMENT: case JS_FOR_IN_STATEMENT: case JS_FOR_OF_STATEMENT:
        case JS_WHILE_STATEMENT: case JS_WITH_STATEMENT: case JS_LABELED_STATEMENT:
            n = c->nodes[n].last;
            break;
        case JS_EXPORT_NAMED_DECLARATION: case JS_EXPORT_DEFAULT_DECLARATION: {
            uint8_t type = c->nodes[c->nodes[n].last].type;
            return type != JS_FUNCTION_DECLARATION && type != JS_CLASS_DECLARATION
                   && c->src[c->nodes[n].end - 1] != ';';
        }
        case JS_EXPRESSION_STATEMENT: case JS_VARIABLE_DECLARATION: case JS_RETURN_STATEMENT:
        case JS_THROW_STATEMENT: case JS_BREAK_STATEMENT: case JS_CONTINUE_STATEMENT: case JS_DEBUGGER_STATEMENT:
        case JS_IMPORT_DECLARATION: case JS_EXPORT_ALL_DECLARATION:
            return c->src[c->nodes[n].end - 1] != ';';
        default:
            return 0;
        }
    }
}

/* Returns the position after the blanks and at most one line break that follow at. */
static uint32_t skip_blank(const clean_pass *c, uint32_t at, uint32_t end)
{
    while (at < end && (c->src[at] == ' ' || c->src[at] == '\t'))
        at++;
    if (at < end && c->src[at] == '\r')
        at++;
    return at < end && c->src[at] == '\n' ? at + 1 : at;
}

/* Returns 1 when statement n is nothing but a string as written in the file, as directives like 'use strict' are, otherwise 0. */
static int is_bare_string(const clean_pass *c, uint32_t n)
{
    const js_node *e = &c->nodes[c->nodes[n].first];
    return c->nodes[n].type == JS_EXPRESSION_STATEMENT && e->type == JS_LITERAL && e->op == JS_LIT_STRING
           && !(e->flags & JS_BRACKETS);
}

/*
 * Adds the tasks for the children of node n that stay, with the text of the
 * file between them. Where a statement is dropped, the one before it gets
 * the ';' that the line break behind it stood for. A string that now comes
 * first gets one before it, or else it would become a directive. In { a = 1 }
 * the name stands for both key and value, and only the value is written.
 */
static void push_children(clean_writer *w, uint32_t n)
{
    const clean_pass *c = w->c;
    const js_node *node = &c->nodes[n];
    uint32_t at = node->start;
    uint32_t before = 0;
    int is_moved = 0;
    int is_first = 1;
    uint32_t child = node->type == JS_PROPERTY && (node->flags & JS_SHORTHAND) ? node->last : node->first;
    for (; child != 0; child = c->nodes[child].next) {
        const js_node *k = &c->nodes[child];
        if (k->start < at)
            continue;
        if (c->action[child] == ACT_DROP) {
            if (before != 0 && lacks_semicolon(c, before))
                push_word(w, ";");
            before = 0;
            is_moved = is_first;
            push_range(w, at, k->start);
            at = skip_blank(c, k->end, node->end);
            continue;
        }
        push_range(w, at, k->start);
        if (is_moved && is_bare_string(c, child))
            push_word(w, ";");
        is_first &= is_bare_string(c, child);
        is_moved &= is_first;
        if (k->type == JS_EXPRESSION_STATEMENT && (c->state[child] & NODE_DIRTY) && before != 0
            && clean_in_list(c, child) && lacks_semicolon(c, before))
            push_task(w, (write_task){.kind = DO_GUARD});
        int changed = c->action[child] == ACT_OPERATOR || c->action[child] == ACT_TAIL;
        push_node(w, child, changed && !(k->flags & JS_BRACKETS) ? place_level(c, n, child) : LEVEL_ANY);
        at = k->end;
        before = child;
    }
    push_range(w, at, node->end);
}

/* Adds the tasks for a declaration or comma list n of which some parts are dropped, without brackets around a part. */
static void push_parts(clean_writer *w, uint32_t n)
{
    const clean_pass *c = w->c;
    const js_node *node = &c->nodes[n];
    int first = 1;
    int is_list = node->type == JS_SEQUENCE_EXPRESSION;
    if (!is_list)
        push_range(w, node->start, c->nodes[node->first].start);
    for (uint32_t child = node->first; child != 0; child = c->nodes[child].next) {
        if (c->action[child] == ACT_DROP)
            continue;
        if (!first)
            push_word(w, ",");
        push_node(w, child, is_list ? LEVEL_ASSIGN : LEVEL_ANY);
        first = 0;
    }
    if (!is_list)
        push_range(w, c->nodes[node->last].end, node->end);
}

/* Adds the tasks for an expression that stands where a statement starts, in brackets when it would be read as one. */
static void push_statement(clean_writer *w, uint32_t n, uint32_t e)
{
    const clean_pass *c = w->c;
    const js_node *node = &c->nodes[n];
    uint32_t kept = c->nodes[e].type == JS_SEQUENCE_EXPRESSION && has_dropped(c, e) ? first_kept(c, e) : 0;
    int is_text = c->nodes[n].type == JS_EXPRESSION_STATEMENT
                  && (c->action[e] == ACT_TEXT || (c->nodes[kept].type == JS_LITERAL && c->nodes[kept].op == JS_LIT_STRING));
    int brackets = !(c->nodes[e].flags & JS_BRACKETS) && (is_text || starts_like_block(c, e));
    push_range(w, node->start, c->nodes[e].start);
    push_node(w, e, brackets ? LEVEL_BRACKETS : LEVEL_ANY);
    push_range(w, c->nodes[e].end, node->end);
}

/* Adds the tasks that write node n, which has something to change in it, the way its action says. */
static void write_node(clean_writer *w, uint32_t n)
{
    clean_pass *c = w->c;
    const js_node *node = &c->nodes[n];
    uint32_t first = node->first;
    uint32_t left = c->nodes[first].next;
    uint32_t right = c->nodes[left].next;
    count_change(c->stats, (node_action)c->action[n], c->op[n]);
    switch (c->action[n]) {
    case ACT_TEXT:
        push_task(w, (write_task){.kind = DO_TEXT, .a = n, .b = clean_value(c, n)});
        break;
    case ACT_TAIL:
        push_first(w, c->link[n], LEVEL_ADD);
        push_word(w, node->type == JS_BINARY_EXPRESSION && c->src[c->nodes[left].start - 1] == ' ' ? " + " : "+");
        push_task(w, (write_task){.kind = DO_TEXT, .a = n, .b = c->value[n]});
        break;
    case ACT_OPERATOR:
        push_first(w, left, operand_level(c->op[n], 0));
        push_word(w, js_token_text(c->op[n]));
        push_node(w, right, operand_level(c->op[n], 1));
        break;
    case ACT_CALL:
        if (js_name_is(&c->names, left, "eval")) {
            push_word(w, "(0,");
            push_node(w, left, LEVEL_ANY);
            push_word(w, ")");
        } else {
            push_first(w, left, LEVEL_CALL);
        }
        push_word(w, "(");
        for (uint32_t a = right; a != 0; a = c->nodes[a].next) {
            if (a != right)
                push_word(w, ",");
            push_node(w, a, LEVEL_ASSIGN);
        }
        push_word(w, ")");
        break;
    case ACT_TRUE:
        push_word(w, "true");
        break;
    case ACT_FALSE:
        push_word(w, "false");
        break;
    case ACT_DOT: {
        int changed = c->action[first] == ACT_OPERATOR || c->action[first] == ACT_TAIL;
        push_range(w, node->start, c->nodes[first].start);
        push_node(w, first, changed && !(c->nodes[first].flags & JS_BRACKETS) ? LEVEL_CALL : LEVEL_ANY);
        push_range(w, c->nodes[first].end, find_bracket(c, c->nodes[first].end, c->nodes[left].start));
        if (!(node->flags & JS_OPTIONAL))
            push_word(w, ".");
        push_task(w, (write_task){.kind = DO_TOKEN, .a = n});
        break;
    }
    default:
        if ((node->type == JS_VARIABLE_DECLARATION || node->type == JS_SEQUENCE_EXPRESSION) && has_dropped(c, n))
            push_parts(w, n);
        else if (node->type == JS_EXPRESSION_STATEMENT)
            push_statement(w, n, first);
        else if ((node->type == JS_ARROW_FUNCTION_EXPRESSION && (node->flags & JS_EXPRESSION_BODY)
                  && !(c->nodes[node->last].flags & JS_BRACKETS) && starts_like_block(c, node->last)
                  && !is_block_like(c, node->last))
                 || (node->type == JS_EXPORT_DEFAULT_DECLARATION && !is_block_like(c, first)
                     && !(c->nodes[first].flags & JS_BRACKETS) && starts_like_block(c, first))) {
            uint32_t e = node->last;
            push_range(w, node->start, c->nodes[e].start);
            push_node(w, e, LEVEL_BRACKETS);
            push_range(w, c->nodes[e].end, node->end);
        } else {
            push_children(w, n);
        }
        break;
    }
}

/* Does one task: writes its bytes, or adds the tasks for the parts of its node. */
static void run_task(clean_writer *w, write_task t)
{
    const clean_pass *c = w->c;
    if (t.kind == DO_RANGE) {
        write_bytes(w, c->src + t.a, t.b - t.a, t.a);
    } else if (t.kind == DO_TOKEN) {
        if (t.token != NULL)
            write_bytes(w, (const unsigned char *)t.token, strlen(t.token), NOT_IN_SOURCE);
        else
            write_key(w, t.a);
    } else if (t.kind == DO_TEXT) {
        write_text(w, t.a, t.b);
    } else if (t.kind == DO_GUARD) {
        w->after_open_line = 1;
    } else {
        int in_head = c->action[t.a] == ACT_OPERATOR && is_in_for_head(c, t.a);
        int brackets = t.level == LEVEL_BRACKETS || in_head || (t.level != LEVEL_ANY && written_level(c, t.a) < t.level);
        if (brackets)
            push_word(w, "(");
        if (c->state[t.a] & NODE_DIRTY)
            write_node(w, t.a);
        else
            push_range(w, c->nodes[t.a].start, c->nodes[t.a].end);
        if (brackets)
            push_word(w, ")");
    }
}

/* Writes text v, unless it is 0, as the next item of a list at the end of the file, and notes in *is_open that there is one. */
static void write_item(clean_writer *w, uint32_t v, int *is_open)
{
    if (v == 0 || w->c->failed || w->c->limit)
        return;
    write_bytes(w, (const unsigned char *)(*is_open ? "," : "\n;["), *is_open ? 1 : 3, NOT_IN_SOURCE);
    write_text(w, 0, v);
    *is_open = 1;
}

/*
 * Writes the texts of the dropped string tables and lookup objects that
 * nothing asked for at the end, as a list that does nothing, so that none
 * is lost.
 */
static void write_unused(clean_writer *w)
{
    clean_pass *c = w->c;
    int is_open = 0;
    for (uint32_t t = 1; t < c->table_count; t++)
        for (uint32_t i = 0; c->tables[t].group != 0 && !c->groups[c->tables[t].group].kept && i < c->tables[t].count; i++)
            write_item(w, clean_unused_text(c, t, i), &is_open);
    for (uint32_t o = 1; o < c->object_count; o++) {
        const lookup_object *object = &c->objects[o];
        if (object->group == 0 || c->groups[object->group].kept)
            continue;
        for (uint32_t e = object->first; e < object->first + object->count; e++) {
            uint32_t v = c->entries[e].kind == ENTRY_TEXT && !c->entries[e].used ? clean_value(c, c->entries[e].node) : 0;
            write_item(w, c->pool.items[v].length > UNUSED_TEXT ? v : 0, &is_open);
        }
    }
    if (is_open)
        write_bytes(w, (const unsigned char *)"];\n", 3, NOT_IN_SOURCE);
}

int clean_write(clean_pass *c, out_buffer *out, size_t limit)
{
    clean_writer w = {.c = c, .out = out, .limit = limit};
    for (uint32_t n = 1; c->tool && n < c->names.node_count; n++)
        if (c->state[n] & NODE_SEEN)
            tidy_node(c, n);
    if (sweep(c) != 0)
        c->failed = 1;
    mark_changes(c);
    if (c->failed || c->limit || !(c->state[c->names.root] & NODE_DIRTY))
        return 0;
    push_node(&w, c->names.root, LEVEL_ANY);
    while (w.count > 0 && !c->failed && !c->limit) {
        write_task t = w.tasks[--w.count];
        uint32_t low = w.count;
        run_task(&w, t);
        for (uint32_t high = w.count; high > low + 1; low++) {
            high--;
            write_task moved = w.tasks[low];
            w.tasks[low] = w.tasks[high];
            w.tasks[high] = moved;
        }
        c->failed |= out->failed || c->pool.failed;
        c->limit |= out->len > limit || c->pool.full;
    }
    if (!c->failed && !c->limit)
        write_unused(&w);
    c->failed |= out->failed || c->pool.failed;
    c->limit |= out->len > limit || c->pool.full;
    free(w.tasks);
    return !c->failed && !c->limit && (out->len != c->len || memcmp(out->data, c->src, c->len) != 0);
}
