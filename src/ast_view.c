#include "ast_view.h"

#include "jslex.h"
#include "jsparse.h"
#include "normalise.h"
#include "outbuf.h"
#include "platform.h"
#include "platform_names.h"

#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#define KEPT_NAME_MAX PLATFORM_NAME_MAX

typedef enum {
    TASK_TEXT,
    TASK_NODE,
    TASK_NODES,
    TASK_KEY,
    TASK_BODY,
    TASK_EFFECT,
    TASK_EFFECTS,
    TASK_RETURN,
    TASK_THROW
} task_kind;

/* One step still to be written: a token, or a node and how it is meant. */
typedef struct {
    const char *text;
    uint32_t node;
    uint8_t kind;
} task;

/*
 * Writes one tree. The steps still to do are kept in an array and not on the
 * C stack, because a tree can be as deep as the file is long.
 */
typedef struct {
    const unsigned char *src;
    const js_node *nodes;
    out_buffer *out;
    int decode;
    int fixed_names;
    task *tasks;
    size_t count;
    size_t cap;
} ast_writer;

static void write_program(out_buffer *out, const unsigned char *data, size_t len, int decode, int fixed_names);

/* Appends one token to the stream. */
static void emit(ast_writer *w, const char *text)
{
    push_token(w->out, (const unsigned char *)text, strlen(text));
}

/* Adds one step after those already added by the current one. */
static void push_task(ast_writer *w, task_kind kind, const char *text, uint32_t node)
{
    if (w->count == w->cap) {
        size_t cap = w->cap ? w->cap * 2 : 256;
        task *bigger = realloc(w->tasks, cap * sizeof *bigger);
        if (bigger == NULL) {
            w->out->failed = 1;
            return;
        }
        w->tasks = bigger;
        w->cap = cap;
    }
    w->tasks[w->count++] = (task){text, node, (uint8_t)kind};
}

/* Adds a step that writes one token. */
static void push_word(ast_writer *w, const char *text)
{
    push_task(w, TASK_TEXT, text, 0);
}

/* Adds a step of the given kind for node n; index 0, a part that is not there, adds nothing. */
static void push_node(ast_writer *w, task_kind kind, uint32_t n)
{
    if (n != 0)
        push_task(w, kind, NULL, n);
}

/* Returns the first child of node n. */
static uint32_t first_of(const ast_writer *w, uint32_t n)
{
    return w->nodes[n].first;
}

/* Returns the node after n below the same parent, or 0. */
static uint32_t next_of(const ast_writer *w, uint32_t n)
{
    return w->nodes[n].next;
}

/* Returns 1 when node n is of the given type, otherwise 0. */
static int is_type(const ast_writer *w, uint32_t n, js_type type)
{
    return w->nodes[n].type == type;
}

/* Returns 1 when any of flags is set on node n, otherwise 0. */
static int has_flag(const ast_writer *w, uint32_t n, unsigned flags)
{
    return (w->nodes[n].flags & flags) != 0;
}

/* Returns 1 when node n is a number written as the single digit c, otherwise 0. */
static int is_digit_literal(const ast_writer *w, uint32_t n, unsigned char c)
{
    const js_node *node = &w->nodes[n];
    return node->type == JS_LITERAL && node->op == JS_LIT_NUMBER && node->end - node->start == 1
           && w->src[node->start] == c;
}

/* Returns 1 for the code point of a character that can be part of a name, otherwise 0; symbols are told by range. */
static int is_name_code(uint32_t c, int first)
{
    if (c < 0x80)
        return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '$'
               || (!first && c >= '0' && c <= '9');
    if (c < 0xC0)
        return c == 0xAA || c == 0xB5 || c == 0xBA || (!first && c == 0xB7);
    return c != 0xD7 && c != 0xF7 && c != 0x1680 && !(c >= 0x2000 && c <= 0x206F && c != 0x200C && c != 0x200D)
           && !(c >= 0x2190 && c < 0x2C00) && !(c >= 0x3000 && c <= 0x3004) && !(c >= 0xD800 && c < 0xF900)
           && c != 0xFEFF && !(c >= 0x1F000 && c < 0x20000);
}

/*
 * Returns 1 when the stream writes out the name s (n bytes), otherwise 0.
 * is_key tells whether it stands as a key, that is as a property, the name of
 * a member or an imported name, or alone as a variable.
 */
static int is_visible(const ast_writer *w, const unsigned char *s, size_t n, int is_key)
{
    return is_kept_name(s, n) || (w->fixed_names && (is_key ? is_platform_name(s, n) : is_platform_global(s, n)));
}

/*
 * Reads the text s (n bytes) of a string or a name, escapes decoded. Returns
 * 1 when it is an identifier name, with *token set to what the stream writes
 * for it: the name in buf when is_visible() says so, otherwise "I".
 * Returns 0 for any other text.
 */
static int name_token(const ast_writer *w, const unsigned char *s, size_t n, int is_key, char buf[KEPT_NAME_MAX + 1],
                      const char **token)
{
    size_t len = 0;
    for (size_t i = 0; i < n;) {
        uint32_t code;
        i += js_read_char(s + i, n - i, &code);
        if (code == UINT32_MAX)
            continue;
        if (!is_name_code(code, len == 0))
            return 0;
        if (len < KEPT_NAME_MAX)
            buf[len] = code < 0x80 ? (char)code : '?';
        len++;
    }
    if (len == 0)
        return 0;
    *token = "I";
    if (len <= KEPT_NAME_MAX && is_visible(w, (const unsigned char *)buf, len, is_key)) {
        buf[len] = '\0';
        *token = buf;
    }
    return 1;
}

/* Writes the name of identifier n, which is a key or a variable (see is_visible()). */
static void write_name(ast_writer *w, uint32_t n, int is_key)
{
    const js_node *node = &w->nodes[n];
    const unsigned char *s = w->src + node->start;
    size_t len = node->end - node->start;
    char buf[KEPT_NAME_MAX + 1];
    const char *token = "I";
    if (is_visible(w, s, len, is_key)) {
        push_token(w->out, s, len);
        return;
    }
    if (memchr(s, '\\', len) != NULL)
        name_token(w, s, len, is_key, buf, &token);
    emit(w, token);
}

/*
 * Returns 1 when n is a string whose value is an identifier name, with its
 * token as in name_token(), otherwise 0. A string that holds a payload stays
 * a string while decoding is on, so that the payload is written.
 */
static int string_as_name(const ast_writer *w, uint32_t n, char buf[KEPT_NAME_MAX + 1], const char **token)
{
    const js_node *node = &w->nodes[n];
    unsigned char *payload;
    size_t payload_len;
    if (node->type != JS_LITERAL || node->op != JS_LIT_STRING)
        return 0;
    const unsigned char *text = w->src + node->start + 1;
    size_t len = node->end - node->start - 2;
    if (!name_token(w, text, len, 1, buf, token))
        return 0;
    if (!w->decode || !decode_payload(text, len, 0, &payload, &payload_len))
        return 1;
    free(payload);
    return 0;
}

/* Writes what the stream has for the string text src[start..end): S, or its label when names are fixed. */
static void write_text(ast_writer *w, uint32_t start, uint32_t end)
{
    char buf[STRING_TOKEN_MAX];
    emit(w, w->fixed_names ? string_token(w->src + start, end - start, buf) : "S");
}

/* Writes a string whose text is src[start..end), after the stream of the payload in it when decoding is on. */
static void write_string(ast_writer *w, uint32_t start, uint32_t end)
{
    unsigned char *payload;
    size_t len;
    if (w->decode && decode_payload(w->src + start, end - start, 0, &payload, &len)) {
        write_program(w->out, payload, len, 0, w->fixed_names);
        free(payload);
    }
    write_text(w, start, end);
}

/* Writes a literal. */
static void write_literal(ast_writer *w, const js_node *node)
{
    switch (node->op) {
    case JS_LIT_STRING:
        write_string(w, node->start + 1, node->end - 1);
        break;
    case JS_LIT_NUMBER:
        emit(w, "N");
        break;
    case JS_LIT_REGEX:
        emit(w, "R");
        break;
    case JS_LIT_NULL:
        emit(w, "null");
        break;
    default:
        emit(w, node->op == JS_LIT_TRUE ? "true" : "false");
        break;
    }
}

/* Returns 1 when n is a template without expressions, otherwise 0. */
static int is_plain_template(const ast_writer *w, uint32_t n)
{
    return is_type(w, n, JS_TEMPLATE_LITERAL) && next_of(w, first_of(w, n)) == 0;
}

/* Returns 1 when n is a constant as rule 11 of ast_js() means it, otherwise 0. */
static int is_constant(const ast_writer *w, uint32_t n)
{
    static const char undefined[] = "undefined";
    const js_node *node = &w->nodes[n];
    if (node->type == JS_LITERAL || is_plain_template(w, n))
        return 1;
    if (node->type == JS_IDENTIFIER)
        return node->end - node->start == sizeof undefined - 1
               && memcmp(w->src + node->start, undefined, sizeof undefined - 1) == 0;
    const js_node *operand = &w->nodes[node->first];
    return node->type == JS_UNARY_EXPRESSION && operand->type == JS_LITERAL && operand->op == JS_LIT_NUMBER
           && (node->op == P_SUB || node->op == P_ADD || node->op == P_NOT || node->op == W_VOID);
}

/* Writes a unary expression, by rule 10 of ast_js(). */
static void write_unary(ast_writer *w, uint32_t n)
{
    uint8_t op = w->nodes[n].op;
    uint32_t operand = first_of(w, n);
    if (op == P_NOT && is_digit_literal(w, operand, '0')) {
        emit(w, "true");
    } else if (op == P_NOT && is_digit_literal(w, operand, '1')) {
        emit(w, "false");
    } else if (op == W_VOID && is_digit_literal(w, operand, '0')) {
        emit(w, "undefined");
    } else {
        emit(w, op == P_ADD ? "u+" : op == P_SUB ? "u-" : js_token_text(op));
        push_node(w, TASK_NODE, operand);
    }
}

/* Writes a binary or logical expression, by rule 11 of ast_js(). */
static void write_binary(ast_writer *w, uint32_t n)
{
    uint8_t op = w->nodes[n].op;
    uint32_t left = first_of(w, n);
    uint32_t right = next_of(w, left);
    int swap = op == P_GT || op == P_GE;
    if (op == P_EQ || op == P_NE || op == P_STRICT_EQ || op == P_STRICT_NE)
        swap = right != 0 && is_constant(w, left) && !is_constant(w, right);
    if (op == P_GT || op == P_STRICT_EQ)
        op = op == P_GT ? P_LT : P_EQ;
    else if (op == P_GE || op == P_STRICT_NE)
        op = op == P_GE ? P_LE : P_NE;
    emit(w, js_token_text(op));
    push_node(w, TASK_NODE, swap ? right : left);
    push_node(w, TASK_NODE, swap ? left : right);
}

/* Writes an assignment, by rule 13 of ast_js(). */
static void write_assignment(ast_writer *w, uint32_t n)
{
    uint8_t op = w->nodes[n].op;
    uint32_t target = first_of(w, n);
    if (op == P_ASSIGN || !is_type(w, target, JS_IDENTIFIER)) {
        emit(w, js_token_text(op));
        push_node(w, TASK_NODES, target);
        return;
    }
    emit(w, "=");
    write_name(w, target, 0);
    emit(w, js_token_text(op - P_ADD_ASSIGN + P_ADD));
    push_node(w, TASK_NODES, target);
}

/* Adds the steps for the name of member n of an object or class, which is its first child. */
static void push_key(ast_writer *w, uint32_t n)
{
    if (has_flag(w, n, JS_COMPUTED)) {
        push_word(w, "[");
        push_node(w, TASK_NODE, first_of(w, n));
        push_word(w, "]");
    } else {
        push_node(w, TASK_KEY, first_of(w, n));
    }
}

/* Writes the name n of a member, by rule 2 of ast_js(). */
static void write_key(ast_writer *w, uint32_t n)
{
    char buf[KEPT_NAME_MAX + 1];
    const char *token;
    if (string_as_name(w, n, buf, &token))
        emit(w, token);
    else if (is_type(w, n, JS_IDENTIFIER))
        write_name(w, n, 1);
    else
        push_node(w, TASK_NODE, n);
}

/* Writes a member access, by rule 2 of ast_js(). */
static void write_member(ast_writer *w, uint32_t n)
{
    char buf[KEPT_NAME_MAX + 1];
    const char *token;
    int optional = has_flag(w, n, JS_OPTIONAL);
    uint32_t object = first_of(w, n);
    uint32_t property = next_of(w, object);
    if (has_flag(w, n, JS_COMPUTED) && !(property != 0 && string_as_name(w, property, buf, &token))) {
        emit(w, optional ? "?[" : "[.");
        push_node(w, TASK_NODES, object);
        return;
    }
    emit(w, optional ? "?." : ".");
    push_node(w, TASK_NODE, object);
    push_node(w, TASK_KEY, property);
}

/* Writes a function of any kind, by rule 12 of ast_js(). */
static void write_function(ast_writer *w, uint32_t n)
{
    uint32_t c = first_of(w, n);
    uint32_t last = w->nodes[n].last;
    int is_expression = has_flag(w, n, JS_EXPRESSION_BODY);
    uint32_t body = is_expression || is_type(w, last, JS_BLOCK_STATEMENT) ? last : 0;
    emit(w, "function");
    if (has_flag(w, n, JS_ASYNC))
        emit(w, "async:");
    if (has_flag(w, n, JS_GENERATOR))
        emit(w, "*");
    if (c != 0 && has_flag(w, n, JS_HAS_NAME)) {
        push_node(w, TASK_NODE, c);
        c = next_of(w, c);
    }
    push_word(w, "(");
    for (; c != body; c = next_of(w, c))
        push_node(w, TASK_NODE, c);
    push_word(w, ")");
    push_word(w, "{");
    push_node(w, is_expression ? TASK_RETURN : TASK_BODY, body);
    push_word(w, "}");
}

/* Writes a class. */
static void write_class(ast_writer *w, uint32_t n)
{
    uint32_t c = first_of(w, n);
    emit(w, "class");
    if (has_flag(w, n, JS_HAS_NAME)) {
        push_node(w, TASK_NODE, c);
        c = next_of(w, c);
    }
    if (has_flag(w, n, JS_HAS_SUPER)) {
        push_word(w, "extends");
        push_node(w, TASK_NODE, c);
        c = next_of(w, c);
    }
    push_word(w, "(");
    push_node(w, TASK_NODES, first_of(w, c));
    push_word(w, ")");
}

/* Writes one member of an object or a class. */
static void write_member_definition(ast_writer *w, uint32_t n)
{
    uint32_t value = next_of(w, first_of(w, n));
    if (has_flag(w, n, JS_STATIC))
        emit(w, "static");
    if (has_flag(w, n, JS_GETTER | JS_SETTER))
        emit(w, has_flag(w, n, JS_GETTER) ? "get:" : "set:");
    else if (is_type(w, n, JS_PROPERTY))
        emit(w, ":");
    else if (is_type(w, n, JS_METHOD_DEFINITION))
        emit(w, "method");
    else
        emit(w, value != 0 ? "field=" : "field");
    push_key(w, n);
    push_node(w, TASK_NODE, value);
}

/* Writes a token and, after it, the children of n and a closing token. */
static void write_list(ast_writer *w, const char *open, uint32_t n, const char *close)
{
    emit(w, open);
    push_node(w, TASK_NODES, first_of(w, n));
    push_word(w, close);
}

/* Adds the steps for all but the last part of a, b, c as statements, and returns the last one. */
static uint32_t push_effects(ast_writer *w, uint32_t sequence)
{
    uint32_t c = first_of(w, sequence);
    for (; next_of(w, c) != 0; c = next_of(w, c))
        push_node(w, TASK_EFFECT, c);
    return c;
}

/* Returns 1 when n is "!a", rule 10 of ast_js() left aside, otherwise 0. */
static int is_negation(const ast_writer *w, uint32_t n)
{
    uint32_t operand = first_of(w, n);
    return is_type(w, n, JS_UNARY_EXPRESSION) && w->nodes[n].op == P_NOT && operand != 0
           && !is_digit_literal(w, operand, '0') && !is_digit_literal(w, operand, '1');
}

/* Adds the steps for a condition, negated when negate is set. */
static void push_condition(ast_writer *w, uint32_t n, int negate)
{
    if (negate && (is_digit_literal(w, n, '0') || is_digit_literal(w, n, '1'))) {
        push_word(w, is_digit_literal(w, n, '0') ? "true" : "false");
        return;
    }
    if (negate)
        push_word(w, "!");
    push_node(w, TASK_NODE, n);
}

/* Returns 1 when branch n, written as kind says, ends in a jump, otherwise 0. */
static int branch_jumps(const ast_writer *w, uint32_t n, task_kind kind)
{
    return kind == TASK_RETURN || (kind == TASK_BODY && has_flag(w, n, JS_JUMPS));
}

/* Adds the steps for one block: '{', node n written as kind says, and '}'. */
static void push_block(ast_writer *w, task_kind kind, uint32_t n)
{
    push_word(w, "{");
    push_node(w, kind, n);
    push_word(w, "}");
}

/* Returns 1 when statement n is empty or a block of nothing but empty statements, otherwise 0. */
static int is_empty_body(const ast_writer *w, uint32_t n)
{
    if (is_type(w, n, JS_EMPTY_STATEMENT))
        return 1;
    if (!is_type(w, n, JS_BLOCK_STATEMENT))
        return 0;
    uint32_t c = first_of(w, n);
    while (c != 0 && is_type(w, c, JS_EMPTY_STATEMENT))
        c = next_of(w, c);
    return c == 0;
}

/*
 * Adds the steps for "if (test) yes; else no;" (no is 0 without an else, and
 * negate stands for a '!' before test), by rules 1, 5, 8 and 9 of ast_js().
 * The branches are statements, or expressions that kind turns into statements.
 * Whether they are empty is looked up once, however many '!' are stripped.
 */
static void push_if(ast_writer *w, uint32_t test, int negate, uint32_t yes, uint32_t no, task_kind kind)
{
    int yes_empty = is_empty_body(w, yes);
    if (is_empty_body(w, no))
        no = 0;
    for (;;) {
        if (!negate && is_type(w, test, JS_SEQUENCE_EXPRESSION)) {
            test = push_effects(w, test);
            continue;
        }
        if (no == 0 || !(negate || is_negation(w, test))
            || (branch_jumps(w, yes, kind) && !branch_jumps(w, no, kind)))
            break;
        if (!negate)
            test = first_of(w, test);
        negate = 0;
        uint32_t other = yes;
        yes = no;
        no = yes_empty ? 0 : other;
        yes_empty = 0;
    }
    push_word(w, "if");
    push_condition(w, test, negate);
    push_block(w, kind, yes);
    if (no != 0 && branch_jumps(w, yes, kind)) {
        push_node(w, kind, no);
    } else if (no != 0) {
        push_word(w, "else");
        push_block(w, kind, no);
    }
}

/* Writes expression n as a statement, by rules 5 and 6 of ast_js(). */
static void write_effect(ast_writer *w, uint32_t n)
{
    uint32_t left = first_of(w, n);
    uint32_t right = next_of(w, left);
    uint8_t op = w->nodes[n].op;
    if (is_type(w, n, JS_SEQUENCE_EXPRESSION))
        push_node(w, TASK_EFFECTS, left);
    else if (is_type(w, n, JS_CONDITIONAL_EXPRESSION))
        push_if(w, left, 0, right, next_of(w, right), TASK_EFFECT);
    else if (is_type(w, n, JS_LOGICAL_EXPRESSION) && op != P_NULLISH)
        push_if(w, left, op == P_OR, right, 0, TASK_EFFECT);
    else
        push_node(w, TASK_NODE, n);
}

/* Writes a return or throw of expression n, by rules 5 and 7 of ast_js(). */
static void write_return(ast_writer *w, uint32_t n, task_kind kind)
{
    while (is_type(w, n, JS_SEQUENCE_EXPRESSION))
        n = push_effects(w, n);
    if (kind == TASK_RETURN && is_type(w, n, JS_CONDITIONAL_EXPRESSION)) {
        uint32_t yes = next_of(w, first_of(w, n));
        push_if(w, first_of(w, n), 0, yes, next_of(w, yes), TASK_RETURN);
        return;
    }
    push_word(w, kind == TASK_RETURN ? "return" : "throw");
    push_node(w, TASK_NODE, n);
}

/* Adds the steps for the body n of a loop or a with statement. */
static void push_loop_body(ast_writer *w, uint32_t n)
{
    push_block(w, TASK_BODY, n);
}

/* Writes a for loop, by rules 3 and 5 of ast_js(). */
static void write_for(ast_writer *w, uint32_t n)
{
    uint32_t init = first_of(w, n);
    uint32_t test = next_of(w, init);
    uint32_t update = next_of(w, test);
    while (is_type(w, init, JS_SEQUENCE_EXPRESSION))
        init = push_effects(w, init);
    if (is_type(w, init, JS_VARIABLE_DECLARATION)) {
        init = first_of(w, init);
        for (; next_of(w, init) != 0; init = next_of(w, init))
            push_node(w, TASK_NODE, init);
    }
    push_word(w, "for");
    push_node(w, TASK_NODE, is_type(w, init, JS_NONE) ? 0 : init);
    push_word(w, ";");
    push_node(w, TASK_NODE, is_type(w, test, JS_NONE) ? 0 : test);
    push_word(w, ";");
    push_node(w, TASK_NODE, is_type(w, update, JS_NONE) ? 0 : update);
    push_loop_body(w, next_of(w, update));
}

/* Writes a for-in, for-of or for-await loop, a while loop, by rule 14 of ast_js(), or a with statement. */
static void write_loop(ast_writer *w, uint32_t n)
{
    uint32_t c = first_of(w, n);
    if (is_type(w, n, JS_WHILE_STATEMENT)) {
        emit(w, "for");
        emit(w, ";");
        push_node(w, TASK_NODE, c);
        push_word(w, ";");
    } else if (is_type(w, n, JS_WITH_STATEMENT)) {
        emit(w, "with");
        push_node(w, TASK_NODE, c);
    } else {
        emit(w, is_type(w, n, JS_FOR_IN_STATEMENT) ? "forin" : has_flag(w, n, JS_ASYNC) ? "forawait" : "forof");
        push_node(w, TASK_NODE, c);
        c = next_of(w, c);
        push_node(w, TASK_NODE, c);
    }
    push_loop_body(w, next_of(w, c));
}

/* Writes a do-while loop. */
static void write_do(ast_writer *w, uint32_t n)
{
    uint32_t body = first_of(w, n);
    emit(w, "do");
    push_loop_body(w, body);
    push_word(w, "while");
    push_node(w, TASK_NODE, next_of(w, body));
}

/* Writes a switch statement or one case of it. */
static void write_switch(ast_writer *w, uint32_t n)
{
    uint32_t c = first_of(w, n);
    if (is_type(w, n, JS_SWITCH_CASE)) {
        emit(w, has_flag(w, n, JS_HAS_TEST) ? "case" : "default");
        push_node(w, TASK_NODES, c);
        return;
    }
    emit(w, "switch");
    push_node(w, TASK_NODE, c);
    push_word(w, "(");
    push_node(w, TASK_NODES, next_of(w, c));
    push_word(w, ")");
}

/* Writes a try statement. */
static void write_try(ast_writer *w, uint32_t n)
{
    uint32_t c = first_of(w, n);
    emit(w, "try");
    push_node(w, TASK_NODE, c);
    c = next_of(w, c);
    if (c != 0 && has_flag(w, n, JS_HAS_HANDLER)) {
        push_word(w, "catch");
        push_node(w, TASK_NODES, first_of(w, c));
        c = next_of(w, c);
    }
    if (c != 0 && has_flag(w, n, JS_HAS_FINALLY)) {
        push_word(w, "finally");
        push_node(w, TASK_NODE, c);
    }
}

/* Writes one variable of a declaration, by rule 3 of ast_js(). */
static void write_variable(ast_writer *w, uint32_t n)
{
    uint32_t target = first_of(w, n);
    emit(w, "var");
    if (next_of(w, target) != 0)
        emit(w, "=");
    push_node(w, TASK_NODES, target);
}

/* Returns 1 when n is one of the names in an import or export, otherwise 0. */
static int is_specifier(const ast_writer *w, uint32_t n)
{
    uint8_t type = w->nodes[n].type;
    return type == JS_IMPORT_SPECIFIER || type == JS_IMPORT_DEFAULT_SPECIFIER
           || type == JS_IMPORT_NAMESPACE_SPECIFIER || type == JS_EXPORT_SPECIFIER;
}

/* Writes one name of an import or export, or one attribute. The name that an import gives to a variable is no key. */
static void write_specifier(ast_writer *w, uint32_t n)
{
    uint32_t c = first_of(w, n);
    uint32_t second = next_of(w, c);
    int is_whole = is_type(w, n, JS_IMPORT_DEFAULT_SPECIFIER) || is_type(w, n, JS_IMPORT_NAMESPACE_SPECIFIER);
    int is_variable = is_type(w, n, JS_IMPORT_SPECIFIER) && is_type(w, second, JS_IDENTIFIER);
    emit(w, is_type(w, n, JS_IMPORT_DEFAULT_SPECIFIER) ? "default" : is_whole ? "*" : ":");
    push_node(w, is_whole ? TASK_NODE : TASK_KEY, c);
    push_node(w, is_variable || is_type(w, n, JS_IMPORT_ATTRIBUTE) ? TASK_NODE : TASK_KEY, second);
}

/* Writes an import or export declaration, exported variables one by one by rule 3 of ast_js(). */
static void write_module(ast_writer *w, uint32_t n)
{
    uint32_t c = first_of(w, n);
    int is_import = is_type(w, n, JS_IMPORT_DECLARATION);
    if (is_type(w, c, JS_VARIABLE_DECLARATION)) {
        for (c = first_of(w, c); c != 0; c = next_of(w, c)) {
            push_word(w, "export");
            push_node(w, TASK_NODE, c);
        }
        return;
    }
    emit(w, is_import ? "import" : "export");
    if (is_type(w, n, JS_EXPORT_DEFAULT_DECLARATION)) {
        emit(w, "default");
        push_node(w, TASK_NODE, c);
        return;
    }
    if (is_type(w, n, JS_EXPORT_ALL_DECLARATION)) {
        emit(w, "*");
        if (has_flag(w, n, JS_HAS_NAME)) {
            push_node(w, TASK_KEY, c);
            c = next_of(w, c);
        }
    } else if (is_specifier(w, c) || (!is_import && (c == 0 || has_flag(w, n, JS_HAS_SOURCE)))) {
        push_word(w, "(");
        for (; is_specifier(w, c); c = next_of(w, c))
            push_node(w, TASK_NODE, c);
        push_word(w, ")");
    }
    push_node(w, TASK_NODE, c);
    c = next_of(w, c);
    if (c != 0) {
        push_word(w, "with");
        push_word(w, "(");
        push_node(w, TASK_NODES, c);
        push_word(w, ")");
    }
}

/* Writes the start of node n and adds the steps for the rest of it. */
static void write_node(ast_writer *w, uint32_t n)
{
    const js_node *node = &w->nodes[n];
    uint32_t c = node->first;
    switch (node->type) {
    case JS_NONE:
        emit(w, ",");
        break;
    case JS_ERROR:
        emit(w, "?");
        break;
    case JS_PROGRAM:
    case JS_VARIABLE_DECLARATION:
    case JS_CHAIN_EXPRESSION:
        push_node(w, TASK_NODES, c);
        break;
    case JS_EXPRESSION_STATEMENT:
        push_node(w, TASK_EFFECT, c);
        break;
    case JS_STATIC_BLOCK:
        emit(w, "static");
        write_list(w, "{", n, "}");
        break;
    case JS_BLOCK_STATEMENT:
        write_list(w, "{", n, "}");
        break;
    case JS_DEBUGGER_STATEMENT:
        emit(w, "debugger");
        break;
    case JS_RETURN_STATEMENT:
        if (c == 0)
            emit(w, "return;");
        push_node(w, TASK_RETURN, c);
        break;
    case JS_THROW_STATEMENT:
        push_node(w, TASK_THROW, c);
        break;
    case JS_LABELED_STATEMENT:
        emit(w, "label");
        push_node(w, TASK_NODES, c);
        break;
    case JS_BREAK_STATEMENT:
        emit(w, c != 0 ? "break:" : "break");
        push_node(w, TASK_NODE, c);
        break;
    case JS_CONTINUE_STATEMENT:
        emit(w, c != 0 ? "continue:" : "continue");
        push_node(w, TASK_NODE, c);
        break;
    case JS_IF_STATEMENT:
        push_if(w, c, 0, next_of(w, c), next_of(w, next_of(w, c)), TASK_BODY);
        break;
    case JS_SWITCH_STATEMENT:
    case JS_SWITCH_CASE:
        write_switch(w, n);
        break;
    case JS_TRY_STATEMENT:
        write_try(w, n);
        break;
    case JS_FOR_STATEMENT:
        write_for(w, n);
        break;
    case JS_WITH_STATEMENT:
    case JS_WHILE_STATEMENT:
    case JS_FOR_IN_STATEMENT:
    case JS_FOR_OF_STATEMENT:
        write_loop(w, n);
        break;
    case JS_DO_WHILE_STATEMENT:
        write_do(w, n);
        break;
    case JS_VARIABLE_DECLARATOR:
        write_variable(w, n);
        break;
    case JS_IMPORT_DECLARATION:
    case JS_EXPORT_NAMED_DECLARATION:
    case JS_EXPORT_DEFAULT_DECLARATION:
    case JS_EXPORT_ALL_DECLARATION:
        write_module(w, n);
        break;
    case JS_IMPORT_SPECIFIER:
    case JS_IMPORT_DEFAULT_SPECIFIER:
    case JS_IMPORT_NAMESPACE_SPECIFIER:
    case JS_IMPORT_ATTRIBUTE:
    case JS_EXPORT_SPECIFIER:
        write_specifier(w, n);
        break;
    case JS_IDENTIFIER:
        write_name(w, n, 0);
        break;
    case JS_PRIVATE_IDENTIFIER:
        emit(w, "#");
        break;
    case JS_LITERAL:
        write_literal(w, node);
        break;
    case JS_THIS_EXPRESSION:
        emit(w, "this");
        break;
    case JS_SUPER:
        emit(w, "super");
        break;
    case JS_ARRAY_EXPRESSION:
    case JS_ARRAY_PATTERN:
        write_list(w, "[", n, "]");
        break;
    case JS_OBJECT_EXPRESSION:
    case JS_OBJECT_PATTERN:
        write_list(w, "o(", n, ")");
        break;
    case JS_PROPERTY:
    case JS_METHOD_DEFINITION:
    case JS_PROPERTY_DEFINITION:
        write_member_definition(w, n);
        break;
    case JS_FUNCTION_DECLARATION:
    case JS_FUNCTION_EXPRESSION:
    case JS_ARROW_FUNCTION_EXPRESSION:
        write_function(w, n);
        break;
    case JS_CLASS_DECLARATION:
    case JS_CLASS_EXPRESSION:
        write_class(w, n);
        break;
    case JS_UNARY_EXPRESSION:
        write_unary(w, n);
        break;
    case JS_UPDATE_EXPRESSION:
        if (node->flags & JS_PREFIX)
            emit(w, js_token_text(node->op));
        else
            emit(w, node->op == P_INCREMENT ? "p++" : "p--");
        push_node(w, TASK_NODE, c);
        break;
    case JS_BINARY_EXPRESSION:
    case JS_LOGICAL_EXPRESSION:
        write_binary(w, n);
        break;
    case JS_ASSIGNMENT_EXPRESSION:
        write_assignment(w, n);
        break;
    case JS_ASSIGNMENT_PATTERN:
        emit(w, "=");
        push_node(w, TASK_NODES, c);
        break;
    case JS_CONDITIONAL_EXPRESSION:
        emit(w, "?:");
        push_node(w, TASK_NODES, c);
        break;
    case JS_MEMBER_EXPRESSION:
        write_member(w, n);
        break;
    case JS_CALL_EXPRESSION:
        write_list(w, node->flags & JS_OPTIONAL ? "?(" : "(", n, ")");
        break;
    case JS_NEW_EXPRESSION:
        write_list(w, "new(", n, ")");
        break;
    case JS_IMPORT_EXPRESSION:
        emit(w, "(");
        write_list(w, "import", n, ")");
        break;
    case JS_META_PROPERTY:
        emit(w, w->src[node->start] == 'n' ? "new.target" : "import.meta");
        break;
    case JS_SEQUENCE_EXPRESSION:
        write_list(w, ",(", n, ")");
        break;
    case JS_YIELD_EXPRESSION:
        emit(w, node->flags & JS_GENERATOR ? "yield*" : c != 0 ? "yield" : "yield;");
        push_node(w, TASK_NODE, c);
        break;
    case JS_AWAIT_EXPRESSION:
        emit(w, "await");
        push_node(w, TASK_NODE, c);
        break;
    case JS_TEMPLATE_LITERAL:
        if (is_plain_template(w, n))
            write_string(w, w->nodes[c].start, w->nodes[c].end);
        else
            write_list(w, "T", n, ")");
        break;
    case JS_TEMPLATE_ELEMENT:
        write_text(w, node->start, node->end);
        break;
    case JS_TAGGED_TEMPLATE_EXPRESSION:
        emit(w, "`");
        push_node(w, TASK_NODES, c);
        break;
    case JS_SPREAD_ELEMENT:
    case JS_REST_ELEMENT:
        emit(w, "...");
        push_node(w, TASK_NODE, c);
        break;
    default:
        break;
    }
}

/* Does one step: writes what comes first and adds the steps for the rest in the order they are to be done. */
static void run_task(ast_writer *w, task t)
{
    switch (t.kind) {
    case TASK_TEXT:
        emit(w, t.text);
        break;
    case TASK_NODE:
        write_node(w, t.node);
        break;
    case TASK_NODES:
    case TASK_EFFECTS:
        push_node(w, t.kind == TASK_NODES ? TASK_NODE : TASK_EFFECT, t.node);
        push_node(w, (task_kind)t.kind, next_of(w, t.node));
        break;
    case TASK_KEY:
        write_key(w, t.node);
        break;
    case TASK_BODY:
        if (is_type(w, t.node, JS_BLOCK_STATEMENT))
            push_node(w, TASK_NODES, first_of(w, t.node));
        else
            push_node(w, TASK_NODE, t.node);
        break;
    case TASK_EFFECT:
        write_effect(w, t.node);
        break;
    default:
        write_return(w, t.node, (task_kind)t.kind);
        break;
    }
}

/*
 * Appends the stream of len bytes of JavaScript to out, with the payloads of
 * its string literals before their S when decode is set, and names and strings
 * as ast_js_ex() describes for fixed_names.
 */
static void write_program(out_buffer *out, const unsigned char *data, size_t len, int decode, int fixed_names)
{
    js_tree tree;
    if (js_parse(data, len, &tree) != 0) {
        out->failed = 1;
        return;
    }
    ast_writer w = {.src = data, .nodes = tree.nodes, .out = out, .decode = decode, .fixed_names = fixed_names};
    push_node(&w, TASK_NODE, tree.root);
    while (w.count > 0 && !out->failed) {
        task t = w.tasks[--w.count];
        size_t low = w.count;
        run_task(&w, t);
        for (size_t high = w.count; high > low + 1; low++) {
            high--;
            task moved = w.tasks[low];
            w.tasks[low] = w.tasks[high];
            w.tasks[high] = moved;
        }
    }
    free(w.tasks);
    js_tree_free(&tree);
}

unsigned char *ast_js(const unsigned char *data, size_t len, int decode, size_t *out_len)
{
    return ast_js_ex(data, len, decode, 0, out_len);
}

unsigned char *ast_js_ex(const unsigned char *data, size_t len, int decode, int fixed_names, size_t *out_len)
{
    if ((data == NULL && len > 0) || out_len == NULL) {
        errno = EINVAL;
        return NULL;
    }
    out_buffer out = {0};
    unsigned char *payload;
    size_t payload_len;
    if (len > BIG_WORK_BYTES)
        big_work_begin();
    if (decode && decode_payload(data, len, 1, &payload, &payload_len)) {
        write_program(&out, payload, payload_len, 0, fixed_names);
        free(payload);
    } else {
        write_program(&out, data, len, decode, fixed_names);
    }
    if (len > BIG_WORK_BYTES)
        big_work_end();
    unsigned char *stream = take_bytes(&out, out_len);
    if (stream == NULL)
        errno = ENOMEM;
    return stream;
}
