#include "jsparse.h"

#include "jslex.h"

#include <stdlib.h>
#include <string.h>

#define BINARY_LEVELS 12

typedef enum {
    PANIC_NONE,
    PANIC_BARE,
    PANIC_MARKED
} panic_state;

/* What the code being parsed is in: whether await and yield are operators, and whether "in" ends the expression. */
typedef struct {
    uint8_t await_operator;
    uint8_t await_unsure;
    uint8_t yield_operator;
    uint8_t no_in;
} js_context;

/*
 * Parser state: the current token, one token read ahead, the tree so far, the
 * nesting depth, whether a syntax error is being unwound (and whether its node
 * is in the tree already), whether the expression just read is an arrow
 * function without brackets around it, which no operator can follow, and
 * whether the file has declared something called await. last_end is where the
 * token before the current one ends, and inner_end the same before the token
 * that closed the last list of items.
 */
typedef struct {
    js_lexer lex;
    js_token tok;
    js_token ahead;
    js_tree tree;
    js_context ctx;
    uint32_t depth;
    uint32_t last_end;
    uint32_t inner_end;
    uint8_t has_ahead;
    uint8_t previous;
    uint8_t panic;
    uint8_t arrow;
    uint8_t await_declared;
    uint8_t oom;
} js_parser;

static uint32_t parse_statement(js_parser *p);
static uint32_t parse_assign(js_parser *p);
static uint32_t parse_expression(js_parser *p);
static uint32_t parse_primary(js_parser *p);
static uint32_t parse_unary(js_parser *p);
static uint32_t parse_block(js_parser *p, js_type type);

/* Returns node n of the tree. The pointer is good until the next new_node(). */
static js_node *at(js_parser *p, uint32_t n)
{
    return &p->tree.nodes[n];
}

/* Records that memory ran out, which stops the parser. */
static void out_of_memory(js_parser *p)
{
    p->oom = 1;
    p->panic = PANIC_MARKED;
    p->has_ahead = 0;
    p->tok = (js_token){.id = TOK_EOF, .start = p->lex.len, .end = p->lex.len};
}

/* Moves to the next token. */
static void next(js_parser *p)
{
    if (p->oom)
        return;
    p->previous = p->tok.id;
    p->last_end = p->tok.end;
    if (p->has_ahead) {
        p->tok = p->ahead;
        p->has_ahead = 0;
    } else {
        js_lex_next(&p->lex, &p->tok);
    }
    if (p->lex.failed)
        out_of_memory(p);
}

/* Returns the token after the current one without moving. */
static const js_token *peek(js_parser *p)
{
    if (!p->has_ahead) {
        js_lex_next(&p->lex, &p->ahead);
        p->has_ahead = 1;
    }
    return &p->ahead;
}

/* Returns a new node of the given type over the range start to end, or 0 when memory runs out. */
static uint32_t new_node(js_parser *p, js_type type, uint32_t start, uint32_t end)
{
    js_tree *t = &p->tree;
    if (p->oom)
        return 0;
    if (t->count == t->cap) {
        uint32_t cap = t->cap > UINT32_MAX / 2 ? UINT32_MAX : t->cap * 2;
        js_node *bigger = cap > t->cap ? realloc(t->nodes, (size_t)cap * sizeof *bigger) : NULL;
        if (bigger == NULL) {
            out_of_memory(p);
            return 0;
        }
        t->nodes = bigger;
        t->cap = cap;
    }
    t->nodes[t->count] = (js_node){.type = (uint8_t)type, .start = start, .end = end};
    return t->count++;
}

/* Returns a new node of the given type that starts at the current token. */
static uint32_t node_here(js_parser *p, js_type type)
{
    return new_node(p, type, p->tok.start, p->tok.end);
}

/*
 * Returns a new node of the given type with first as its first child. It
 * starts at start, which is before first when that stands in brackets.
 */
static uint32_t node_around(js_parser *p, js_type type, uint32_t start, uint32_t first)
{
    uint32_t n = new_node(p, type, start, at(p, first)->end);
    if (n != 0) {
        at(p, n)->first = first;
        at(p, n)->last = first;
    }
    return n;
}

/* Lets node n end where the last token read ends, unless that is before its start, and returns n. */
static uint32_t close_node(js_parser *p, uint32_t n)
{
    if (n != 0 && p->last_end > at(p, n)->start)
        at(p, n)->end = p->last_end;
    return n;
}

/*
 * Closes every node from n down to stop, which is left alone, going from
 * each to its last child. While an error is unwound the nodes keep the range
 * they have.
 */
static void close_chain(js_parser *p, uint32_t n, uint32_t stop)
{
    for (; !p->panic && n != 0 && n != stop; n = at(p, n)->last)
        close_node(p, n);
}

/* Makes child the last child of parent; 0 for either is ignored. */
static void append(js_parser *p, uint32_t parent, uint32_t child)
{
    if (parent == 0 || child == 0)
        return;
    if (at(p, parent)->first == 0)
        at(p, parent)->first = child;
    else
        at(p, at(p, parent)->last)->next = child;
    at(p, parent)->last = child;
}

/* Adds flags to node n. */
static void set_flags(js_parser *p, uint32_t n, unsigned flags)
{
    if (n != 0)
        at(p, n)->flags |= (uint16_t)flags;
}

/* Starts unwinding to the innermost statement list, which marks the error and skips what follows. */
static void fail(js_parser *p)
{
    if (p->panic == PANIC_NONE)
        p->panic = PANIC_BARE;
}

/* Like fail(), and returns the error node, to stand where something could not be read. */
static uint32_t fail_node(js_parser *p)
{
    if (p->panic != PANIC_NONE)
        return 0;
    p->panic = PANIC_MARKED;
    return node_here(p, JS_ERROR);
}

/* Counts one more level of nesting, which p->depth-- ends. Returns 0 when the code is nested too deeply, otherwise 1. */
static int enter(js_parser *p)
{
    if (p->depth >= JS_MAX_DEPTH) {
        p->tree.is_too_deep = 1;
        return 0;
    }
    p->depth++;
    return 1;
}

/* Moves past the current token when it is id. Returns whether it was. */
static int eat(js_parser *p, js_token_id id)
{
    if (p->panic || p->tok.id != id)
        return 0;
    next(p);
    return 1;
}

/* Moves past the current token, which must be id. Returns 1, or 0 after failing. */
static int expect(js_parser *p, js_token_id id)
{
    if (eat(p, id))
        return 1;
    fail(p);
    return 0;
}

/* Returns 1 for a token that can name a variable, otherwise 0. */
static int is_identifier(uint8_t id)
{
    return id >= TOK_NAME && id <= W_YIELD;
}

/* Returns 1 for a token that can name a property after a dot, otherwise 0. */
static int is_word(uint8_t id)
{
    return id >= TOK_NAME;
}

/* Returns 1 for a token that can start the name of an object or class member, otherwise 0. */
static int starts_member(uint8_t id)
{
    return is_word(id) || id == TOK_STRING || id == TOK_NUMBER || id == TOK_PRIVATE || id == P_LBRACKET;
}

/* Returns 1 for a token that can start an expression, otherwise 0. */
static int starts_expression(uint8_t id)
{
    switch (id) {
    case TOK_NUMBER: case TOK_STRING: case TOK_TEMPLATE: case TOK_PRIVATE: case P_LBRACE: case P_LPAREN:
    case P_LBRACKET: case P_NOT: case P_TILDE: case P_INCREMENT: case P_DECREMENT: case P_ADD: case P_SUB:
    case P_DIV: case P_DIV_ASSIGN: case W_CLASS: case W_DELETE: case W_FALSE: case W_FUNCTION: case W_IMPORT:
    case W_NEW: case W_NULL: case W_SUPER: case W_THIS: case W_TRUE: case W_TYPEOF: case W_VOID:
        return 1;
    default:
        return is_identifier(id);
    }
}

/* Ends a statement at a ';', or where a line break, a '}' or the end of the input stands for one. */
static void end_statement(js_parser *p)
{
    if (p->panic || eat(p, P_SEMICOLON) || p->tok.newline || p->tok.id == P_RBRACE || p->tok.id == TOK_EOF)
        return;
    fail(p);
}

/* Reads the current token as a node of the given type without children. */
static uint32_t parse_leaf(js_parser *p, js_type type)
{
    uint32_t n = node_here(p, type);
    next(p);
    return n;
}

/* Reads a literal of the given kind. */
static uint32_t parse_literal(js_parser *p, js_literal kind)
{
    uint32_t n = parse_leaf(p, JS_LITERAL);
    at(p, n)->op = (uint8_t)kind;
    return n;
}

/* Reads a variable name. */
static uint32_t parse_identifier(js_parser *p)
{
    if (p->panic || !is_identifier(p->tok.id))
        return fail_node(p);
    return parse_leaf(p, JS_IDENTIFIER);
}

/* Reads the name that a variable, a function or a class declares, noting one called await (see allows_await()). */
static uint32_t parse_declared_name(js_parser *p)
{
    if (!p->panic && p->tok.id == W_AWAIT)
        p->await_declared = 1;
    return parse_identifier(p);
}

/*
 * Turns node n, read as an expression, into the pattern that the same text
 * is when it stands on the left of an assignment or in a parameter list. A
 * part that is a pattern already is not looked into again, so all calls
 * together visit each node once.
 */
static uint32_t to_pattern(js_parser *p, uint32_t n)
{
    switch (at(p, n)->type) {
    case JS_ARRAY_EXPRESSION:
        at(p, n)->type = JS_ARRAY_PATTERN;
        for (uint32_t c = at(p, n)->first; c != 0; c = at(p, c)->next)
            to_pattern(p, c);
        break;
    case JS_OBJECT_EXPRESSION:
        at(p, n)->type = JS_OBJECT_PATTERN;
        for (uint32_t c = at(p, n)->first; c != 0; c = at(p, c)->next)
            to_pattern(p, at(p, c)->type == JS_PROPERTY ? at(p, c)->last : c);
        break;
    case JS_SPREAD_ELEMENT:
        at(p, n)->type = JS_REST_ELEMENT;
        to_pattern(p, at(p, n)->first);
        break;
    case JS_ASSIGNMENT_EXPRESSION:
        if (at(p, n)->op == P_ASSIGN) {
            at(p, n)->type = JS_ASSIGNMENT_PATTERN;
            to_pattern(p, at(p, n)->first);
        }
        break;
    default:
        break;
    }
    return n;
}

/* Reads the target of a declaration or a catch clause: a name or a destructuring pattern. */
static uint32_t parse_binding(js_parser *p)
{
    if (!p->panic && (p->tok.id == P_LBRACKET || p->tok.id == P_LBRACE))
        return to_pattern(p, parse_primary(p));
    return parse_declared_name(p);
}

/* Reads "..." and the expression after it. */
static uint32_t parse_spread(js_parser *p)
{
    uint32_t n = parse_leaf(p, JS_SPREAD_ELEMENT);
    append(p, n, parse_assign(p));
    return close_node(p, n);
}

/* Reads one item of a list: an expression or a spread. */
static uint32_t parse_item(js_parser *p)
{
    return p->tok.id == P_ELLIPSIS ? parse_spread(p) : parse_assign(p);
}

/*
 * Reads items up to the closing token, which is moved past, as children of
 * parent, and leaves the end of what stood before it in p->inner_end.
 * Returns 1 when a comma stood before the closing token, otherwise 0.
 */
static int parse_items(js_parser *p, uint32_t parent, js_token_id closing)
{
    int comma = 0;
    while (!p->panic && p->tok.id != closing) {
        append(p, parent, parse_item(p));
        comma = eat(p, P_COMMA);
        if (!comma)
            break;
    }
    p->inner_end = p->last_end;
    expect(p, closing);
    return comma;
}

/* Reads the parameters and the body of function n, whose flags say how await and yield are read. */
static void parse_function_rest(js_parser *p, uint32_t n)
{
    js_context saved = p->ctx;
    unsigned flags = at(p, n)->flags;
    p->ctx = (js_context){.await_operator = (flags & JS_ASYNC) != 0, .yield_operator = (flags & JS_GENERATOR) != 0};
    expect(p, P_LPAREN);
    uint32_t last = 0;
    if (!p->panic) {
        last = at(p, n)->last;
        parse_items(p, n, P_RPAREN);
    }
    for (uint32_t c = last ? at(p, last)->next : at(p, n)->first; c != 0; c = at(p, c)->next)
        to_pattern(p, c);
    append(p, n, parse_block(p, JS_BLOCK_STATEMENT));
    p->ctx = saved;
}

/* Reads a function whose "function" is the current token into a node of the given type that starts at start. */
static uint32_t parse_function(js_parser *p, js_type type, uint32_t start, unsigned flags)
{
    uint32_t n = node_here(p, type);
    at(p, n)->start = start;
    next(p);
    if (eat(p, P_MUL))
        flags |= JS_GENERATOR;
    if (is_identifier(p->tok.id)) {
        flags |= JS_HAS_NAME;
        append(p, n, parse_declared_name(p));
    }
    set_flags(p, n, flags);
    parse_function_rest(p, n);
    return close_node(p, n);
}

/*
 * Reads the "=>" and the body of an arrow function whose parameters are the
 * nodes from first to last, read as expressions.
 */
static uint32_t parse_arrow(js_parser *p, uint32_t start, uint32_t first, uint32_t last, unsigned flags)
{
    uint32_t n = new_node(p, JS_ARROW_FUNCTION_EXPRESSION, start, start);
    if (n == 0)
        return 0;
    at(p, n)->first = first;
    at(p, n)->last = last;
    for (uint32_t c = first; c != 0; c = at(p, c)->next)
        to_pattern(p, c);
    next(p);
    js_context saved = p->ctx;
    p->ctx = (js_context){.await_operator = (flags & JS_ASYNC) != 0, .no_in = saved.no_in};
    if (p->tok.id == P_LBRACE) {
        append(p, n, parse_block(p, JS_BLOCK_STATEMENT));
    } else {
        flags |= JS_EXPRESSION_BODY;
        append(p, n, parse_assign(p));
    }
    p->ctx = saved;
    set_flags(p, n, flags);
    p->arrow = 1;
    return close_node(p, n);
}

/* Returns 1 when the current token is a "=>" that can follow a parameter list, otherwise 0. */
static int at_arrow(const js_parser *p)
{
    return !p->panic && p->tok.id == P_ARROW && !p->tok.newline;
}

/* Reads a name, or an arrow function when the name is its only parameter. */
static uint32_t parse_name(js_parser *p, uint32_t start, unsigned flags)
{
    uint32_t n = parse_identifier(p);
    if (at_arrow(p))
        return parse_arrow(p, start, n, n, flags);
    if (flags & JS_ASYNC)
        fail(p);
    return n;
}

/* Reads an expression that starts with the name "async": an async function, or that name. */
static uint32_t parse_async(js_parser *p)
{
    uint32_t start = p->tok.start;
    const js_token *after = peek(p);
    if (!after->newline && after->id == W_FUNCTION) {
        next(p);
        return parse_function(p, JS_FUNCTION_EXPRESSION, start, JS_ASYNC);
    }
    if (!after->newline && is_identifier(after->id)) {
        next(p);
        return parse_name(p, start, JS_ASYNC);
    }
    return parse_name(p, start, 0);
}

/*
 * Reads a '(': an expression in brackets, whose range leaves the brackets
 * out and whose JS_BRACKETS flag tells of them, or the parameters of an
 * arrow function.
 */
static uint32_t parse_parenthesis(js_parser *p)
{
    uint32_t start = p->tok.start;
    uint32_t n = parse_leaf(p, JS_SEQUENCE_EXPRESSION);
    uint32_t inner = p->tok.start;
    int comma = parse_items(p, n, P_RPAREN);
    uint32_t inner_end = p->inner_end;
    if (at_arrow(p))
        return parse_arrow(p, start, at(p, n)->first, at(p, n)->last, 0);
    p->arrow = 0;
    uint32_t first = at(p, n)->first;
    if (!p->panic && (first == 0 || comma || at(p, at(p, n)->last)->type == JS_SPREAD_ELEMENT))
        append(p, n, fail_node(p));
    if (n != 0 && inner_end > inner) {
        at(p, n)->start = inner;
        at(p, n)->end = inner_end;
    }
    if (first != 0 && at(p, first)->next == 0)
        n = first;
    if (!p->panic)
        set_flags(p, n, JS_BRACKETS);
    return n;
}

/* Reads an array literal. */
static uint32_t parse_array(js_parser *p)
{
    uint32_t n = parse_leaf(p, JS_ARRAY_EXPRESSION);
    while (!p->panic && p->tok.id != P_RBRACKET) {
        if (p->tok.id == P_COMMA) {
            append(p, n, parse_leaf(p, JS_NONE));
            continue;
        }
        append(p, n, parse_item(p));
        if (!eat(p, P_COMMA))
            break;
    }
    expect(p, P_RBRACKET);
    return close_node(p, n);
}

/* Reads the name of an object or class member as a child of n, setting JS_COMPUTED on n for one in brackets. */
static void parse_member_name(js_parser *p, uint32_t n)
{
    uint8_t id = p->tok.id;
    if (p->panic || !starts_member(id)) {
        append(p, n, fail_node(p));
    } else if (id == P_LBRACKET) {
        next(p);
        set_flags(p, n, JS_COMPUTED);
        append(p, n, parse_assign(p));
        expect(p, P_RBRACKET);
    } else if (id == TOK_STRING || id == TOK_NUMBER) {
        append(p, n, parse_literal(p, id == TOK_STRING ? JS_LIT_STRING : JS_LIT_NUMBER));
    } else {
        append(p, n, parse_leaf(p, id == TOK_PRIVATE ? JS_PRIVATE_IDENTIFIER : JS_IDENTIFIER));
    }
}

/*
 * Reads the words before a member's name and returns them as flags:
 * JS_ASYNC, JS_GENERATOR, JS_GETTER or JS_SETTER. A word that is the name
 * itself is left alone.
 */
static unsigned parse_modifiers(js_parser *p)
{
    uint8_t id = p->tok.id;
    if (id == W_ASYNC) {
        const js_token *after = peek(p);
        if (!after->newline && (starts_member(after->id) || after->id == P_MUL)) {
            next(p);
            return eat(p, P_MUL) ? JS_ASYNC | JS_GENERATOR : JS_ASYNC;
        }
    } else if ((id == W_GET || id == W_SET) && starts_member(peek(p)->id)) {
        next(p);
        return id == W_GET ? JS_GETTER : JS_SETTER;
    }
    return eat(p, P_MUL) ? JS_GENERATOR : 0;
}

/* Reads the parameters and the body of a method as a function expression. */
static uint32_t parse_method(js_parser *p, unsigned flags)
{
    uint32_t n = node_here(p, JS_FUNCTION_EXPRESSION);
    set_flags(p, n, flags & (JS_ASYNC | JS_GENERATOR));
    parse_function_rest(p, n);
    return close_node(p, n);
}

/* Reads one member of an object literal. */
static uint32_t parse_property(js_parser *p)
{
    uint32_t n = node_here(p, JS_PROPERTY);
    unsigned flags = parse_modifiers(p);
    js_token name = p->tok;
    parse_member_name(p, n);
    if (p->panic)
        return n;
    if (flags != 0 || p->tok.id == P_LPAREN) {
        set_flags(p, n, (flags & (JS_GETTER | JS_SETTER)) ? flags : JS_METHOD);
        append(p, n, parse_method(p, flags));
    } else if (eat(p, P_COLON)) {
        append(p, n, parse_assign(p));
    } else if (is_identifier(name.id)) {
        set_flags(p, n, JS_SHORTHAND);
        uint32_t value = new_node(p, JS_IDENTIFIER, name.start, name.end);
        if (p->tok.id == P_ASSIGN) {
            value = node_around(p, JS_ASSIGNMENT_PATTERN, name.start, value);
            next(p);
            append(p, value, parse_assign(p));
            close_node(p, value);
        }
        append(p, n, value);
    } else {
        fail(p);
    }
    return close_node(p, n);
}

/* Reads an object literal. */
static uint32_t parse_object(js_parser *p)
{
    uint32_t n = parse_leaf(p, JS_OBJECT_EXPRESSION);
    while (!p->panic && p->tok.id != P_RBRACE) {
        append(p, n, p->tok.id == P_ELLIPSIS ? parse_spread(p) : parse_property(p));
        if (!eat(p, P_COMMA))
            break;
    }
    expect(p, P_RBRACE);
    return close_node(p, n);
}

/* Reads one member of a class. */
static uint32_t parse_class_member(js_parser *p)
{
    uint32_t n = node_here(p, JS_PROPERTY_DEFINITION);
    unsigned flags = 0;
    if (p->tok.id == W_STATIC) {
        uint8_t after = peek(p)->id;
        if (after == P_LBRACE) {
            uint32_t start = p->tok.start;
            next(p);
            uint32_t block = parse_block(p, JS_STATIC_BLOCK);
            if (block != 0)
                at(p, block)->start = start;
            return block;
        }
        if (starts_member(after) || after == P_MUL) {
            next(p);
            flags = JS_STATIC;
        }
    }
    unsigned modifiers = parse_modifiers(p);
    set_flags(p, n, flags | (modifiers & (JS_GETTER | JS_SETTER)));
    parse_member_name(p, n);
    if (p->panic)
        return n;
    if (modifiers != 0 || p->tok.id == P_LPAREN) {
        at(p, n)->type = JS_METHOD_DEFINITION;
        append(p, n, parse_method(p, modifiers));
        return close_node(p, n);
    }
    if (eat(p, P_ASSIGN)) {
        js_context saved = p->ctx;
        p->ctx = (js_context){0};
        append(p, n, parse_assign(p));
        p->ctx = saved;
    }
    end_statement(p);
    return close_node(p, n);
}

/*
 * Reads a class whose "class" is the current token into a node of the given
 * type. The names of its members in brackets belong to the code around the
 * class, so await and yield are operators there when they are outside, while
 * a field's value, a method and a static block each start afresh.
 */
static uint32_t parse_class(js_parser *p, js_type type)
{
    uint32_t n = parse_leaf(p, type);
    if (is_identifier(p->tok.id)) {
        set_flags(p, n, JS_HAS_NAME);
        append(p, n, parse_declared_name(p));
    }
    if (eat(p, W_EXTENDS)) {
        set_flags(p, n, JS_HAS_SUPER);
        append(p, n, parse_unary(p));
    }
    uint32_t body = node_here(p, JS_CLASS_BODY);
    append(p, n, body);
    expect(p, P_LBRACE);
    while (!p->panic && p->tok.id != P_RBRACE)
        if (!eat(p, P_SEMICOLON))
            append(p, body, parse_class_member(p));
    expect(p, P_RBRACE);
    close_node(p, body);
    return close_node(p, n);
}

/* Reads a template literal. */
static uint32_t parse_template(js_parser *p)
{
    uint32_t n = node_here(p, JS_TEMPLATE_LITERAL);
    for (;;) {
        int last = p->tok.last;
        append(p, n, new_node(p, JS_TEMPLATE_ELEMENT, p->tok.start + 1, p->tok.end - (last ? 1 : 2)));
        next(p);
        if (last)
            return close_node(p, n);
        append(p, n, parse_expression(p));
        if (p->panic || p->tok.id != TOK_TEMPLATE_NEXT) {
            fail(p);
            return n;
        }
    }
}

/* Reads the '.' and the name of new.target or import.meta, whose first word is the range of node n. */
static uint32_t parse_meta(js_parser *p, uint32_t n)
{
    at(p, n)->type = JS_META_PROPERTY;
    append(p, n, new_node(p, JS_IDENTIFIER, at(p, n)->start, at(p, n)->end));
    next(p);
    append(p, n, is_word(p->tok.id) ? parse_leaf(p, JS_IDENTIFIER) : fail_node(p));
    return close_node(p, n);
}

/* Reads import(...) or import.meta. */
static uint32_t parse_import_expression(js_parser *p)
{
    uint32_t n = parse_leaf(p, JS_IMPORT_EXPRESSION);
    if (p->tok.id == P_DOT)
        return parse_meta(p, n);
    if (expect(p, P_LPAREN))
        parse_items(p, n, P_RPAREN);
    return close_node(p, n);
}

/*
 * Reads what can follow expression base, which starts at start with the
 * brackets around it: member accesses, calls, templates and the "?." of an
 * optional chain, which ends in a ChainExpression. With no_calls set, as
 * after "new", it stops before a '('. With is_async set base is the name
 * async, whose call can turn out to be the parameters of an async arrow
 * function.
 */
static uint32_t parse_subscripts(js_parser *p, uint32_t base, uint32_t start, int no_calls, int is_async)
{
    js_context saved = p->ctx;
    int chain = 0;
    p->ctx.no_in = 0;
    while (!p->panic) {
        uint8_t id = p->tok.id;
        unsigned flags = 0;
        if (id == P_OPTIONAL && !no_calls) {
            next(p);
            chain = 1;
            flags = JS_OPTIONAL;
            id = p->tok.id;
            if (id != P_LPAREN && id != P_LBRACKET) {
                id = P_DOT;
            }
        } else if (id == P_DOT) {
            next(p);
        }
        if (id == P_DOT) {
            base = node_around(p, JS_MEMBER_EXPRESSION, start, base);
            if (is_word(p->tok.id) || p->tok.id == TOK_PRIVATE)
                append(p, base, parse_leaf(p, p->tok.id == TOK_PRIVATE ? JS_PRIVATE_IDENTIFIER : JS_IDENTIFIER));
            else
                append(p, base, fail_node(p));
        } else if (id == P_LBRACKET) {
            base = node_around(p, JS_MEMBER_EXPRESSION, start, base);
            flags |= JS_COMPUTED;
            next(p);
            append(p, base, parse_expression(p));
            expect(p, P_RBRACKET);
        } else if (id == P_LPAREN && !no_calls) {
            int same_line = !p->tok.newline;
            uint32_t callee = base;
            base = node_around(p, JS_CALL_EXPRESSION, start, base);
            next(p);
            parse_items(p, base, P_RPAREN);
            if (is_async && same_line && at_arrow(p)) {
                uint32_t first = at(p, callee)->next;
                p->ctx = saved;
                return parse_arrow(p, start, first, first ? at(p, base)->last : 0, JS_ASYNC);
            }
        } else if (id == TOK_TEMPLATE) {
            base = node_around(p, JS_TAGGED_TEMPLATE_EXPRESSION, start, base);
            append(p, base, parse_template(p));
        } else {
            break;
        }
        set_flags(p, base, flags);
        close_node(p, base);
        is_async = 0;
    }
    p->ctx = saved;
    return chain ? close_node(p, node_around(p, JS_CHAIN_EXPRESSION, start, base)) : base;
}

/* Reads a "new" expression or new.target. */
static uint32_t parse_new(js_parser *p)
{
    uint32_t n = parse_leaf(p, JS_NEW_EXPRESSION);
    if (p->tok.id == P_DOT)
        return parse_meta(p, n);
    uint32_t start = p->tok.start;
    uint32_t callee = parse_primary(p);
    append(p, n, parse_subscripts(p, callee, start, 1, 0));
    if (eat(p, P_LPAREN))
        parse_items(p, n, P_RPAREN);
    return close_node(p, n);
}

/* Reads one of the expressions that can hold others: brackets, literals of lists, functions, classes, new. */
static uint32_t parse_nested(js_parser *p)
{
    uint32_t n;
    if (!enter(p))
        return fail_node(p);
    js_context saved = p->ctx;
    p->ctx.no_in = 0;
    switch (p->tok.id) {
    case P_LPAREN:
        n = parse_parenthesis(p);
        break;
    case P_LBRACKET:
        n = parse_array(p);
        break;
    case P_LBRACE:
        n = parse_object(p);
        break;
    case W_FUNCTION:
        n = parse_function(p, JS_FUNCTION_EXPRESSION, p->tok.start, 0);
        break;
    case W_CLASS:
        n = parse_class(p, JS_CLASS_EXPRESSION);
        break;
    case W_NEW:
        n = parse_new(p);
        break;
    case W_IMPORT:
        n = parse_import_expression(p);
        break;
    case TOK_TEMPLATE:
        n = parse_template(p);
        break;
    default:
        n = parse_async(p);
        break;
    }
    p->ctx = saved;
    p->depth--;
    return n;
}

/* Reads an operand without what can follow it. A '/' here starts a regular expression. */
static uint32_t parse_primary(js_parser *p)
{
    if (p->panic)
        return 0;
    p->arrow = 0;
    switch (p->tok.id) {
    case P_DIV:
    case P_DIV_ASSIGN:
        js_lex_regex(&p->lex, &p->tok);
        return p->tok.id == TOK_REGEX ? parse_literal(p, JS_LIT_REGEX) : fail_node(p);
    case TOK_NUMBER:
        return parse_literal(p, JS_LIT_NUMBER);
    case TOK_STRING:
        return parse_literal(p, JS_LIT_STRING);
    case W_NULL:
        return parse_literal(p, JS_LIT_NULL);
    case W_TRUE:
        return parse_literal(p, JS_LIT_TRUE);
    case W_FALSE:
        return parse_literal(p, JS_LIT_FALSE);
    case W_THIS:
        return parse_leaf(p, JS_THIS_EXPRESSION);
    case W_SUPER:
        return parse_leaf(p, JS_SUPER);
    case TOK_PRIVATE:
        return parse_leaf(p, JS_PRIVATE_IDENTIFIER);
    case P_LPAREN: case P_LBRACKET: case P_LBRACE: case W_FUNCTION: case W_CLASS: case W_NEW: case W_IMPORT:
    case TOK_TEMPLATE: case W_ASYNC:
        return parse_nested(p);
    default:
        return parse_name(p, p->tok.start, 0);
    }
}

/*
 * Returns 1 when await can be an operator here, otherwise 0: in an async
 * function, and at the top of a file that has not declared the name await,
 * which only a script can do, where await is never an operator at the top.
 */
static int allows_await(const js_parser *p)
{
    return p->ctx.await_operator || (p->ctx.await_unsure && !p->await_declared);
}

/* Returns 1 when the current token is an await operator, judging by what follows where it can be a name too. */
static int at_await(js_parser *p)
{
    if (p->tok.id != W_AWAIT || !allows_await(p))
        return 0;
    return p->ctx.await_operator || starts_expression(peek(p)->id);
}

/*
 * Reads an operand with its prefix and postfix operators and, since it binds
 * more tightly than the other binary operators, any ** after it. The prefix
 * operators are read in a loop, so that a long run of them does not nest.
 */
static uint32_t parse_unary(js_parser *p)
{
    uint32_t root = 0;
    uint32_t inner = 0;
    while (!p->panic) {
        js_type type;
        uint8_t id = p->tok.id;
        if (id == P_NOT || id == P_TILDE || id == P_ADD || id == P_SUB || id == W_TYPEOF || id == W_VOID
            || id == W_DELETE)
            type = JS_UNARY_EXPRESSION;
        else if (id == P_INCREMENT || id == P_DECREMENT)
            type = JS_UPDATE_EXPRESSION;
        else if (at_await(p))
            type = JS_AWAIT_EXPRESSION;
        else
            break;
        uint32_t n = parse_leaf(p, type);
        at(p, n)->op = id;
        set_flags(p, n, JS_PREFIX);
        append(p, inner, n);
        inner = n;
        if (root == 0)
            root = n;
    }
    int is_async = p->tok.id == W_ASYNC;
    uint32_t start = p->tok.start;
    uint32_t n = parse_primary(p);
    if (!p->arrow)
        n = parse_subscripts(p, n, start, 0, is_async && at(p, n)->type == JS_IDENTIFIER);
    while (!p->panic && !p->arrow && !p->tok.newline && (p->tok.id == P_INCREMENT || p->tok.id == P_DECREMENT)) {
        n = node_around(p, JS_UPDATE_EXPRESSION, start, n);
        at(p, n)->op = p->tok.id;
        next(p);
        close_node(p, n);
    }
    if (root != 0) {
        append(p, inner, n);
        close_chain(p, root, n);
        n = root;
        start = at(p, root)->start;
    }
    if (!p->panic && !p->arrow && p->tok.id == P_POW) {
        n = node_around(p, JS_BINARY_EXPRESSION, start, n);
        at(p, n)->op = P_POW;
        next(p);
        if (enter(p)) {
            append(p, n, parse_unary(p));
            p->depth--;
        } else {
            append(p, n, fail_node(p));
        }
        close_node(p, n);
    }
    return n;
}

/* Returns how tightly the current token binds as a binary operator, or 0 when it is none here. */
static unsigned binary_level(const js_parser *p)
{
    if (p->panic || p->arrow)
        return 0;
    switch (p->tok.id) {
    case P_NULLISH: case P_OR:
        return 1;
    case P_AND:
        return 2;
    case P_BIT_OR:
        return 3;
    case P_BIT_XOR:
        return 4;
    case P_BIT_AND:
        return 5;
    case P_EQ: case P_NE: case P_STRICT_EQ: case P_STRICT_NE:
        return 6;
    case W_IN:
        return p->ctx.no_in ? 0 : 7;
    case P_LT: case P_GT: case P_LE: case P_GE: case W_INSTANCEOF:
        return 7;
    case P_SHL: case P_SHR: case P_USHR:
        return 8;
    case P_ADD: case P_SUB:
        return 9;
    case P_MUL: case P_DIV: case P_MOD:
        return 10;
    default:
        return 0;
    }
}

/*
 * Reads operands joined by binary operators. The operators still waiting for
 * their right side sit in an array, each binding more tightly than the one
 * before it, so BINARY_LEVELS entries are enough.
 */
static uint32_t parse_binary(js_parser *p)
{
    uint32_t waiting[BINARY_LEVELS];
    uint8_t levels[BINARY_LEVELS];
    size_t count = 0;
    uint32_t start = p->tok.start;
    uint32_t right = parse_unary(p);
    for (;;) {
        unsigned level = binary_level(p);
        while (count > 0 && levels[count - 1] >= level) {
            count--;
            append(p, waiting[count], right);
            right = close_node(p, waiting[count]);
            start = at(p, right)->start;
        }
        if (level == 0)
            return right;
        uint8_t op = p->tok.id;
        waiting[count] = node_around(p, level <= 2 ? JS_LOGICAL_EXPRESSION : JS_BINARY_EXPRESSION, start, right);
        at(p, waiting[count])->op = op;
        levels[count] = (uint8_t)level;
        count++;
        next(p);
        start = p->tok.start;
        right = parse_unary(p);
    }
}

/* Reads a yield expression. */
static uint32_t parse_yield(js_parser *p)
{
    uint32_t n = parse_leaf(p, JS_YIELD_EXPRESSION);
    if (p->tok.newline)
        return n;
    if (eat(p, P_MUL))
        set_flags(p, n, JS_GENERATOR);
    else if (!starts_expression(p->tok.id))
        return n;
    append(p, n, parse_assign(p));
    return close_node(p, n);
}

/*
 * Reads an expression without a comma operator. The right side of an
 * assignment and the last part of a conditional are such an expression too;
 * they are read in the same loop and hung below the one before, so that
 * long chains of either do not nest.
 */
static uint32_t parse_assign(js_parser *p)
{
    uint32_t root = 0;
    uint32_t inner = 0;
    if (p->panic)
        return 0;
    if (!enter(p))
        return fail_node(p);
    for (;;) {
        int is_yield = p->tok.id == W_YIELD && p->ctx.yield_operator;
        uint32_t start = p->tok.start;
        uint32_t n = is_yield ? parse_yield(p) : parse_binary(p);
        int more = 1;
        if (p->panic || p->arrow || is_yield) {
            more = 0;
        } else if (p->tok.id == P_QUESTION) {
            js_context saved = p->ctx;
            n = node_around(p, JS_CONDITIONAL_EXPRESSION, start, n);
            next(p);
            p->ctx.no_in = 0;
            append(p, n, parse_assign(p));
            p->ctx = saved;
            more = expect(p, P_COLON);
        } else if (p->tok.id >= P_ASSIGN && p->tok.id <= P_NULLISH_ASSIGN) {
            if (p->tok.id == P_ASSIGN)
                to_pattern(p, n);
            n = node_around(p, JS_ASSIGNMENT_EXPRESSION, start, n);
            at(p, n)->op = p->tok.id;
            next(p);
        } else {
            more = 0;
        }
        if (inner != 0)
            append(p, inner, n);
        else
            root = n;
        inner = n;
        if (!more)
            break;
    }
    close_chain(p, root, inner);
    p->arrow = 0;
    p->depth--;
    return root;
}

/* Reads an expression, commas included. */
static uint32_t parse_expression(js_parser *p)
{
    uint32_t start = p->tok.start;
    uint32_t n = parse_assign(p);
    if (p->panic || p->tok.id != P_COMMA)
        return n;
    n = node_around(p, JS_SEQUENCE_EXPRESSION, start, n);
    while (eat(p, P_COMMA))
        append(p, n, parse_assign(p));
    return close_node(p, n);
}

/* Reads an expression in brackets, as after "if", as a child of n. */
static void parse_condition(js_parser *p, uint32_t n)
{
    expect(p, P_LPAREN);
    append(p, n, parse_expression(p));
    expect(p, P_RPAREN);
}

/* Appends an error node to n, unless one is its last child already. */
static void append_error(js_parser *p, uint32_t n)
{
    if (at(p, at(p, n)->last)->type != JS_ERROR)
        append(p, n, node_here(p, JS_ERROR));
}

/* Returns 1 for a word that starts a statement and nothing else, otherwise 0. */
static int starts_statement(uint8_t id)
{
    switch (id) {
    case W_BREAK: case W_CASE: case W_CLASS: case W_CONST: case W_CONTINUE: case W_DO: case W_EXPORT: case W_FOR:
    case W_FUNCTION: case W_IF: case W_IMPORT: case W_LET: case W_RETURN: case W_SWITCH: case W_THROW: case W_TRY:
    case W_VAR: case W_WHILE:
        return 1;
    default:
        return 0;
    }
}

/* Returns 1 when a '/' after a token with this id divides, otherwise 0. */
static int ends_operand(uint8_t id)
{
    return id == TOK_NUMBER || id == TOK_STRING || id == TOK_REGEX || id == TOK_TEMPLATE || id == TOK_TEMPLATE_NEXT
           || id == P_RPAREN || id == P_RBRACKET || id == P_RBRACE || id == P_INCREMENT || id == P_DECREMENT
           || is_identifier(id) || id == W_THIS || id == W_SUPER || id == W_NULL || id == W_TRUE || id == W_FALSE;
}

/*
 * Ends the unwinding of a syntax error in the statement that starts at start
 * and is the last child of list: marks the error with a node behind it and
 * skips to a safe point, which is after the next ';' or the '}' of a block
 * opened on the way, before the '}' that closes the list, or before a word
 * on a new line that starts a statement. At least one token of the
 * statement is used up unless a '}' stands there. The kind of a '/' is
 * guessed from the token before it, as no parser position is known here.
 */
static void recover(js_parser *p, uint32_t list, uint32_t start)
{
    size_t open = 0;
    int first = p->tok.start == start;
    if (p->oom)
        return;
    if (p->panic == PANIC_BARE)
        append_error(p, list);
    p->panic = PANIC_NONE;
    for (; p->tok.id != TOK_EOF; first = 0) {
        uint8_t id = p->tok.id;
        if (open == 0 && (id == P_RBRACE || (!first && p->tok.newline && starts_statement(id))))
            return;
        if ((id == P_DIV || id == P_DIV_ASSIGN) && !p->has_ahead && !ends_operand(p->previous))
            js_lex_regex(&p->lex, &p->tok);
        next(p);
        if (id == P_LBRACE)
            open++;
        if (id == P_RBRACE)
            open--;
        if (open == 0 && (id == P_SEMICOLON || id == P_RBRACE))
            return;
    }
}

/*
 * Reads statements as children of n up to a '}' or, in a switch, the next
 * case. Outside any block, at the top of the file, a '}' is an error.
 * Returns 1 when the last statement that is not empty is a jump (JS_JUMPS),
 * otherwise 0.
 */
static int parse_statements(js_parser *p, uint32_t n, int in_block, int in_switch)
{
    int jumps = 0;
    while (!p->oom && p->tok.id != TOK_EOF) {
        uint8_t id = p->tok.id;
        if (id == P_RBRACE) {
            if (in_block)
                break;
            append_error(p, n);
            next(p);
            continue;
        }
        if (in_switch && (id == W_CASE || id == W_DEFAULT))
            break;
        uint32_t start = p->tok.start;
        uint32_t s = parse_statement(p);
        append(p, n, s);
        if (p->panic) {
            recover(p, n, start);
            jumps = 0;
        } else if (at(p, s)->type != JS_EMPTY_STATEMENT) {
            jumps = (at(p, s)->flags & JS_JUMPS) != 0;
        }
    }
    return jumps;
}

/* Reads a block in braces into a node of the given type. */
static uint32_t parse_block(js_parser *p, js_type type)
{
    if (p->panic || p->tok.id != P_LBRACE)
        return fail_node(p);
    js_context saved = p->ctx;
    p->ctx.no_in = 0;
    if (type == JS_STATIC_BLOCK)
        p->ctx = (js_context){0};
    uint32_t n = parse_leaf(p, type);
    if (parse_statements(p, n, 1, 0))
        set_flags(p, n, JS_JUMPS);
    p->ctx = saved;
    expect(p, P_RBRACE);
    return close_node(p, n);
}

/*
 * Reads a declaration whose first word is the current token into a node of
 * type VariableDeclaration, without the end of the statement.
 */
static uint32_t parse_variables(js_parser *p)
{
    uint32_t n = node_here(p, JS_VARIABLE_DECLARATION);
    at(p, n)->op = p->tok.id;
    if (p->tok.id == W_AWAIT)
        next(p);
    next(p);
    do {
        uint32_t d = node_here(p, JS_VARIABLE_DECLARATOR);
        append(p, n, d);
        append(p, d, parse_binding(p));
        if (eat(p, P_ASSIGN))
            append(p, d, parse_assign(p));
        close_node(p, d);
    } while (eat(p, P_COMMA));
    return close_node(p, n);
}

/* Returns 1 when the current token starts "await using" and a name, all on one line, otherwise 0. */
static int at_await_using(js_parser *p)
{
    if (p->tok.id != W_AWAIT || !allows_await(p))
        return 0;
    const js_token *after = peek(p);
    if (after->id != W_USING || after->newline)
        return 0;
    uint32_t i = after->end;
    while (i < p->lex.len && (p->lex.src[i] == ' ' || p->lex.src[i] == '\t'))
        i++;
    unsigned char c = i < p->lex.len ? p->lex.src[i] : 0;
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '$';
}

/* Returns 1 when the current token starts a declaration of variables, otherwise 0; in_for is set in a loop's head. */
static int at_variables(js_parser *p, int in_for)
{
    uint8_t id = p->tok.id;
    if (id == W_VAR || id == W_CONST)
        return 1;
    if (id == W_LET) {
        uint8_t after = peek(p)->id;
        return after == P_LBRACKET || after == P_LBRACE || (is_word(after) && after != W_IN && after != W_INSTANCEOF);
    }
    if (id == W_USING) {
        const js_token *after = peek(p);
        return !after->newline && is_identifier(after->id) && !(in_for && after->id == W_OF);
    }
    return at_await_using(p);
}

/* Reads a statement that is a declaration of variables. */
static uint32_t parse_variable_statement(js_parser *p)
{
    uint32_t n = parse_variables(p);
    end_statement(p);
    return close_node(p, n);
}

/*
 * Reads an if statement. An "else if" is read in the same loop, so that a
 * long chain does not nest. An if whose branches all jump is a jump itself;
 * run is the first one of the unbroken run of ifs, up to the current one,
 * whose first branch jumps, and all of them do once the last else does too.
 */
static uint32_t parse_if(js_parser *p)
{
    uint32_t root = 0;
    uint32_t outer = 0;
    uint32_t run = 0;
    for (;;) {
        uint32_t n = parse_leaf(p, JS_IF_STATEMENT);
        parse_condition(p, n);
        uint32_t branch = p->panic ? 0 : parse_statement(p);
        append(p, n, branch);
        append(p, outer, n);
        if (outer == 0)
            root = n;
        outer = n;
        if (!(at(p, branch)->flags & JS_JUMPS))
            run = 0;
        else if (run == 0)
            run = n;
        if (!eat(p, W_ELSE)) {
            close_chain(p, root, branch);
            return root;
        }
        if (p->tok.id == W_IF)
            continue;
        branch = parse_statement(p);
        append(p, n, branch);
        close_chain(p, root, branch);
        if (run != 0 && (at(p, branch)->flags & JS_JUMPS)) {
            for (uint32_t c = run; c != n; c = at(p, c)->last)
                set_flags(p, c, JS_JUMPS);
            set_flags(p, n, JS_JUMPS);
        }
        return root;
    }
}

/* Reads the part of a for loop's head up to closing as a child of n, or JS_NONE when it is missing. */
static void parse_for_part(js_parser *p, uint32_t n, js_token_id closing)
{
    append(p, n, p->tok.id == closing ? node_here(p, JS_NONE) : parse_expression(p));
    expect(p, closing);
}

/* Reads any kind of for loop. */
static uint32_t parse_for(js_parser *p)
{
    uint32_t n = parse_leaf(p, JS_FOR_STATEMENT);
    if (eat(p, W_AWAIT))
        set_flags(p, n, JS_ASYNC);
    if (!expect(p, P_LPAREN))
        return n;
    js_context saved = p->ctx;
    p->ctx.no_in = 1;
    uint32_t init;
    if (p->tok.id == P_SEMICOLON)
        init = node_here(p, JS_NONE);
    else if (at_variables(p, 1))
        init = parse_variables(p);
    else
        init = parse_expression(p);
    p->ctx = saved;
    append(p, n, init);
    if (!p->panic && (p->tok.id == W_OF || p->tok.id == W_IN)) {
        int is_of = p->tok.id == W_OF;
        at(p, n)->type = is_of ? JS_FOR_OF_STATEMENT : JS_FOR_IN_STATEMENT;
        to_pattern(p, init);
        next(p);
        append(p, n, is_of ? parse_assign(p) : parse_expression(p));
        expect(p, P_RPAREN);
    } else if (expect(p, P_SEMICOLON)) {
        parse_for_part(p, n, P_SEMICOLON);
        if (!p->panic)
            parse_for_part(p, n, P_RPAREN);
    }
    if (!p->panic)
        append(p, n, parse_statement(p));
    return close_node(p, n);
}

/* Reads a while loop or a with statement into a node of the given type. */
static uint32_t parse_while(js_parser *p, js_type type)
{
    uint32_t n = parse_leaf(p, type);
    parse_condition(p, n);
    if (!p->panic)
        append(p, n, parse_statement(p));
    return close_node(p, n);
}

/* Reads a do-while loop, whose ';' can always be left out. */
static uint32_t parse_do(js_parser *p)
{
    uint32_t n = parse_leaf(p, JS_DO_WHILE_STATEMENT);
    append(p, n, parse_statement(p));
    if (expect(p, W_WHILE))
        parse_condition(p, n);
    eat(p, P_SEMICOLON);
    return close_node(p, n);
}

/* Reads a switch statement. */
static uint32_t parse_switch(js_parser *p)
{
    uint32_t n = parse_leaf(p, JS_SWITCH_STATEMENT);
    parse_condition(p, n);
    expect(p, P_LBRACE);
    while (!p->panic && (p->tok.id == W_CASE || p->tok.id == W_DEFAULT)) {
        int has_test = p->tok.id == W_CASE;
        uint32_t c = parse_leaf(p, JS_SWITCH_CASE);
        append(p, n, c);
        if (has_test) {
            set_flags(p, c, JS_HAS_TEST);
            append(p, c, parse_expression(p));
        }
        if (expect(p, P_COLON))
            parse_statements(p, c, 1, 1);
        close_node(p, c);
    }
    expect(p, P_RBRACE);
    return close_node(p, n);
}

/* Reads a try statement. */
static uint32_t parse_try(js_parser *p)
{
    uint32_t n = parse_leaf(p, JS_TRY_STATEMENT);
    append(p, n, parse_block(p, JS_BLOCK_STATEMENT));
    if (!p->panic && p->tok.id == W_CATCH) {
        uint32_t c = parse_leaf(p, JS_CATCH_CLAUSE);
        set_flags(p, n, JS_HAS_HANDLER);
        append(p, n, c);
        if (eat(p, P_LPAREN)) {
            set_flags(p, c, JS_HAS_NAME);
            append(p, c, parse_binding(p));
            expect(p, P_RPAREN);
        }
        append(p, c, parse_block(p, JS_BLOCK_STATEMENT));
        close_node(p, c);
    }
    if (eat(p, W_FINALLY)) {
        set_flags(p, n, JS_HAS_FINALLY);
        append(p, n, parse_block(p, JS_BLOCK_STATEMENT));
    }
    if (!p->panic && !(at(p, n)->flags & (JS_HAS_HANDLER | JS_HAS_FINALLY)))
        fail(p);
    return close_node(p, n);
}

/* Reads a break or continue statement into a node of the given type. */
static uint32_t parse_break(js_parser *p, js_type type)
{
    uint32_t n = parse_leaf(p, type);
    if (is_identifier(p->tok.id) && !p->tok.newline)
        append(p, n, parse_identifier(p));
    end_statement(p);
    set_flags(p, n, JS_JUMPS);
    return close_node(p, n);
}

/* Reads a return or throw statement into a node of the given type. */
static uint32_t parse_return(js_parser *p, js_type type)
{
    uint32_t n = parse_leaf(p, type);
    int empty = p->tok.newline || p->tok.id == P_SEMICOLON || p->tok.id == P_RBRACE || p->tok.id == TOK_EOF;
    if (!empty)
        append(p, n, parse_expression(p));
    else if (type == JS_THROW_STATEMENT)
        fail(p);
    end_statement(p);
    set_flags(p, n, JS_JUMPS);
    return close_node(p, n);
}

/* Reads a string literal, as the source of an import, as a child of n. */
static void parse_source(js_parser *p, uint32_t n)
{
    append(p, n, !p->panic && p->tok.id == TOK_STRING ? parse_literal(p, JS_LIT_STRING) : fail_node(p));
    if (!eat(p, W_WITH))
        return;
    expect(p, P_LBRACE);
    while (!p->panic && p->tok.id != P_RBRACE) {
        uint32_t a = node_here(p, JS_IMPORT_ATTRIBUTE);
        append(p, n, a);
        parse_member_name(p, a);
        expect(p, P_COLON);
        append(p, a, !p->panic && p->tok.id == TOK_STRING ? parse_literal(p, JS_LIT_STRING) : fail_node(p));
        close_node(p, a);
        if (!eat(p, P_COMMA))
            break;
    }
    expect(p, P_RBRACE);
}

/* Reads the name of an exported or imported thing, which can be any word or a string. */
static uint32_t parse_module_name(js_parser *p)
{
    if (p->panic || !(is_word(p->tok.id) || p->tok.id == TOK_STRING))
        return fail_node(p);
    return p->tok.id == TOK_STRING ? parse_literal(p, JS_LIT_STRING) : parse_leaf(p, JS_IDENTIFIER);
}

/* Reads the names in braces of an import or export as children of n of the given type; "a" stands for "a as a". */
static void parse_specifiers(js_parser *p, uint32_t n, js_type type)
{
    expect(p, P_LBRACE);
    while (!p->panic && p->tok.id != P_RBRACE) {
        uint32_t s = node_here(p, type);
        uint32_t name = parse_module_name(p);
        append(p, n, s);
        append(p, s, name);
        if (eat(p, W_AS)) {
            append(p, s, parse_module_name(p));
        } else if (!p->panic) {
            uint32_t copy = new_node(p, (js_type)at(p, name)->type, at(p, name)->start, at(p, name)->end);
            append(p, s, copy);
        }
        close_node(p, s);
        if (!eat(p, P_COMMA))
            break;
    }
    expect(p, P_RBRACE);
}

/* Reads an import declaration. */
static uint32_t parse_import(js_parser *p)
{
    uint32_t n = parse_leaf(p, JS_IMPORT_DECLARATION);
    if (p->tok.id != TOK_STRING) {
        int more = 1;
        if (is_identifier(p->tok.id)) {
            uint32_t s = node_here(p, JS_IMPORT_DEFAULT_SPECIFIER);
            append(p, n, s);
            append(p, s, parse_identifier(p));
            more = eat(p, P_COMMA);
        }
        if (more && p->tok.id == P_MUL) {
            uint32_t s = parse_leaf(p, JS_IMPORT_NAMESPACE_SPECIFIER);
            append(p, n, s);
            expect(p, W_AS);
            append(p, s, parse_identifier(p));
            close_node(p, s);
        } else if (more) {
            parse_specifiers(p, n, JS_IMPORT_SPECIFIER);
        }
        expect(p, W_FROM);
    }
    parse_source(p, n);
    end_statement(p);
    return close_node(p, n);
}

/* Returns 1 when the current token is an "async" that starts a function, otherwise 0. */
static int at_async_function(js_parser *p)
{
    return p->tok.id == W_ASYNC && peek(p)->id == W_FUNCTION && !peek(p)->newline;
}

/* Reads a function declaration, async or not. */
static uint32_t parse_function_declaration(js_parser *p)
{
    uint32_t start = p->tok.start;
    unsigned flags = eat(p, W_ASYNC) ? JS_ASYNC : 0;
    return parse_function(p, JS_FUNCTION_DECLARATION, start, flags);
}

/* Reads an export declaration. */
static uint32_t parse_export(js_parser *p)
{
    uint32_t n = parse_leaf(p, JS_EXPORT_NAMED_DECLARATION);
    if (eat(p, P_MUL)) {
        at(p, n)->type = JS_EXPORT_ALL_DECLARATION;
        if (eat(p, W_AS)) {
            set_flags(p, n, JS_HAS_NAME);
            append(p, n, parse_module_name(p));
        }
        expect(p, W_FROM);
        set_flags(p, n, JS_HAS_SOURCE);
        parse_source(p, n);
        end_statement(p);
    } else if (eat(p, W_DEFAULT)) {
        at(p, n)->type = JS_EXPORT_DEFAULT_DECLARATION;
        if (p->tok.id == W_FUNCTION || at_async_function(p)) {
            append(p, n, parse_function_declaration(p));
        } else if (p->tok.id == W_CLASS) {
            append(p, n, parse_class(p, JS_CLASS_DECLARATION));
        } else {
            append(p, n, parse_assign(p));
            end_statement(p);
        }
    } else if (p->tok.id == P_LBRACE) {
        parse_specifiers(p, n, JS_EXPORT_SPECIFIER);
        if (eat(p, W_FROM)) {
            set_flags(p, n, JS_HAS_SOURCE);
            parse_source(p, n);
        }
        end_statement(p);
    } else if (p->tok.id == W_FUNCTION || p->tok.id == W_CLASS || at_variables(p, 0) || at_async_function(p)) {
        append(p, n, parse_statement(p));
    } else {
        append(p, n, fail_node(p));
    }
    return close_node(p, n);
}

/* Reads a statement that starts with an expression: that expression, or a label and its statement. */
static uint32_t parse_expression_statement(js_parser *p)
{
    uint32_t start = p->tok.start;
    uint32_t e = parse_expression(p);
    if (e == 0)
        return 0;
    if (!p->panic && p->tok.id == P_COLON && at(p, e)->type == JS_IDENTIFIER && at(p, e)->start == start) {
        uint32_t label = node_around(p, JS_LABELED_STATEMENT, start, e);
        next(p);
        append(p, label, parse_statement(p));
        return close_node(p, label);
    }
    if (at(p, e)->type == JS_ERROR)
        return e;
    end_statement(p);
    return close_node(p, node_around(p, JS_EXPRESSION_STATEMENT, start, e));
}

/* Reads one statement of any kind but the depth check. */
static uint32_t parse_any_statement(js_parser *p)
{
    uint32_t n;
    switch (p->tok.id) {
    case P_LBRACE:
        return parse_block(p, JS_BLOCK_STATEMENT);
    case P_SEMICOLON:
        return parse_leaf(p, JS_EMPTY_STATEMENT);
    case W_FUNCTION:
        return parse_function_declaration(p);
    case W_CLASS:
        return parse_class(p, JS_CLASS_DECLARATION);
    case W_IF:
        return parse_if(p);
    case W_FOR:
        return parse_for(p);
    case W_WHILE:
        return parse_while(p, JS_WHILE_STATEMENT);
    case W_WITH:
        return parse_while(p, JS_WITH_STATEMENT);
    case W_DO:
        return parse_do(p);
    case W_SWITCH:
        return parse_switch(p);
    case W_TRY:
        return parse_try(p);
    case W_BREAK:
        return parse_break(p, JS_BREAK_STATEMENT);
    case W_CONTINUE:
        return parse_break(p, JS_CONTINUE_STATEMENT);
    case W_RETURN:
        return parse_return(p, JS_RETURN_STATEMENT);
    case W_THROW:
        return parse_return(p, JS_THROW_STATEMENT);
    case W_DEBUGGER:
        n = parse_leaf(p, JS_DEBUGGER_STATEMENT);
        end_statement(p);
        return close_node(p, n);
    case W_EXPORT:
        return parse_export(p);
    case W_IMPORT:
        if (peek(p)->id != P_LPAREN && peek(p)->id != P_DOT)
            return parse_import(p);
        return parse_expression_statement(p);
    default:
        if (at_variables(p, 0))
            return parse_variable_statement(p);
        if (at_async_function(p))
            return parse_function_declaration(p);
        return parse_expression_statement(p);
    }
}

/* Reads one statement. */
static uint32_t parse_statement(js_parser *p)
{
    if (p->panic)
        return 0;
    if (!enter(p))
        return fail_node(p);
    uint32_t n = parse_any_statement(p);
    p->depth--;
    return n;
}

int js_parse(const unsigned char *data, size_t len, js_tree *out)
{
    *out = (js_tree){0};
    js_parser p = {.lex = {.src = data, .len = (uint32_t)len}, .ctx = {.await_unsure = 1}};
    p.tree.cap = 256;
    p.tree.nodes = len < UINT32_MAX ? malloc(p.tree.cap * sizeof *p.tree.nodes) : NULL;
    if (p.tree.nodes == NULL)
        return -1;
    p.tree.nodes[0] = (js_node){.type = JS_NONE};
    p.tree.count = 1;
    p.tree.root = new_node(&p, JS_PROGRAM, 0, p.lex.len);
    next(&p);
    parse_statements(&p, p.tree.root, 0, 0);
    free(p.lex.braces);
    if (p.oom) {
        free(p.tree.nodes);
        return -1;
    }
    *out = p.tree;
    return 0;
}

void js_tree_free(js_tree *tree)
{
    free(tree->nodes);
    *tree = (js_tree){0};
}

const char *js_type_name(unsigned type)
{
    static const char *const names[JS_TYPE_COUNT] = {
        "None", "Error", "Program", "ExpressionStatement", "BlockStatement", "StaticBlock", "EmptyStatement",
        "DebuggerStatement", "WithStatement", "ReturnStatement", "LabeledStatement", "BreakStatement",
        "ContinueStatement", "IfStatement", "SwitchStatement", "SwitchCase", "ThrowStatement", "TryStatement",
        "CatchClause", "WhileStatement", "DoWhileStatement", "ForStatement", "ForInStatement", "ForOfStatement",
        "FunctionDeclaration", "VariableDeclaration", "VariableDeclarator", "ClassDeclaration", "ImportDeclaration",
        "ImportSpecifier", "ImportDefaultSpecifier", "ImportNamespaceSpecifier", "ImportAttribute",
        "ExportNamedDeclaration", "ExportSpecifier", "ExportDefaultDeclaration", "ExportAllDeclaration",
        "Identifier", "PrivateIdentifier", "Literal", "ThisExpression", "Super", "ArrayExpression",
        "ObjectExpression", "Property", "FunctionExpression", "ArrowFunctionExpression", "ClassExpression",
        "ClassBody", "MethodDefinition", "PropertyDefinition", "UnaryExpression", "UpdateExpression",
        "BinaryExpression", "LogicalExpression", "AssignmentExpression", "ConditionalExpression",
        "MemberExpression", "CallExpression", "NewExpression", "ChainExpression", "ImportExpression",
        "MetaProperty", "SequenceExpression", "YieldExpression", "AwaitExpression", "TemplateLiteral",
        "TemplateElement", "TaggedTemplateExpression", "SpreadElement", "RestElement", "ArrayPattern",
        "ObjectPattern", "AssignmentPattern",
    };
    return type < JS_TYPE_COUNT ? names[type] : "";
}
