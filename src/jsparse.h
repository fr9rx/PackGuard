#ifndef PACKGUARD_JSPARSE_H
#define PACKGUARD_JSPARSE_H

#include <stddef.h>
#include <stdint.h>

#define JS_MAX_DEPTH 500u

typedef enum {
    JS_NONE,
    JS_ERROR,
    JS_PROGRAM,
    JS_EXPRESSION_STATEMENT,
    JS_BLOCK_STATEMENT,
    JS_STATIC_BLOCK,
    JS_EMPTY_STATEMENT,
    JS_DEBUGGER_STATEMENT,
    JS_WITH_STATEMENT,
    JS_RETURN_STATEMENT,
    JS_LABELED_STATEMENT,
    JS_BREAK_STATEMENT,
    JS_CONTINUE_STATEMENT,
    JS_IF_STATEMENT,
    JS_SWITCH_STATEMENT,
    JS_SWITCH_CASE,
    JS_THROW_STATEMENT,
    JS_TRY_STATEMENT,
    JS_CATCH_CLAUSE,
    JS_WHILE_STATEMENT,
    JS_DO_WHILE_STATEMENT,
    JS_FOR_STATEMENT,
    JS_FOR_IN_STATEMENT,
    JS_FOR_OF_STATEMENT,
    JS_FUNCTION_DECLARATION,
    JS_VARIABLE_DECLARATION,
    JS_VARIABLE_DECLARATOR,
    JS_CLASS_DECLARATION,
    JS_IMPORT_DECLARATION,
    JS_IMPORT_SPECIFIER,
    JS_IMPORT_DEFAULT_SPECIFIER,
    JS_IMPORT_NAMESPACE_SPECIFIER,
    JS_IMPORT_ATTRIBUTE,
    JS_EXPORT_NAMED_DECLARATION,
    JS_EXPORT_SPECIFIER,
    JS_EXPORT_DEFAULT_DECLARATION,
    JS_EXPORT_ALL_DECLARATION,
    JS_IDENTIFIER,
    JS_PRIVATE_IDENTIFIER,
    JS_LITERAL,
    JS_THIS_EXPRESSION,
    JS_SUPER,
    JS_ARRAY_EXPRESSION,
    JS_OBJECT_EXPRESSION,
    JS_PROPERTY,
    JS_FUNCTION_EXPRESSION,
    JS_ARROW_FUNCTION_EXPRESSION,
    JS_CLASS_EXPRESSION,
    JS_CLASS_BODY,
    JS_METHOD_DEFINITION,
    JS_PROPERTY_DEFINITION,
    JS_UNARY_EXPRESSION,
    JS_UPDATE_EXPRESSION,
    JS_BINARY_EXPRESSION,
    JS_LOGICAL_EXPRESSION,
    JS_ASSIGNMENT_EXPRESSION,
    JS_CONDITIONAL_EXPRESSION,
    JS_MEMBER_EXPRESSION,
    JS_CALL_EXPRESSION,
    JS_NEW_EXPRESSION,
    JS_CHAIN_EXPRESSION,
    JS_IMPORT_EXPRESSION,
    JS_META_PROPERTY,
    JS_SEQUENCE_EXPRESSION,
    JS_YIELD_EXPRESSION,
    JS_AWAIT_EXPRESSION,
    JS_TEMPLATE_LITERAL,
    JS_TEMPLATE_ELEMENT,
    JS_TAGGED_TEMPLATE_EXPRESSION,
    JS_SPREAD_ELEMENT,
    JS_REST_ELEMENT,
    JS_ARRAY_PATTERN,
    JS_OBJECT_PATTERN,
    JS_ASSIGNMENT_PATTERN,
    JS_TYPE_COUNT
} js_type;

typedef enum {
    JS_LIT_STRING,
    JS_LIT_NUMBER,
    JS_LIT_REGEX,
    JS_LIT_NULL,
    JS_LIT_TRUE,
    JS_LIT_FALSE
} js_literal;

enum {
    JS_HAS_NAME = 1 << 0,
    JS_HAS_SUPER = 1 << 1,
    JS_ASYNC = 1 << 2,
    JS_GENERATOR = 1 << 3,
    JS_EXPRESSION_BODY = 1 << 4,
    JS_COMPUTED = 1 << 5,
    JS_SHORTHAND = 1 << 6,
    JS_METHOD = 1 << 7,
    JS_GETTER = 1 << 8,
    JS_SETTER = 1 << 9,
    JS_STATIC = 1 << 10,
    JS_OPTIONAL = 1 << 11,
    JS_PREFIX = 1 << 12,
    JS_HAS_TEST = 1 << 13,
    JS_HAS_HANDLER = 1 << 13,
    JS_HAS_FINALLY = 1 << 14,
    JS_HAS_SOURCE = 1 << 14,
    JS_JUMPS = 1 << 15,
    JS_BRACKETS = 1 << 15
};

/* One tree node: its kind, operator or literal kind, flags, source range, and its children as a linked list of indexes. */
typedef struct {
    uint8_t type;
    uint8_t op;
    uint16_t flags;
    uint32_t start;
    uint32_t end;
    uint32_t first;
    uint32_t last;
    uint32_t next;
} js_node;

/* A parsed file: every node in one array, where index 0 means "no node", the Program node, and if code was nested too deeply. */
typedef struct {
    js_node *nodes;
    uint32_t count;
    uint32_t cap;
    uint32_t root;
    int is_too_deep;
} js_tree;

/*
 * Parses len bytes of JavaScript, script or module, into *out. Node kinds
 * and their children follow ESTree as acorn builds it, with the children in
 * source order; JSX, TypeScript and Flow are not supported.
 *
 * The parser accepts more than the language does: it reports no early errors
 * (a duplicate declaration, a break outside a loop), only code it cannot
 * read. That becomes a JS_ERROR node behind whatever was read of the
 * statement, the rest of the statement is skipped, and parsing carries on
 * with the next one. A bracket or a block that the end of the input cuts off
 * keeps what was read of it. Code nested deeper than JS_MAX_DEPTH counted
 * steps (one bracket is two of them) becomes a JS_ERROR node too and sets
 * is_too_deep. The limit bounds the C stack the parser uses well below the
 * 1 MiB of a Windows thread; every other pass over the tree is iterative,
 * since a long chain such as a + b + c is as deep as it is long. No part of
 * the input is read more than a fixed number of times, so the time is linear
 * in len.
 *
 * start and end are the exact range of a node in data, as acorn gives it: a
 * statement includes its ';', and an expression in brackets leaves them out,
 * while one that begins with such an expression includes them. Only a node
 * that a JS_ERROR cuts off can end too early.
 *
 * What the children of a node are, in order, where it is not plain ESTree
 * (a part in brackets is there only when the flag after it is set):
 *   functions           [name JS_HAS_NAME], parameters, body
 *   classes             [name JS_HAS_NAME], [superclass JS_HAS_SUPER], ClassBody
 *   ForStatement        init, test, update, body; a missing part is JS_NONE
 *   SwitchCase          [test JS_HAS_TEST], statements
 *   TryStatement        block, [handler JS_HAS_HANDLER], [finalizer JS_HAS_FINALLY]
 *   CatchClause         [parameter JS_HAS_NAME], body
 *   TemplateLiteral     elements and expressions, taking turns
 *   ImportDeclaration   specifiers, source, attributes
 *   ExportNamed, All    declaration or specifiers or [name JS_HAS_NAME],
 *                       [source JS_HAS_SOURCE], attributes
 *   ArrayExpression     a hole is JS_NONE
 * A JS_ERROR node, or the end of the input, can leave the last children out.
 *
 * op holds a js_literal for JS_LITERAL and a js_token_id (see jslex.h) for
 * operators, and flags holds the JS_ flags above. JS_ASYNC on a for-of
 * statement means for await, JS_GENERATOR on a yield means yield*.
 * JS_JUMPS is set on a statement after which the next one is never reached:
 * return, throw, break, continue, a block that ends in one, and an if whose
 * two branches both do. JS_BRACKETS, the same bit, is set on an expression
 * that stands in brackets of its own.
 *
 * Returns 0 on success, -1 if memory runs out, with *out empty. Release the
 * tree with js_tree_free(). It keeps no pointer into data.
 */
int js_parse(const unsigned char *data, size_t len, js_tree *out);

/* Frees the nodes of tree and resets it to empty. */
void js_tree_free(js_tree *tree);

/* Returns the ESTree name of a node kind ("Error" for JS_ERROR, "None" for JS_NONE). */
const char *js_type_name(unsigned type);

#endif
