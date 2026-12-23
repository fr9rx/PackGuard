#ifndef PACKGUARD_JSLEX_H
#define PACKGUARD_JSLEX_H

#include <stddef.h>
#include <stdint.h>

typedef enum {
    TOK_EOF,
    TOK_ERROR,
    TOK_NUMBER,
    TOK_STRING,
    TOK_REGEX,
    TOK_TEMPLATE,
    TOK_TEMPLATE_NEXT,
    TOK_PRIVATE,
    P_LBRACE,
    P_RBRACE,
    P_LPAREN,
    P_RPAREN,
    P_LBRACKET,
    P_RBRACKET,
    P_SEMICOLON,
    P_COMMA,
    P_COLON,
    P_DOT,
    P_ELLIPSIS,
    P_QUESTION,
    P_OPTIONAL,
    P_ARROW,
    P_NOT,
    P_TILDE,
    P_INCREMENT,
    P_DECREMENT,
    P_LT,
    P_GT,
    P_LE,
    P_GE,
    P_EQ,
    P_NE,
    P_STRICT_EQ,
    P_STRICT_NE,
    P_ADD,
    P_SUB,
    P_MUL,
    P_DIV,
    P_MOD,
    P_POW,
    P_SHL,
    P_SHR,
    P_USHR,
    P_BIT_AND,
    P_BIT_OR,
    P_BIT_XOR,
    P_AND,
    P_OR,
    P_NULLISH,
    P_ASSIGN,
    P_ADD_ASSIGN,
    P_SUB_ASSIGN,
    P_MUL_ASSIGN,
    P_DIV_ASSIGN,
    P_MOD_ASSIGN,
    P_POW_ASSIGN,
    P_SHL_ASSIGN,
    P_SHR_ASSIGN,
    P_USHR_ASSIGN,
    P_BIT_AND_ASSIGN,
    P_BIT_OR_ASSIGN,
    P_BIT_XOR_ASSIGN,
    P_AND_ASSIGN,
    P_OR_ASSIGN,
    P_NULLISH_ASSIGN,
    TOK_NAME,
    W_AS,
    W_ASYNC,
    W_AWAIT,
    W_FROM,
    W_GET,
    W_LET,
    W_OF,
    W_SET,
    W_STATIC,
    W_USING,
    W_YIELD,
    W_BREAK,
    W_CASE,
    W_CATCH,
    W_CLASS,
    W_CONST,
    W_CONTINUE,
    W_DEBUGGER,
    W_DEFAULT,
    W_DELETE,
    W_DO,
    W_ELSE,
    W_ENUM,
    W_EXPORT,
    W_EXTENDS,
    W_FALSE,
    W_FINALLY,
    W_FOR,
    W_FUNCTION,
    W_IF,
    W_IMPORT,
    W_IN,
    W_INSTANCEOF,
    W_NEW,
    W_NULL,
    W_RETURN,
    W_SUPER,
    W_SWITCH,
    W_THIS,
    W_THROW,
    W_TRUE,
    W_TRY,
    W_TYPEOF,
    W_VAR,
    W_VOID,
    W_WHILE,
    W_WITH,
    TOK_COUNT
} js_token_id;

/* One token: its id, its range, whether a line break comes before it, and whether a template piece is the last one. */
typedef struct {
    uint8_t id;
    uint8_t newline;
    uint8_t last;
    uint32_t start;
    uint32_t end;
} js_token;

/* A lexer over one buffer, with the open braces so far: 1 for a template's "${" and 0 for any other. */
typedef struct {
    const unsigned char *src;
    uint32_t len;
    uint32_t pos;
    unsigned char *braces;
    size_t brace_count;
    size_t brace_cap;
    int failed;
} js_lexer;

/*
 * Reads the next token of lex into *tok, skipping white space, comments,
 * HTML-like comments and a "#!" first line. A '/' always comes out as an
 * operator: the caller, who knows whether an operand can stand there, turns
 * it into a regular expression with js_lex_regex(). The '}' that ends a
 * template's substitution gives the next piece of that template
 * (TOK_TEMPLATE_NEXT). Words that are always reserved and words that are
 * only special in some places have ids of their own; one spelled with an
 * escape is a plain TOK_NAME. Bytes above 127 that are no white space count
 * as letters. What cannot be read, such as a string without an end, is one
 * TOK_ERROR over everything that was looked at, so no byte is read twice. At
 * the end every call gives TOK_EOF. lex->failed is set when memory runs out.
 */
void js_lex_next(js_lexer *lex, js_token *tok);

/*
 * Reads the regular expression that starts at the '/' of *tok, the token
 * read last, and stores it in *tok, or a TOK_ERROR up to the end of the line
 * when it has no end.
 */
void js_lex_regex(js_lexer *lex, js_token *tok);

/* Returns the text of an operator or a word with its own id, or "" for other ids. */
const char *js_token_text(unsigned id);

/* Returns 1 when the bytes at s (left of them) are a multi-byte white space or line break, whose length goes to *n. */
int js_wide_space(const unsigned char *s, size_t left, size_t *n, int *newline);

/*
 * Reads one character of the text of a string literal or a name at s (left
 * bytes, at least 1), decoding escapes, and stores its code point in *code:
 * UINT32_MAX when it stands for nothing (an escaped line break), a byte
 * value when the bytes are no valid UTF-8 or escape. Returns how many bytes
 * it took.
 */
size_t js_read_char(const unsigned char *s, size_t left, uint32_t *code);

#endif
