#include "jslex.h"

#include <stdlib.h>
#include <string.h>

static const char *const token_texts[TOK_COUNT] = {
    [P_LBRACE] = "{", [P_RBRACE] = "}", [P_LPAREN] = "(", [P_RPAREN] = ")", [P_LBRACKET] = "[", [P_RBRACKET] = "]",
    [P_SEMICOLON] = ";", [P_COMMA] = ",", [P_COLON] = ":", [P_DOT] = ".", [P_ELLIPSIS] = "...", [P_QUESTION] = "?",
    [P_OPTIONAL] = "?.", [P_ARROW] = "=>", [P_NOT] = "!", [P_TILDE] = "~", [P_INCREMENT] = "++",
    [P_DECREMENT] = "--", [P_LT] = "<", [P_GT] = ">", [P_LE] = "<=", [P_GE] = ">=", [P_EQ] = "==", [P_NE] = "!=",
    [P_STRICT_EQ] = "===", [P_STRICT_NE] = "!==", [P_ADD] = "+", [P_SUB] = "-", [P_MUL] = "*", [P_DIV] = "/",
    [P_MOD] = "%", [P_POW] = "**", [P_SHL] = "<<", [P_SHR] = ">>", [P_USHR] = ">>>", [P_BIT_AND] = "&",
    [P_BIT_OR] = "|", [P_BIT_XOR] = "^", [P_AND] = "&&", [P_OR] = "||", [P_NULLISH] = "??", [P_ASSIGN] = "=",
    [P_ADD_ASSIGN] = "+=", [P_SUB_ASSIGN] = "-=", [P_MUL_ASSIGN] = "*=", [P_DIV_ASSIGN] = "/=",
    [P_MOD_ASSIGN] = "%=", [P_POW_ASSIGN] = "**=", [P_SHL_ASSIGN] = "<<=", [P_SHR_ASSIGN] = ">>=",
    [P_USHR_ASSIGN] = ">>>=", [P_BIT_AND_ASSIGN] = "&=", [P_BIT_OR_ASSIGN] = "|=", [P_BIT_XOR_ASSIGN] = "^=",
    [P_AND_ASSIGN] = "&&=", [P_OR_ASSIGN] = "||=", [P_NULLISH_ASSIGN] = "\?\?=",
    [W_AS] = "as", [W_ASYNC] = "async", [W_AWAIT] = "await", [W_FROM] = "from", [W_GET] = "get", [W_LET] = "let",
    [W_OF] = "of", [W_SET] = "set", [W_STATIC] = "static", [W_USING] = "using", [W_YIELD] = "yield",
    [W_BREAK] = "break", [W_CASE] = "case", [W_CATCH] = "catch", [W_CLASS] = "class", [W_CONST] = "const",
    [W_CONTINUE] = "continue", [W_DEBUGGER] = "debugger", [W_DEFAULT] = "default", [W_DELETE] = "delete",
    [W_DO] = "do", [W_ELSE] = "else", [W_ENUM] = "enum", [W_EXPORT] = "export", [W_EXTENDS] = "extends",
    [W_FALSE] = "false", [W_FINALLY] = "finally", [W_FOR] = "for", [W_FUNCTION] = "function", [W_IF] = "if",
    [W_IMPORT] = "import", [W_IN] = "in", [W_INSTANCEOF] = "instanceof", [W_NEW] = "new", [W_NULL] = "null",
    [W_RETURN] = "return", [W_SUPER] = "super", [W_SWITCH] = "switch", [W_THIS] = "this", [W_THROW] = "throw",
    [W_TRUE] = "true", [W_TRY] = "try", [W_TYPEOF] = "typeof", [W_VAR] = "var", [W_VOID] = "void",
    [W_WHILE] = "while", [W_WITH] = "with",
};

const char *js_token_text(unsigned id)
{
    return id < TOK_COUNT && token_texts[id] != NULL ? token_texts[id] : "";
}

/* Returns the id of the word s (n bytes): its own one, or TOK_NAME. */
static uint8_t word_id(const unsigned char *s, size_t n)
{
    if (n < 2 || n > 10 || s[0] < 'a' || s[0] > 'y')
        return TOK_NAME;
    for (unsigned id = TOK_NAME + 1; id < TOK_COUNT; id++) {
        const char *w = token_texts[id];
        if ((unsigned char)w[0] == s[0] && strlen(w) == n && memcmp(w, s, n) == 0)
            return (uint8_t)id;
    }
    return TOK_NAME;
}

int js_wide_space(const unsigned char *s, size_t left, size_t *n, int *newline)
{
    *newline = 0;
    *n = 3;
    if (left >= 2 && s[0] == 0xC2 && s[1] == 0xA0) {
        *n = 2;
        return 1;
    }
    if (left < 3)
        return 0;
    if (s[0] == 0xE2 && s[1] == 0x80) {
        *newline = s[2] == 0xA8 || s[2] == 0xA9;
        return *newline || s[2] == 0xAF || (s[2] >= 0x80 && s[2] <= 0x8A);
    }
    return (s[0] == 0xEF && s[1] == 0xBB && s[2] == 0xBF) || (s[0] == 0xE1 && s[1] == 0x9A && s[2] == 0x80)
           || (s[0] == 0xE2 && s[1] == 0x81 && s[2] == 0x9F) || (s[0] == 0xE3 && s[1] == 0x80 && s[2] == 0x80);
}

/* Returns the value of a hexadecimal digit, or -1 for any other byte. */
static int hex_value(unsigned char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    c |= 32;
    return c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
}

/*
 * Reads count hexadecimal digits at s (left bytes), or with count 0 as many
 * as stand before a '}', into *code. Returns how many bytes they take,
 * without the '}', or 0 when they are not there or give no code point.
 */
static size_t read_hex(const unsigned char *s, size_t left, size_t count, uint32_t *code)
{
    uint32_t v = 0;
    size_t i = 0;
    while (i < left && (count == 0 || i < count)) {
        int h = hex_value(s[i]);
        if (h < 0)
            break;
        v = v * 16 + (uint32_t)h;
        if (v > 0x10FFFF)
            return 0;
        i++;
    }
    if (count == 0 ? i == 0 || i == left || s[i] != '}' : i != count)
        return 0;
    *code = v;
    return i;
}

/*
 * Reads the "\u" escape whose backslash is at s (left bytes) into *code.
 * Returns its length, or 0 when it is malformed.
 */
static size_t read_unicode_escape(const unsigned char *s, size_t left, uint32_t *code)
{
    if (left < 3 || s[1] != 'u')
        return 0;
    if (s[2] == '{') {
        size_t n = read_hex(s + 3, left - 3, 0, code);
        return n ? n + 4 : 0;
    }
    return read_hex(s + 2, left - 2, 4, code) ? 6 : 0;
}

/* Reads one UTF-8 sequence at s (left bytes) into *code and returns its length; a bad one gives its first byte. */
static size_t read_utf8(const unsigned char *s, size_t left, uint32_t *code)
{
    size_t need = s[0] >= 0xF0 ? 4 : s[0] >= 0xE0 ? 3 : 2;
    *code = s[0];
    if (s[0] < 0xC2 || s[0] > 0xF4 || left < need)
        return 1;
    uint32_t v = s[0] & (0x7Fu >> need);
    for (size_t i = 1; i < need; i++) {
        if ((s[i] & 0xC0) != 0x80)
            return 1;
        v = v << 6 | (s[i] & 0x3Fu);
    }
    *code = v;
    return need;
}

size_t js_read_char(const unsigned char *s, size_t left, uint32_t *code)
{
    if (s[0] >= 0x80)
        return read_utf8(s, left, code);
    *code = s[0];
    if (s[0] != '\\' || left < 2)
        return 1;
    unsigned char c = s[1];
    size_t n;
    int newline;
    if (c == 'u') {
        n = read_unicode_escape(s, left, code);
        return n ? n : 1;
    }
    if (c == 'x')
        return read_hex(s + 2, left - 2, 2, code) ? 4 : 1;
    if (c >= '0' && c <= '7') {
        uint32_t v = 0;
        for (n = 1; n < left && n < 4 && s[n] >= '0' && s[n] <= '7' && v * 8 + (uint32_t)(s[n] - '0') < 256; n++)
            v = v * 8 + (uint32_t)(s[n] - '0');
        *code = v;
        return n;
    }
    if (c == '\r' || c == '\n') {
        *code = UINT32_MAX;
        return c == '\r' && left > 2 && s[2] == '\n' ? 3 : 2;
    }
    if (c >= 0x80) {
        if (js_wide_space(s + 1, left - 1, &n, &newline) && newline) {
            *code = UINT32_MAX;
            return 1 + n;
        }
        return 1 + read_utf8(s + 1, left - 1, code);
    }
    static const char from[] = "bfnrtv";
    static const char to[] = "\b\f\n\r\t\v";
    const char *at = strchr(from, c);
    *code = at != NULL ? (unsigned char)to[at - from] : c;
    return 2;
}

/* Returns 1 for a byte that starts a name, counting every byte above 127, otherwise 0. */
static int starts_name(unsigned char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '$' || c >= 0x80;
}

/* Returns 1 for a decimal digit, otherwise 0. */
static int is_digit(unsigned char c)
{
    return c >= '0' && c <= '9';
}

/* Returns the byte ahead places after the current position of lex, or 0 past the end. */
static unsigned char byte_at(const js_lexer *lex, uint32_t ahead)
{
    return ahead < lex->len - lex->pos ? lex->src[lex->pos + ahead] : 0;
}

/* Returns 1 and the length in *n when a line break of any kind is at position at of lex, otherwise 0. */
static int line_break_at(const js_lexer *lex, uint32_t at, size_t *n)
{
    int newline;
    unsigned char c = lex->src[at];
    *n = 1;
    if (c == '\n' || c == '\r')
        return 1;
    return c == 0xE2 && js_wide_space(lex->src + at, lex->len - at, n, &newline) && newline;
}

/* Moves lex to the end of the current line, before its line break. */
static void skip_line(js_lexer *lex)
{
    size_t n;
    while (lex->pos < lex->len && !line_break_at(lex, lex->pos, &n))
        lex->pos++;
}

/*
 * Skips the block comment at the current position, setting *newline when it
 * holds a line break. Returns 0 when it has no end, otherwise 1.
 */
static int skip_block_comment(js_lexer *lex, uint8_t *newline)
{
    size_t n;
    lex->pos += 2;
    while (lex->pos < lex->len) {
        if (lex->src[lex->pos] == '*' && byte_at(lex, 1) == '/') {
            lex->pos += 2;
            return 1;
        }
        if (line_break_at(lex, lex->pos, &n))
            *newline = 1;
        lex->pos++;
    }
    return 0;
}

/*
 * Skips white space and comments, setting tok->newline when a line break was
 * among them. Returns 0, with a TOK_ERROR in *tok, when a comment has no
 * end, otherwise 1.
 */
static int skip_space(js_lexer *lex, js_token *tok)
{
    while (lex->pos < lex->len) {
        unsigned char c = lex->src[lex->pos];
        if (c == '\n' || c == '\r') {
            tok->newline = 1;
            lex->pos++;
        } else if (c == ' ' || c == '\t' || c == '\v' || c == '\f') {
            lex->pos++;
        } else if (c >= 0x80) {
            size_t n;
            int newline;
            if (!js_wide_space(lex->src + lex->pos, lex->len - lex->pos, &n, &newline))
                return 1;
            tok->newline |= (uint8_t)newline;
            lex->pos += (uint32_t)n;
        } else if (c == '/' && byte_at(lex, 1) == '*') {
            tok->start = lex->pos;
            if (!skip_block_comment(lex, &tok->newline)) {
                tok->id = TOK_ERROR;
                tok->end = lex->pos;
                return 0;
            }
        } else if ((c == '/' && byte_at(lex, 1) == '/')
                   || (c == '#' && lex->pos == 0 && byte_at(lex, 1) == '!')
                   || (c == '<' && byte_at(lex, 1) == '!' && byte_at(lex, 2) == '-' && byte_at(lex, 3) == '-')
                   || (c == '-' && tok->newline && byte_at(lex, 1) == '-' && byte_at(lex, 2) == '>')) {
            skip_line(lex);
        } else {
            return 1;
        }
    }
    return 1;
}

/* Remembers an open brace, which is a template's "${" when in_template is 1. */
static void push_brace(js_lexer *lex, unsigned char in_template)
{
    if (lex->brace_count == lex->brace_cap) {
        size_t cap = lex->brace_cap ? lex->brace_cap * 2 : 64;
        unsigned char *bigger = realloc(lex->braces, cap);
        if (bigger == NULL) {
            lex->failed = 1;
            return;
        }
        lex->braces = bigger;
        lex->brace_cap = cap;
    }
    lex->braces[lex->brace_count++] = in_template;
}

/* Reads a piece of a template, whose first byte, '`' or '}', is at the current position. */
static uint8_t read_template(js_lexer *lex, js_token *tok, uint8_t id)
{
    lex->pos++;
    while (lex->pos < lex->len) {
        unsigned char c = lex->src[lex->pos++];
        if (c == '`') {
            tok->last = 1;
            return id;
        }
        if (c == '$' && byte_at(lex, 0) == '{') {
            lex->pos++;
            push_brace(lex, 1);
            return id;
        }
        if (c == '\\' && lex->pos < lex->len)
            lex->pos++;
    }
    return TOK_ERROR;
}

/* Reads the string at the current position. */
static uint8_t read_string(js_lexer *lex)
{
    unsigned char quote = lex->src[lex->pos++];
    while (lex->pos < lex->len) {
        unsigned char c = lex->src[lex->pos];
        if (c == '\n' || c == '\r')
            return TOK_ERROR;
        lex->pos++;
        if (c == quote)
            return TOK_STRING;
        if (c == '\\' && lex->pos < lex->len) {
            if (lex->src[lex->pos] == '\r' && byte_at(lex, 1) == '\n')
                lex->pos++;
            lex->pos++;
        }
    }
    return TOK_ERROR;
}

/* Skips decimal digits and the '_' between them. */
static void skip_digits(js_lexer *lex)
{
    while (is_digit(byte_at(lex, 0)) || byte_at(lex, 0) == '_')
        lex->pos++;
}

/*
 * Moves lex past an old octal number such as 017 when one is at the current
 * position, and returns whether it was. A digit above 7 makes it a decimal
 * number, and only that can have a fraction or an exponent.
 */
static int skip_old_octal(js_lexer *lex)
{
    uint32_t n = 0;
    if (byte_at(lex, 0) != '0' || !is_digit(byte_at(lex, 1)))
        return 0;
    while (byte_at(lex, n) >= '0' && byte_at(lex, n) <= '7')
        n++;
    if (is_digit(byte_at(lex, n)) || byte_at(lex, n) == '_')
        return 0;
    lex->pos += n;
    return 1;
}

/* Reads the number at the current position. */
static uint8_t read_number(js_lexer *lex)
{
    unsigned char prefix = byte_at(lex, 1) | 32;
    if (skip_old_octal(lex))
        return TOK_NUMBER;
    if (byte_at(lex, 0) == '0' && (prefix == 'x' || prefix == 'o' || prefix == 'b')) {
        lex->pos += 2;
        uint32_t first = lex->pos;
        while (hex_value(byte_at(lex, 0)) >= 0 || byte_at(lex, 0) == '_')
            lex->pos++;
        if (lex->pos == first)
            return TOK_ERROR;
    } else {
        skip_digits(lex);
        if (byte_at(lex, 0) == '.') {
            lex->pos++;
            skip_digits(lex);
        }
        if ((byte_at(lex, 0) | 32) == 'e') {
            uint32_t sign = byte_at(lex, 1) == '+' || byte_at(lex, 1) == '-';
            if (is_digit(byte_at(lex, 1 + sign))) {
                lex->pos += 1 + sign;
                skip_digits(lex);
            }
        }
    }
    if (byte_at(lex, 0) == 'n')
        lex->pos++;
    return TOK_NUMBER;
}

/* Moves lex past the name at the current position. Returns -1 at a bad escape, 1 when it had escapes, otherwise 0. */
static int skip_name(js_lexer *lex)
{
    int escaped = 0;
    while (lex->pos < lex->len) {
        unsigned char c = lex->src[lex->pos];
        if (c == '\\') {
            uint32_t code;
            size_t n = read_unicode_escape(lex->src + lex->pos, lex->len - lex->pos, &code);
            if (n == 0)
                return -1;
            lex->pos += (uint32_t)n;
            escaped = 1;
            continue;
        }
        if (!starts_name(c) && !is_digit(c))
            break;
        size_t wide;
        int newline;
        if (c >= 0x80 && js_wide_space(lex->src + lex->pos, lex->len - lex->pos, &wide, &newline))
            break;
        lex->pos++;
    }
    return escaped;
}

/* Reads the name or word at the current position. */
static uint8_t read_name(js_lexer *lex)
{
    uint32_t start = lex->pos;
    int escaped = skip_name(lex);
    if (escaped < 0) {
        lex->pos++;
        return TOK_ERROR;
    }
    return escaped ? TOK_NAME : word_id(lex->src + start, lex->pos - start);
}

/* Reads the private name whose '#' is at the current position. */
static uint8_t read_private(js_lexer *lex)
{
    lex->pos++;
    uint32_t start = lex->pos;
    if (skip_name(lex) < 0)
        lex->pos++;
    else if (lex->pos > start)
        return TOK_PRIVATE;
    return TOK_ERROR;
}

/* Moves lex n bytes on and returns id. */
static uint8_t take(js_lexer *lex, uint32_t n, js_token_id id)
{
    lex->pos += n;
    return (uint8_t)id;
}

/*
 * Reads an operator made of c, such as "&": once it is one, twice it is two,
 * and either can be followed by '=' to be one_assign or two_assign.
 */
static uint8_t read_doubled(js_lexer *lex, unsigned char c, js_token_id one, js_token_id one_assign, js_token_id two,
                            js_token_id two_assign)
{
    if (byte_at(lex, 1) == c)
        return byte_at(lex, 2) == '=' ? take(lex, 3, two_assign) : take(lex, 2, two);
    return byte_at(lex, 1) == '=' ? take(lex, 2, one_assign) : take(lex, 1, one);
}

/* Reads the operator or bracket at the current position; any other byte is a TOK_ERROR. */
static uint8_t read_punctuator(js_lexer *lex)
{
    unsigned char c = lex->src[lex->pos];
    unsigned char d = byte_at(lex, 1);
    unsigned char e = byte_at(lex, 2);
    switch (c) {
    case '{':
        push_brace(lex, 0);
        return take(lex, 1, P_LBRACE);
    case '}':
        if (lex->brace_count > 0)
            lex->brace_count--;
        return take(lex, 1, P_RBRACE);
    case '(':
        return take(lex, 1, P_LPAREN);
    case ')':
        return take(lex, 1, P_RPAREN);
    case '[':
        return take(lex, 1, P_LBRACKET);
    case ']':
        return take(lex, 1, P_RBRACKET);
    case ';':
        return take(lex, 1, P_SEMICOLON);
    case ',':
        return take(lex, 1, P_COMMA);
    case ':':
        return take(lex, 1, P_COLON);
    case '~':
        return take(lex, 1, P_TILDE);
    case '.':
        return d == '.' && e == '.' ? take(lex, 3, P_ELLIPSIS) : take(lex, 1, P_DOT);
    case '?':
        if (d == '.' && !is_digit(e))
            return take(lex, 2, P_OPTIONAL);
        if (d == '?')
            return e == '=' ? take(lex, 3, P_NULLISH_ASSIGN) : take(lex, 2, P_NULLISH);
        return take(lex, 1, P_QUESTION);
    case '=':
        if (d == '>')
            return take(lex, 2, P_ARROW);
        if (d == '=')
            return e == '=' ? take(lex, 3, P_STRICT_EQ) : take(lex, 2, P_EQ);
        return take(lex, 1, P_ASSIGN);
    case '!':
        if (d == '=')
            return e == '=' ? take(lex, 3, P_STRICT_NE) : take(lex, 2, P_NE);
        return take(lex, 1, P_NOT);
    case '+':
        return d == '+' ? take(lex, 2, P_INCREMENT) : d == '=' ? take(lex, 2, P_ADD_ASSIGN) : take(lex, 1, P_ADD);
    case '-':
        return d == '-' ? take(lex, 2, P_DECREMENT) : d == '=' ? take(lex, 2, P_SUB_ASSIGN) : take(lex, 1, P_SUB);
    case '*':
        return read_doubled(lex, c, P_MUL, P_MUL_ASSIGN, P_POW, P_POW_ASSIGN);
    case '&':
        return read_doubled(lex, c, P_BIT_AND, P_BIT_AND_ASSIGN, P_AND, P_AND_ASSIGN);
    case '|':
        return read_doubled(lex, c, P_BIT_OR, P_BIT_OR_ASSIGN, P_OR, P_OR_ASSIGN);
    case '<':
        return read_doubled(lex, c, P_LT, P_LE, P_SHL, P_SHL_ASSIGN);
    case '>':
        if (d == '>' && e == '>')
            return byte_at(lex, 3) == '=' ? take(lex, 4, P_USHR_ASSIGN) : take(lex, 3, P_USHR);
        return read_doubled(lex, c, P_GT, P_GE, P_SHR, P_SHR_ASSIGN);
    case '/':
        return d == '=' ? take(lex, 2, P_DIV_ASSIGN) : take(lex, 1, P_DIV);
    case '%':
        return d == '=' ? take(lex, 2, P_MOD_ASSIGN) : take(lex, 1, P_MOD);
    case '^':
        return d == '=' ? take(lex, 2, P_BIT_XOR_ASSIGN) : take(lex, 1, P_BIT_XOR);
    default:
        return take(lex, 1, TOK_ERROR);
    }
}

void js_lex_next(js_lexer *lex, js_token *tok)
{
    *tok = (js_token){.id = TOK_EOF, .newline = lex->pos == 0};
    if (!skip_space(lex, tok))
        return;
    tok->start = lex->pos;
    if (lex->pos < lex->len) {
        unsigned char c = lex->src[lex->pos];
        if (starts_name(c) || c == '\\') {
            tok->id = read_name(lex);
        } else if (is_digit(c) || (c == '.' && is_digit(byte_at(lex, 1)))) {
            tok->id = read_number(lex);
        } else if (c == '"' || c == '\'') {
            tok->id = read_string(lex);
        } else if (c == '`') {
            tok->id = read_template(lex, tok, TOK_TEMPLATE);
        } else if (c == '}' && lex->brace_count > 0 && lex->braces[lex->brace_count - 1] == 1) {
            lex->brace_count--;
            tok->id = read_template(lex, tok, TOK_TEMPLATE_NEXT);
        } else if (c == '#') {
            tok->id = read_private(lex);
        } else {
            tok->id = read_punctuator(lex);
        }
    }
    tok->end = lex->pos;
}

void js_lex_regex(js_lexer *lex, js_token *tok)
{
    int in_class = 0;
    size_t n;
    tok->id = TOK_ERROR;
    lex->pos = tok->start + 1;
    while (lex->pos < lex->len && !line_break_at(lex, lex->pos, &n)) {
        unsigned char c = lex->src[lex->pos++];
        if (c == '\\') {
            if (lex->pos < lex->len && !line_break_at(lex, lex->pos, &n))
                lex->pos++;
        } else if (c == '[') {
            in_class = 1;
        } else if (c == ']') {
            in_class = 0;
        } else if (c == '/' && !in_class) {
            tok->id = skip_name(lex) == 0 ? TOK_REGEX : TOK_ERROR;
            break;
        }
    }
    tok->end = lex->pos;
}
