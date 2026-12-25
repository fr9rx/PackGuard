#include "shape_text.h"

#include <stdlib.h>
#include <string.h>

#define TEXT_MAX  120u
#define DEPTH_MAX 48
#define ELLIPSIS  "\xE2\x80\xA6"

typedef enum {
    W_PLAIN,
    W_CLOSER,
    W_BINARY,
    W_ASSIGN,
    W_PREFIX,
    W_POSTFIX,
    W_CONDITIONAL,
    W_MEMBER,
    W_INDEX,
    W_CALL,
    W_NEW,
    W_TAG,
    W_SEQUENCE,
    W_ARRAY,
    W_OBJECT,
    W_TEMPLATE,
    W_PRIVATE,
    W_BLOCK,
    W_FUNCTION,
    W_CLASS,
    W_PROPERTY,
    W_ACCESSOR,
    W_METHOD,
    W_FIELD,
    W_STATIC,
    W_IF,
    W_ELSE,
    W_FOR,
    W_FOREACH,
    W_DO,
    W_HEAD,
    W_SWITCH,
    W_CASE,
    W_DEFAULT,
    W_TRY,
    W_CATCH,
    W_FINALLY,
    W_KEYWORD,
    W_LABEL,
    W_IMPORT,
    W_EXPORT
} word_kind;

/* How one token word is read and written: its kind, its spelling in code and how tightly it binds. */
typedef struct {
    const char *word;
    const char *text;
    word_kind kind;
    int prec;
} word_shape;

/* The text so far, with gap set once it holds an ellipsis, and the place in the tokens, half when inside "}function". */
typedef struct {
    const char *const *words;
    size_t word_count;
    const uint16_t *tokens;
    size_t n;
    size_t pos;
    int half;
    int depth;
    int stopped;
    int gap;
    size_t len;
    char text[TEXT_MAX + sizeof ELLIPSIS];
} shape_writer;

/* Writes the next token, which binds at least as tightly as min or is put in brackets. */
static void operand(shape_writer *w, int min);

/* Returns how word is read and written; a word not in the table is written as it is. */
static word_shape shape_of(const char *word)
{
    static const word_shape shapes[] = {
        {")", ")", W_CLOSER, 20},       {"]", "]", W_CLOSER, 20},         {"}", "}", W_CLOSER, 20},
        {";", ";", W_CLOSER, 20},       {"=", "=", W_ASSIGN, 2},          {"+=", "+=", W_ASSIGN, 2},
        {"-=", "-=", W_ASSIGN, 2},      {"*=", "*=", W_ASSIGN, 2},        {"/=", "/=", W_ASSIGN, 2},
        {"%=", "%=", W_ASSIGN, 2},      {"**=", "**=", W_ASSIGN, 2},      {"<<=", "<<=", W_ASSIGN, 2},
        {">>=", ">>=", W_ASSIGN, 2},    {">>>=", ">>>=", W_ASSIGN, 2},    {"&=", "&=", W_ASSIGN, 2},
        {"|=", "|=", W_ASSIGN, 2},      {"^=", "^=", W_ASSIGN, 2},        {"&&=", "&&=", W_ASSIGN, 2},
        {"||=", "||=", W_ASSIGN, 2},    {"\?\?=", "\?\?=", W_ASSIGN, 2},  {"?:", "?", W_CONDITIONAL, 3},
        {"??", "??", W_BINARY, 4},      {"||", "||", W_BINARY, 5},        {"&&", "&&", W_BINARY, 6},
        {"|", "|", W_BINARY, 7},        {"^", "^", W_BINARY, 8},          {"&", "&", W_BINARY, 9},
        {"==", "==", W_BINARY, 10},     {"!=", "!=", W_BINARY, 10},       {"<", "<", W_BINARY, 11},
        {"<=", "<=", W_BINARY, 11},     {"in", "in", W_BINARY, 11},       {"instanceof", "instanceof", W_BINARY, 11},
        {"<<", "<<", W_BINARY, 12},     {">>", ">>", W_BINARY, 12},       {">>>", ">>>", W_BINARY, 12},
        {"+", "+", W_BINARY, 13},       {"-", "-", W_BINARY, 13},         {"*", "*", W_BINARY, 14},
        {"/", "/", W_BINARY, 14},       {"%", "%", W_BINARY, 14},         {"**", "**", W_BINARY, 15},
        {"!", "!", W_PREFIX, 16},       {"~", "~", W_PREFIX, 16},         {"u-", "-", W_PREFIX, 16},
        {"u+", "+", W_PREFIX, 16},      {"++", "++", W_PREFIX, 16},       {"--", "--", W_PREFIX, 16},
        {"typeof", "typeof ", W_PREFIX, 16},                              {"void", "void ", W_PREFIX, 16},
        {"delete", "delete ", W_PREFIX, 16},                              {"await", "await ", W_PREFIX, 16},
        {"...", "...", W_PREFIX, 2},    {"yield", "yield ", W_PREFIX, 2}, {"yield*", "yield* ", W_PREFIX, 2},
        {"yield;", "yield", W_PLAIN, 2},                                  {"p++", "++", W_POSTFIX, 17},
        {"p--", "--", W_POSTFIX, 17},   {".", ".", W_MEMBER, 19},         {"?.", "?.", W_MEMBER, 19},
        {"[.", "[", W_INDEX, 19},       {"?[", "?.[", W_INDEX, 19},       {"(", "(", W_CALL, 18},
        {"?(", "?.(", W_CALL, 18},      {"new(", "new ", W_NEW, 19},      {"`", "`", W_TAG, 19},
        {",(", "(", W_SEQUENCE, 20},    {"[", "[", W_ARRAY, 20},          {"o(", "{", W_OBJECT, 20},
        {"T", "`", W_TEMPLATE, 20},     {"#", "#I", W_PRIVATE, 20},       {"{", "{", W_BLOCK, 20},
        {"function", "function", W_FUNCTION, 20},                         {"class", "class", W_CLASS, 20},
        {":", ":", W_PROPERTY, 20},     {"get:", "get ", W_ACCESSOR, 20}, {"set:", "set ", W_ACCESSOR, 20},
        {"method", "", W_METHOD, 20},   {"field", "", W_FIELD, 20},       {"field=", " = ", W_FIELD, 20},
        {"static", "static ", W_STATIC, 20},                              {"if", "if (", W_IF, 20},
        {"else", "else ", W_ELSE, 20},  {"for", "for (", W_FOR, 20},      {"forin", " in ", W_FOREACH, 20},
        {"forof", " of ", W_FOREACH, 20},                                 {"forawait", " of ", W_FOREACH, 20},
        {"do", "do ", W_DO, 20},        {"while", "while (", W_HEAD, 20}, {"with", "with (", W_HEAD, 20},
        {"switch", "switch (", W_SWITCH, 20},                             {"case", "case ", W_CASE, 20},
        {"default", "default:", W_DEFAULT, 20},                           {"try", "try ", W_TRY, 20},
        {"catch", "catch ", W_CATCH, 20},                                 {"finally", "finally ", W_FINALLY, 20},
        {"return", "return ", W_KEYWORD, 20},                             {"throw", "throw ", W_KEYWORD, 20},
        {"var", "var ", W_KEYWORD, 20}, {"break:", "break ", W_KEYWORD, 20},
        {"continue:", "continue ", W_KEYWORD, 20},                        {"async:", "async ", W_KEYWORD, 20},
        {"label", "", W_LABEL, 20},     {"import", "import", W_IMPORT, 20},
        {"export", "export", W_EXPORT, 20},
    };
    for (size_t i = 0; i < sizeof shapes / sizeof shapes[0]; i++)
        if (strcmp(shapes[i].word, word) == 0)
            return shapes[i];
    return (word_shape){word, word, W_PLAIN, 20};
}

/* Returns 1 when the text ends with an ellipsis, otherwise 0. */
static int ends_open(const shape_writer *w)
{
    size_t len = sizeof ELLIPSIS - 1;
    return w->len >= len && memcmp(w->text + w->len - len, ELLIPSIS, len) == 0;
}

/* Closes the text with an ellipsis for everything not written; nothing is added after it. */
static void stop(shape_writer *w)
{
    if (!w->stopped && !ends_open(w)) {
        memcpy(w->text + w->len, ELLIPSIS, sizeof ELLIPSIS - 1);
        w->len += sizeof ELLIPSIS - 1;
    }
    w->gap = 1;
    w->stopped = 1;
}

/* Appends the ASCII text s; a text that would pass TEXT_MAX bytes is cut there and closed. */
static void put(shape_writer *w, const char *s)
{
    if (w->stopped)
        return;
    size_t len = strlen(s);
    size_t room = TEXT_MAX - w->len;
    memcpy(w->text + w->len, s, len < room ? len : room);
    w->len += len < room ? len : room;
    if (len > room)
        stop(w);
}

/* Writes an ellipsis in place of a part that is not in the tokens, never two in a row. */
static void missing(shape_writer *w)
{
    if (w->stopped || ends_open(w))
        return;
    if (w->len + sizeof ELLIPSIS - 1 > TEXT_MAX) {
        stop(w);
        return;
    }
    memcpy(w->text + w->len, ELLIPSIS, sizeof ELLIPSIS - 1);
    w->len += sizeof ELLIPSIS - 1;
    w->gap = 1;
}

/* Writes that more would follow the text, unless it says so already. */
static void more(shape_writer *w)
{
    if (ends_open(w))
        return;
    put(w, w->len ? " " : "");
    missing(w);
}

/* Returns the next token's word without taking it, "" after the last one; "}function" is read as two words. */
static const char *peek(const shape_writer *w)
{
    if (w->pos >= w->n)
        return "";
    if (w->tokens[w->pos] >= w->word_count)
        return "?";
    const char *word = w->words[w->tokens[w->pos]];
    if (strcmp(word, "}function") == 0)
        return w->half ? "function" : "}";
    return word;
}

/* Takes the next token. */
static void advance(shape_writer *w)
{
    if (w->pos >= w->n)
        return;
    if (!w->half && w->tokens[w->pos] < w->word_count && strcmp(w->words[w->tokens[w->pos]], "}function") == 0) {
        w->half = 1;
        return;
    }
    w->half = 0;
    w->pos++;
}

/* Returns 1 when the next token is word, otherwise 0. */
static int next_is(const shape_writer *w, const char *word)
{
    return strcmp(peek(w), word) == 0;
}

/* Takes the next token and returns 1 when it is word, otherwise returns 0. */
static int take(shape_writer *w, const char *word)
{
    if (!next_is(w, word))
        return 0;
    advance(w);
    return 1;
}

/* Returns 1 when word ends or separates something that began before it, otherwise 0. */
static int is_closer(const char *word)
{
    return shape_of(word).kind == W_CLOSER;
}

/* Returns 1 when the tokens have ended or the text is closed, writing the ellipsis in the first case. */
static int ran_out(shape_writer *w)
{
    if (w->pos < w->n)
        return w->stopped;
    missing(w);
    return 1;
}

/* Writes what stands between two complete parts that follow each other. */
static void separate(shape_writer *w)
{
    const char *next = peek(w);
    char last = w->len ? w->text[w->len - 1] : '\0';
    if (last == '\0' || (is_closer(next) && strcmp(next, "}") != 0))
        return;
    put(w, strchr("};{:", last) != NULL || strcmp(next, "}") == 0 || strcmp(next, "{") == 0 ? " " : "; ");
}

/* Writes the next part where several can stand: a whole tree, or a closer of something not in the tokens. */
static void item(shape_writer *w)
{
    const char *word = peek(w);
    if (is_closer(word)) {
        put(w, word);
        advance(w);
    } else {
        operand(w, 0);
    }
}

/* Writes a name after a dot or before a member's value, where any word is a name. */
static void name(shape_writer *w)
{
    if (ran_out(w))
        return;
    const char *word = peek(w);
    if ((word[0] >= 'a' && word[0] <= 'z' && strchr(word, ':') == NULL && strchr(word, ';') == NULL)
        || (word[0] >= 'A' && word[0] <= 'Z' && word[0] != 'T')) {
        put(w, word);
        advance(w);
    } else {
        operand(w, 19);
    }
}

/* Writes the parts up to the token end as a list with commas, then text; holes of an array stay empty. */
static void comma_list(shape_writer *w, const char *end, const char *text)
{
    for (int first = 1; !ran_out(w) && !take(w, end); first = 0) {
        if (!first && !is_closer(peek(w)))
            put(w, ", ");
        if (!take(w, ","))
            item(w);
    }
    put(w, text);
}

/* Writes the statements or members up to the token end, then " }". */
static void body(shape_writer *w, const char *end)
{
    int empty = 1;
    for (; w->pos < w->n && !w->stopped && !next_is(w, end); empty = 0) {
        if (empty)
            put(w, " ");
        else
            separate(w);
        item(w);
    }
    if (!take(w, end))
        more(w);
    put(w, " }");
}

/* Writes a block when one comes next, otherwise whatever stands in its place. */
static void block(shape_writer *w)
{
    if (ran_out(w))
        return;
    if (take(w, "{")) {
        put(w, "{");
        body(w, "}");
    } else {
        operand(w, 0);
    }
}

/* Writes a function after its first word, as key(...) when key is the name of a method. */
static void function(shape_writer *w, const char *key)
{
    int is_async = take(w, "async:");
    int is_generator = take(w, "*");
    if (is_async)
        put(w, "async ");
    if (key != NULL) {
        put(w, is_generator ? "*" : "");
        put(w, key);
    } else {
        put(w, is_generator ? "function*" : "function");
        if (w->pos < w->n && !next_is(w, "(") && !is_closer(peek(w))) {
            put(w, " ");
            name(w);
        }
    }
    if (w->pos >= w->n) {
        more(w);
        return;
    }
    if (take(w, "(")) {
        put(w, "(");
        comma_list(w, ")", ")");
        put(w, " ");
        block(w);
    }
}

/* Writes the name and value of a method, getter or setter, the short way when the value is a function. */
static void method(shape_writer *w)
{
    if (ran_out(w))
        return;
    shape_writer after = *w;
    const char *key = peek(w);
    advance(&after);
    if (shape_of(key).kind != W_ARRAY && !is_closer(key) && take(&after, "function")) {
        w->pos = after.pos;
        w->half = after.half;
        function(w, strcmp(key, "#") == 0 ? "#I" : key);
        return;
    }
    name(w);
    if (ran_out(w))
        return;
    if (take(w, "function"))
        function(w, "");
    else
        operand(w, 2);
}

/* Writes a class after its first word. */
static void class_body(shape_writer *w)
{
    put(w, "class");
    if (w->pos < w->n && !next_is(w, "(") && !next_is(w, "extends") && !is_closer(peek(w))) {
        put(w, " ");
        name(w);
    }
    if (take(w, "extends")) {
        put(w, " extends ");
        operand(w, 18);
    }
    if (w->pos >= w->n) {
        more(w);
        return;
    }
    if (take(w, "(")) {
        put(w, " {");
        body(w, ")");
    }
}

/* Writes a for loop after its first word. */
static void for_loop(shape_writer *w)
{
    if (!next_is(w, ";"))
        operand(w, 0);
    for (int i = 0; i < 2 && !ran_out(w) && take(w, ";"); i++) {
        put(w, ";");
        if (!next_is(w, ";") && !next_is(w, "{")) {
            put(w, " ");
            operand(w, 0);
        }
    }
    put(w, ")");
    put(w, " ");
    block(w);
}

/* Writes a template literal after its T: text parts and expressions take turns. */
static void template_text(shape_writer *w)
{
    int quasi = 1;
    while (!ran_out(w) && !take(w, ")")) {
        if (quasi && take(w, "S")) {
            put(w, "S");
            quasi = 0;
        } else if (is_closer(peek(w))) {
            item(w);
        } else {
            put(w, "${");
            operand(w, 0);
            put(w, "}");
            quasi = 1;
        }
    }
    put(w, "`");
}

/* Writes the names in the brackets of an import or export, or the attributes of one. */
static void specifiers(shape_writer *w, const char *between)
{
    put(w, "{");
    for (int first = 1; !ran_out(w) && !take(w, ")"); first = 0) {
        if (!first)
            put(w, ", ");
        if (take(w, ":")) {
            name(w);
            put(w, between);
            name(w);
        } else if (take(w, "default")) {
            put(w, "default as ");
            name(w);
        } else if (take(w, "*")) {
            put(w, "* as ");
            name(w);
        } else {
            item(w);
        }
    }
    put(w, "}");
}

/* Writes the attributes of an import or export when "with (" comes next. */
static void attributes(shape_writer *w)
{
    shape_writer after = *w;
    if (take(&after, "with") && take(&after, "(")) {
        w->pos = after.pos;
        w->half = after.half;
        put(w, " with ");
        specifiers(w, ": ");
    }
}

/* Writes an import after its first word. */
static void import_line(shape_writer *w)
{
    put(w, "import ");
    if (take(w, "(")) {
        specifiers(w, " as ");
        put(w, " from ");
    }
    operand(w, 2);
    attributes(w);
}

/* Writes an export after its first word. */
static void export_line(shape_writer *w)
{
    put(w, "export ");
    if (take(w, "default")) {
        put(w, "default ");
        operand(w, 2);
    } else if (take(w, "*")) {
        put(w, "*");
        if (w->pos < w->n && !next_is(w, "S")) {
            put(w, " as ");
            name(w);
        }
        put(w, " from ");
        operand(w, 2);
        attributes(w);
    } else if (take(w, "(")) {
        specifiers(w, " as ");
        if (next_is(w, "S")) {
            put(w, " from ");
            operand(w, 2);
            attributes(w);
        }
    } else {
        operand(w, 0);
    }
}

/* Writes an operand of the binary operator parent, with the brackets "??" needs next to "||" and "&&". */
static void side(shape_writer *w, const word_shape *parent, int min)
{
    int prec = shape_of(peek(w)).prec;
    if (parent->prec == 4 && (prec == 5 || prec == 6))
        min = 7;
    operand(w, min);
}

/* Writes the tree or clause that starts with the next token, which is there and is not a closer. */
static void node(shape_writer *w)
{
    word_shape s = shape_of(peek(w));
    advance(w);
    switch (s.kind) {
    case W_BINARY:
        side(w, &s, s.prec == 15 ? 17 : s.prec);
        put(w, " ");
        put(w, s.text);
        put(w, " ");
        side(w, &s, s.prec == 15 ? s.prec : s.prec + 1);
        break;
    case W_ASSIGN:
        operand(w, 18);
        put(w, " ");
        put(w, s.text);
        put(w, " ");
        operand(w, 2);
        break;
    case W_PREFIX: {
        const char *next = peek(w);
        int sign = strchr("+-", s.text[0]) != NULL
                   && (strcmp(next, "u-") == 0 || strcmp(next, "u+") == 0 || strcmp(next, "--") == 0
                       || strcmp(next, "++") == 0);
        put(w, s.text);
        operand(w, sign ? 21 : s.prec);
        break;
    }
    case W_POSTFIX:
        operand(w, 18);
        put(w, s.text);
        break;
    case W_CONDITIONAL:
        operand(w, 4);
        put(w, " ? ");
        operand(w, 2);
        put(w, " : ");
        operand(w, 2);
        break;
    case W_MEMBER:
        operand(w, 18);
        put(w, s.text);
        name(w);
        break;
    case W_INDEX:
        operand(w, 18);
        put(w, s.text);
        operand(w, 0);
        put(w, "]");
        break;
    case W_CALL:
    case W_NEW: {
        int wrap = next_is(w, "function") || next_is(w, "class");
        if (s.kind == W_NEW)
            put(w, s.text);
        put(w, wrap ? "(" : "");
        if (take(w, "import"))
            put(w, "import");
        else
            operand(w, s.kind == W_NEW ? 19 : 18);
        put(w, wrap ? ")" : "");
        put(w, s.kind == W_NEW ? "(" : s.text);
        comma_list(w, ")", ")");
        break;
    }
    case W_TAG:
        operand(w, 18);
        if (take(w, "S"))
            put(w, "`S`");
        else
            operand(w, 0);
        break;
    case W_SEQUENCE:
        put(w, s.text);
        comma_list(w, ")", ")");
        break;
    case W_ARRAY:
        put(w, s.text);
        comma_list(w, "]", "]");
        break;
    case W_OBJECT:
        put(w, s.text);
        comma_list(w, ")", "}");
        break;
    case W_TEMPLATE:
        put(w, s.text);
        template_text(w);
        break;
    case W_BLOCK:
        put(w, s.text);
        body(w, "}");
        break;
    case W_FUNCTION:
        function(w, NULL);
        break;
    case W_CLASS:
        class_body(w);
        break;
    case W_PROPERTY:
        name(w);
        put(w, ": ");
        operand(w, 2);
        break;
    case W_ACCESSOR:
        put(w, s.text);
        method(w);
        break;
    case W_METHOD:
        method(w);
        break;
    case W_FIELD:
        name(w);
        if (s.text[0] != '\0') {
            put(w, s.text);
            operand(w, 2);
        }
        break;
    case W_STATIC:
        put(w, s.text);
        operand(w, 0);
        break;
    case W_IF:
        put(w, s.text);
        operand(w, 0);
        put(w, ") ");
        block(w);
        if (take(w, "else")) {
            put(w, " else ");
            block(w);
        }
        break;
    case W_ELSE:
    case W_FINALLY:
    case W_TRY:
        put(w, s.text);
        block(w);
        if (s.kind == W_TRY && w->pos >= w->n)
            more(w);
        break;
    case W_CATCH:
        put(w, s.text);
        if (!ran_out(w) && !next_is(w, "{")) {
            put(w, "(");
            operand(w, 0);
            put(w, ") ");
        }
        block(w);
        break;
    case W_FOR:
        put(w, s.text);
        for_loop(w);
        break;
    case W_FOREACH:
        put(w, strcmp(s.word, "forawait") == 0 ? "for await (" : "for (");
        operand(w, 0);
        put(w, s.text);
        operand(w, 0);
        put(w, ") ");
        block(w);
        break;
    case W_DO:
        put(w, s.text);
        block(w);
        if (w->pos >= w->n) {
            more(w);
        } else if (take(w, "while")) {
            put(w, " while (");
            operand(w, 0);
            put(w, ")");
        }
        break;
    case W_HEAD:
        put(w, s.text);
        operand(w, 0);
        put(w, ")");
        if (next_is(w, "{")) {
            put(w, " ");
            block(w);
        }
        break;
    case W_SWITCH:
        put(w, s.text);
        operand(w, 0);
        put(w, ")");
        if (w->pos >= w->n) {
            more(w);
        } else if (take(w, "(")) {
            put(w, " {");
            body(w, ")");
        }
        break;
    case W_CASE:
    case W_DEFAULT:
        put(w, s.text);
        if (s.kind == W_CASE) {
            operand(w, 0);
            put(w, ":");
        }
        while (!w->stopped && w->pos < w->n && !next_is(w, "case") && !next_is(w, "default") && !next_is(w, ")")
               && !next_is(w, "}")) {
            separate(w);
            item(w);
        }
        break;
    case W_KEYWORD:
        put(w, s.text);
        operand(w, 0);
        break;
    case W_LABEL:
        name(w);
        put(w, ": ");
        operand(w, 0);
        break;
    case W_IMPORT:
        import_line(w);
        break;
    case W_EXPORT:
        export_line(w);
        break;
    case W_PLAIN:
    case W_PRIVATE:
    case W_CLOSER:
        put(w, s.text);
        break;
    }
}

/*
 * Writes the next token, which binds at least as tightly as min or is put in
 * brackets. A closer is left for the list around, and a tree nested deeper
 * than DEPTH_MAX closes the text, which bounds the recursion.
 */
static void operand(shape_writer *w, int min)
{
    if (ran_out(w) || is_closer(peek(w)))
        return;
    if (w->depth >= DEPTH_MAX) {
        stop(w);
        return;
    }
    int wrap = shape_of(peek(w)).prec < min;
    put(w, wrap ? "(" : "");
    w->depth++;
    node(w);
    w->depth--;
    put(w, wrap ? ")" : "");
}

char *shape_text(const char *const *words, size_t word_count, const uint16_t *tokens, size_t n, int cut)
{
    shape_writer w = {.words = words, .word_count = word_count, .tokens = tokens, .n = n};
    while (!w.stopped && w.pos < w.n) {
        separate(&w);
        item(&w);
    }
    if (cut && !w.gap)
        more(&w);
    char *text = malloc(w.len + 1);
    if (text == NULL)
        return NULL;
    memcpy(text, w.text, w.len);
    text[w.len] = '\0';
    return text;
}
