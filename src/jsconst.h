#ifndef PACKGUARD_JSCONST_H
#define PACKGUARD_JSCONST_H

#include "outbuf.h"

#include <stddef.h>
#include <stdint.h>

typedef enum {
    CONST_NONE,
    CONST_NUMBER,
    CONST_TEXT,
    CONST_JOIN,
    CONST_LIST,
    CONST_CHARS
} const_kind;

/* One constant: a number, a text or list (start a and length in the pool), a join of texts a and b, or the characters of a. */
typedef struct {
    double number;
    size_t length;
    uint32_t a;
    uint32_t b;
    uint8_t kind;
    uint8_t reversed;
} js_const;

/*
 * The constants of one file. A constant is named by its index, where 0
 * means "none". Texts are UTF-16 code units, as JavaScript sees them. full
 * is set when more than limit units or items were asked for, failed when
 * memory runs out; either way the call that hit it returns 0.
 */
typedef struct {
    js_const *items;
    uint32_t count;
    uint32_t cap;
    uint16_t *units;
    size_t unit_count;
    size_t unit_cap;
    uint32_t *list;
    size_t list_count;
    size_t list_cap;
    uint32_t *stack;
    size_t stack_cap;
    size_t limit;
    int full;
    int failed;
} const_pool;

/* Makes pool empty with room for limit code units. Returns 0 on success, -1 if memory runs out. */
int const_pool_init(const_pool *pool, size_t limit);

/* Frees everything in pool and resets it to empty. */
void const_pool_free(const_pool *pool);

/* Adds the number x and returns it. */
uint32_t const_number(const_pool *pool, double x);

/* Adds a text of len code units, which must not point into the pool, and returns it. */
uint32_t const_units(const_pool *pool, const uint16_t *units, size_t len);

/*
 * Adds the text that len bytes of JavaScript between the quotes of a string
 * stand for, or with template set those of a template without expressions.
 * Returns 0 when the bytes are no valid UTF-8 or hold a broken escape.
 */
uint32_t const_literal(const_pool *pool, const unsigned char *s, size_t len, int template);

/*
 * Adds the text a followed by b, either of which may be a number, and
 * returns it, or 0 when one of them is neither text nor a number that
 * const_as_text() can write. The text is put together only when
 * const_text() asks for it, so a long chain of joins takes linear time.
 */
uint32_t const_join(const_pool *pool, uint32_t a, uint32_t b);

/* Adds a list of count constants and returns it. */
uint32_t const_list(const_pool *pool, const uint32_t *items, size_t count);

/* Adds the list of the single characters of text a, back to front when reversed is set, and returns it. */
uint32_t const_chars(const_pool *pool, uint32_t a, int reversed);

/* Returns 1 when constant x is a text, joined or not, otherwise 0. */
int const_is_text(const const_pool *pool, uint32_t x);

/* Returns the text that String(x) gives: x itself when it is one, or the digits of a whole number below 10^15; otherwise 0. */
uint32_t const_as_text(const_pool *pool, uint32_t x);

/*
 * Returns the code units of text x and stores their number in *len, or
 * returns NULL when x is no text or memory runs out. The pointer is good
 * until the next constant is added.
 */
const uint16_t *const_text(const_pool *pool, uint32_t x, size_t *len);

/* Returns 1 when constant x is the text s of plain ASCII, otherwise 0. */
int const_equals(const_pool *pool, uint32_t x, const char *s);

/* Stores what Number(x) gives for a number or a text in *value and returns 1, or returns 0 when that is no number. */
int const_to_number(const_pool *pool, uint32_t x, double *value);

/* Stores the value of the number literal of len bytes at s in *value and returns 1, or returns 0 for a BigInt or a very long one. */
int js_number_value(const unsigned char *s, size_t len, double *value);

/* Returns what parseInt() gives for len code units, NaN when they do not start with a number. */
double js_parse_int(const uint16_t *units, size_t len);

/*
 * Adds the text that base64 text x stands for, its bytes read as UTF-8.
 * lower_first tells whether the alphabet starts with a-z, as in
 * javascript-obfuscator, or with A-Z. Characters outside the alphabet are
 * skipped. Returns 0 when the bytes are no valid UTF-8.
 */
uint32_t const_base64(const_pool *pool, uint32_t x, int lower_first);

/* Fills stream with the first count bytes that RC4 gives for the key text, whose units count as numbers. Returns 0 for no key. */
int rc4_stream(const_pool *pool, uint32_t key, unsigned char *stream, size_t count);

/* Adds text x, each unit combined by XOR with the RC4 stream of the key text, and returns it, or 0 without a key. */
uint32_t const_rc4(const_pool *pool, uint32_t x, uint32_t key);

/*
 * Appends text x to out as a JavaScript string literal in quotes of the
 * given kind, or of the other kind when only the given one occurs in the
 * text. What can be printed is written as it is, in UTF-8.
 */
void const_print(const_pool *pool, uint32_t x, char quote, out_buffer *out);

/* Appends text x to out as UTF-8, with U+FFFD for half a surrogate pair. */
void const_write_utf8(const_pool *pool, uint32_t x, out_buffer *out);

#endif
