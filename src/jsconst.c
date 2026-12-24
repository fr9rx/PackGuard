#include "jsconst.h"

#include "jslex.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NUMBER_BYTES 128u

int const_pool_init(const_pool *pool, size_t limit)
{
    *pool = (const_pool){.cap = 64, .count = 1, .limit = limit};
    pool->items = calloc(pool->cap, sizeof *pool->items);
    return pool->items != NULL ? 0 : -1;
}

void const_pool_free(const_pool *pool)
{
    free(pool->items);
    free(pool->units);
    free(pool->list);
    free(pool->stack);
    *pool = (const_pool){0};
}

/*
 * Makes room for extra more elements of size bytes each in the array *data,
 * which holds count of *cap. Returns 0 on success, -1 with pool->failed set
 * if memory runs out.
 */
static int grow(const_pool *pool, void **data, size_t *cap, size_t count, size_t extra, size_t size)
{
    if (extra <= *cap - count)
        return 0;
    size_t bigger_cap = *cap ? *cap : 256;
    while (bigger_cap - count < extra)
        bigger_cap *= 2;
    void *bigger = realloc(*data, bigger_cap * size);
    if (bigger == NULL) {
        pool->failed = 1;
        return -1;
    }
    *data = bigger;
    *cap = bigger_cap;
    return 0;
}

/* Returns room for len more code units at the end of the pool, or NULL when they do not fit. They count once taken. */
static uint16_t *reserve_units(const_pool *pool, size_t len)
{
    if (pool->full || pool->failed)
        return NULL;
    if (len > pool->limit || pool->unit_count > pool->limit - len) {
        pool->full = 1;
        return NULL;
    }
    void *units = pool->units;
    if (grow(pool, &units, &pool->unit_cap, pool->unit_count, len ? len : 1, sizeof *pool->units) != 0)
        return NULL;
    pool->units = units;
    return pool->units + pool->unit_count;
}

/* Adds item and returns its index. */
static uint32_t add_item(const_pool *pool, js_const item)
{
    if (pool->full || pool->failed)
        return 0;
    if (pool->count == pool->cap) {
        if (pool->count > pool->limit || pool->cap > UINT32_MAX / 2) {
            pool->full = 1;
            return 0;
        }
        js_const *bigger = realloc(pool->items, (size_t)pool->cap * 2 * sizeof *bigger);
        if (bigger == NULL) {
            pool->failed = 1;
            return 0;
        }
        pool->items = bigger;
        pool->cap *= 2;
    }
    pool->items[pool->count] = item;
    return pool->count++;
}

/* Turns the len units just written behind the end of the pool into a text and returns it. */
static uint32_t take_units(const_pool *pool, size_t len)
{
    uint32_t x = add_item(pool, (js_const){.kind = CONST_TEXT, .a = (uint32_t)pool->unit_count, .length = len});
    if (x != 0)
        pool->unit_count += len;
    return x;
}

uint32_t const_number(const_pool *pool, double x)
{
    return add_item(pool, (js_const){.kind = CONST_NUMBER, .number = x});
}

uint32_t const_units(const_pool *pool, const uint16_t *units, size_t len)
{
    uint16_t *room = reserve_units(pool, len);
    if (room == NULL)
        return 0;
    if (len > 0)
        memcpy(room, units, len * sizeof *room);
    return take_units(pool, len);
}

/* Writes code point code as one or two units at out and returns how many. */
static size_t put_code(uint16_t *out, uint32_t code)
{
    if (code < 0x10000) {
        out[0] = (uint16_t)code;
        return 1;
    }
    out[0] = (uint16_t)(0xD800 + ((code - 0x10000) >> 10));
    out[1] = (uint16_t)(0xDC00 + ((code - 0x10000) & 0x3FF));
    return 2;
}

/* Returns 1 for a code point that UTF-8 may not encode as need bytes: too small for them, or half a surrogate pair. */
static int is_bad_utf8(uint32_t code, size_t need)
{
    static const uint32_t least[5] = {0, 0, 0x80, 0x800, 0x10000};
    return code < least[need] || code > 0x10FFFF || (code >= 0xD800 && code < 0xE000);
}

uint32_t const_literal(const_pool *pool, const unsigned char *s, size_t len, int template)
{
    uint16_t *out = reserve_units(pool, len);
    size_t n = 0;
    if (out == NULL)
        return 0;
    for (size_t i = 0; i < len;) {
        uint32_t code;
        if (template && s[i] == '\r') {
            out[n++] = '\n';
            i += i + 1 < len && s[i + 1] == '\n' ? 2 : 1;
            continue;
        }
        size_t used = js_read_char(s + i, len - i, &code);
        int escaped = s[i] == '\\';
        if (escaped && used == 1)
            return 0;
        size_t bytes = escaped ? used - 1 : used;
        if (s[i + used - bytes] >= 0x80 && code != UINT32_MAX && (bytes == 1 || is_bad_utf8(code, bytes)))
            return 0;
        i += used;
        if (code != UINT32_MAX)
            n += put_code(out + n, code);
    }
    return take_units(pool, n);
}

int const_is_text(const const_pool *pool, uint32_t x)
{
    return pool->items[x].kind == CONST_TEXT || pool->items[x].kind == CONST_JOIN;
}

uint32_t const_as_text(const_pool *pool, uint32_t x)
{
    double v = pool->items[x].number;
    char digits[32];
    uint16_t units[32];
    if (const_is_text(pool, x))
        return x;
    if (pool->items[x].kind != CONST_NUMBER || !(fabs(v) < 1e15) || floor(v) != v)
        return 0;
    int len = snprintf(digits, sizeof digits, "%.0f", v == 0.0 ? 0.0 : v);
    for (int i = 0; i < len; i++)
        units[i] = (unsigned char)digits[i];
    return const_units(pool, units, (size_t)len);
}

uint32_t const_join(const_pool *pool, uint32_t a, uint32_t b)
{
    a = const_as_text(pool, a);
    b = const_as_text(pool, b);
    if (a == 0 || b == 0)
        return 0;
    size_t left = pool->items[a].length;
    size_t right = pool->items[b].length;
    if (left == 0)
        return b;
    if (right == 0)
        return a;
    if (left > pool->limit || right > pool->limit - left) {
        pool->full = 1;
        return 0;
    }
    return add_item(pool, (js_const){.kind = CONST_JOIN, .a = a, .b = b, .length = left + right});
}

uint32_t const_list(const_pool *pool, const uint32_t *items, size_t count)
{
    if (pool->full || pool->failed || count > pool->limit || pool->list_count > pool->limit - count) {
        pool->full = 1;
        return 0;
    }
    void *list = pool->list;
    if (grow(pool, &list, &pool->list_cap, pool->list_count, count ? count : 1, sizeof *pool->list) != 0)
        return 0;
    pool->list = list;
    if (count > 0)
        memcpy(pool->list + pool->list_count, items, count * sizeof *items);
    uint32_t x = add_item(pool, (js_const){.kind = CONST_LIST, .a = (uint32_t)pool->list_count, .length = count});
    if (x != 0)
        pool->list_count += count;
    return x;
}

uint32_t const_chars(const_pool *pool, uint32_t a, int reversed)
{
    size_t len;
    if (const_text(pool, a, &len) == NULL)
        return 0;
    return add_item(pool, (js_const){.kind = CONST_CHARS, .a = a, .length = len, .reversed = reversed != 0});
}

/*
 * Writes the text of join x backwards into the len units before end. The
 * parts still to write are kept on the pool's stack, since a join can be as
 * deep as it is long. Returns 0 on success, -1 if memory runs out.
 */
static int write_join(const_pool *pool, uint32_t x, uint16_t *end)
{
    size_t top = 0;
    for (;;) {
        const js_const *c = &pool->items[x];
        if (c->kind == CONST_JOIN) {
            void *stack = pool->stack;
            if (grow(pool, &stack, &pool->stack_cap, top, 1, sizeof *pool->stack) != 0)
                return -1;
            pool->stack = stack;
            pool->stack[top++] = c->a;
            x = c->b;
            continue;
        }
        end -= c->length;
        memcpy(end, pool->units + c->a, c->length * sizeof *end);
        if (top == 0)
            return 0;
        x = pool->stack[--top];
    }
}

const uint16_t *const_text(const_pool *pool, uint32_t x, size_t *len)
{
    js_const *c = &pool->items[x];
    *len = c->length;
    if (c->kind == CONST_TEXT)
        return pool->units + c->a;
    if (c->kind != CONST_JOIN)
        return NULL;
    uint16_t *room = reserve_units(pool, c->length);
    if (room == NULL || write_join(pool, x, room + c->length) != 0)
        return NULL;
    c->kind = CONST_TEXT;
    c->a = (uint32_t)pool->unit_count;
    pool->unit_count += c->length;
    return pool->units + c->a;
}

int const_equals(const_pool *pool, uint32_t x, const char *s)
{
    size_t len;
    if (!const_is_text(pool, x) || pool->items[x].length != strlen(s))
        return 0;
    const uint16_t *units = const_text(pool, x, &len);
    for (size_t i = 0; units != NULL && i < len; i++)
        if (units[i] != (unsigned char)s[i])
            return 0;
    return units != NULL;
}

/* Returns the value of a digit in bases up to 16, or 99 for any other character. */
static unsigned digit_value(unsigned c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    if ((c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))
        return (c | 32) - 'a' + 10;
    return 99;
}

/*
 * Reads len digits of base at s into *value, exactly while it is below 2^53.
 * Returns 0 when there are none, another character is among them or the
 * number is larger.
 */
static int read_digits(const char *s, size_t len, unsigned base, double *value)
{
    double v = 0.0;
    for (size_t i = 0; i < len; i++) {
        unsigned d = digit_value((unsigned char)s[i]);
        if (d >= base)
            return 0;
        v = v * base + d;
    }
    *value = v;
    return len > 0 && v <= 9007199254740992.0;
}

/*
 * Stores the value of the len characters at s, which s[len] ends with a NUL,
 * in *value: decimal, or hexadecimal, octal or binary after 0x, 0o or 0b.
 * Returns 0 when they are anything else.
 */
static int read_number(const char *s, size_t len, double *value)
{
    if (len > 2 && s[0] == '0') {
        char prefix = (char)(s[1] | 32);
        if (prefix == 'x' || prefix == 'o' || prefix == 'b')
            return read_digits(s + 2, len - 2, prefix == 'x' ? 16 : prefix == 'o' ? 8 : 2, value);
    }
    for (size_t i = 0; i < len; i++)
        if (strchr("0123456789.eE+-", s[i]) == NULL)
            return 0;
    char *end;
    *value = strtod(s, &end);
    return len > 0 && end == s + len && isfinite(*value);
}

int js_number_value(const unsigned char *s, size_t len, double *value)
{
    char text[NUMBER_BYTES];
    size_t n = 0;
    if (len >= sizeof text || len == 0 || (s[len - 1] == 'n' && !(len > 1 && (s[1] | 32) == 'x' && s[0] != '0')))
        return 0;
    for (size_t i = 0; i < len; i++)
        if (s[i] != '_')
            text[n++] = (char)s[i];
    text[n] = '\0';
    if (n > 1 && text[0] == '0' && strspn(text, "01234567") == n)
        return read_digits(text, n, 8, value);
    return read_number(text, n, value);
}

/* Returns 1 for a code unit that JavaScript trims from the ends of a text, otherwise 0. */
static int is_wide_space(uint16_t c)
{
    return c == ' ' || (c >= 9 && c <= 13) || c == 0xA0 || c == 0x1680 || (c >= 0x2000 && c <= 0x200A) || c == 0x2028
           || c == 0x2029 || c == 0x202F || c == 0x205F || c == 0x3000 || c == 0xFEFF;
}

int const_to_number(const_pool *pool, uint32_t x, double *value)
{
    char text[NUMBER_BYTES];
    size_t len;
    size_t n = 0;
    if (pool->items[x].kind == CONST_NUMBER) {
        *value = pool->items[x].number;
        return 1;
    }
    const uint16_t *units = const_text(pool, x, &len);
    if (units == NULL)
        return 0;
    while (len > 0 && is_wide_space(units[0])) {
        units++;
        len--;
    }
    while (len > 0 && is_wide_space(units[len - 1]))
        len--;
    if (len >= sizeof text)
        return 0;
    for (; n < len; n++) {
        if (units[n] == 0 || units[n] > 126)
            return 0;
        text[n] = (char)units[n];
    }
    text[n] = '\0';
    return read_number(text, n, value);
}

double js_parse_int(const uint16_t *units, size_t len)
{
    size_t i = 0;
    double v = 0.0;
    unsigned base = 10;
    while (i < len && is_wide_space(units[i]))
        i++;
    int negative = i < len && units[i] == '-';
    if (i < len && (units[i] == '-' || units[i] == '+'))
        i++;
    if (i + 1 < len && units[i] == '0' && (units[i + 1] | 32) == 'x') {
        base = 16;
        i += 2;
    }
    size_t first = i;
    for (; i < len && digit_value(units[i]) < base; i++)
        v = v * base + digit_value(units[i]);
    if (i == first)
        return NAN;
    return negative ? -v : v;
}

/* Returns the value of a base64 character in an alphabet that starts with a-z or with A-Z, or -1 for any other one. */
static int base64_digit(uint16_t c, int lower_first)
{
    if (c >= 'a' && c <= 'z')
        return c - 'a' + (lower_first ? 0 : 26);
    if (c >= 'A' && c <= 'Z')
        return c - 'A' + (lower_first ? 26 : 0);
    if (c >= '0' && c <= '9')
        return c - '0' + 52;
    return c == '+' ? 62 : c == '/' ? 63 : -1;
}

/*
 * Turns len bytes of UTF-8, one in each unit at in, into UTF-16 at out,
 * which may be the same place. Returns the number of units, or SIZE_MAX when
 * the bytes are not valid.
 */
static size_t utf8_to_units(const uint16_t *in, size_t len, uint16_t *out)
{
    size_t n = 0;
    for (size_t i = 0; i < len;) {
        uint32_t c = in[i];
        size_t need = c < 0x80 ? 1 : c < 0xC0 ? 0 : c < 0xE0 ? 2 : c < 0xF0 ? 3 : c < 0xF8 ? 4 : 0;
        if (need == 0 || need > len - i)
            return SIZE_MAX;
        uint32_t code = need == 1 ? c : c & (0x7Fu >> need);
        for (size_t k = 1; k < need; k++) {
            if ((in[i + k] & 0xC0) != 0x80)
                return SIZE_MAX;
            code = code << 6 | (in[i + k] & 0x3Fu);
        }
        if (need > 1 && is_bad_utf8(code, need))
            return SIZE_MAX;
        i += need;
        n += put_code(out + n, code);
    }
    return n;
}

uint32_t const_base64(const_pool *pool, uint32_t x, int lower_first)
{
    size_t len;
    if (const_text(pool, x, &len) == NULL)
        return 0;
    uint16_t *out = reserve_units(pool, len);
    if (out == NULL)
        return 0;
    const uint16_t *in = const_text(pool, x, &len);
    uint32_t bits = 0;
    unsigned held = 0;
    size_t n = 0;
    for (size_t i = 0; i < len; i++) {
        int v = base64_digit(in[i], lower_first);
        if (v < 0)
            continue;
        bits = bits << 6 | (uint32_t)v;
        held += 6;
        if (held >= 8) {
            held -= 8;
            out[n++] = (uint16_t)(bits >> held & 0xFF);
        }
    }
    n = utf8_to_units(out, n, out);
    return n == SIZE_MAX ? 0 : take_units(pool, n);
}

int rc4_stream(const_pool *pool, uint32_t key, unsigned char *stream, size_t count)
{
    unsigned s[256];
    size_t len;
    const uint16_t *k = const_text(pool, key, &len);
    if (k == NULL || len == 0)
        return 0;
    for (unsigned i = 0; i < 256; i++)
        s[i] = i;
    for (unsigned i = 0, j = 0; i < 256; i++) {
        j = (j + s[i] + k[i % len]) % 256;
        unsigned t = s[i];
        s[i] = s[j];
        s[j] = t;
    }
    unsigned a = 0;
    unsigned b = 0;
    for (size_t i = 0; i < count; i++) {
        a = (a + 1) % 256;
        b = (b + s[a]) % 256;
        unsigned t = s[a];
        s[a] = s[b];
        s[b] = t;
        stream[i] = (unsigned char)s[(s[a] + s[b]) % 256];
    }
    return 1;
}

uint32_t const_rc4(const_pool *pool, uint32_t x, uint32_t key)
{
    size_t len;
    if (const_text(pool, x, &len) == NULL)
        return 0;
    unsigned char *stream = malloc(len ? len : 1);
    if (stream == NULL)
        pool->failed = 1;
    uint16_t *out = stream != NULL && rc4_stream(pool, key, stream, len) ? reserve_units(pool, len) : NULL;
    if (out == NULL) {
        free(stream);
        return 0;
    }
    const uint16_t *in = const_text(pool, x, &len);
    for (size_t i = 0; i < len; i++)
        out[i] = (uint16_t)(in[i] ^ stream[i]);
    free(stream);
    return take_units(pool, len);
}

/* Appends code point code to out as UTF-8. */
static void push_code(out_buffer *out, uint32_t code)
{
    if (code < 0x80) {
        push_byte(out, (unsigned char)code);
    } else if (code < 0x800) {
        push_byte(out, (unsigned char)(0xC0 | code >> 6));
        push_byte(out, (unsigned char)(0x80 | (code & 0x3F)));
    } else if (code < 0x10000) {
        push_byte(out, (unsigned char)(0xE0 | code >> 12));
        push_byte(out, (unsigned char)(0x80 | (code >> 6 & 0x3F)));
        push_byte(out, (unsigned char)(0x80 | (code & 0x3F)));
    } else {
        push_byte(out, (unsigned char)(0xF0 | code >> 18));
        push_byte(out, (unsigned char)(0x80 | (code >> 12 & 0x3F)));
        push_byte(out, (unsigned char)(0x80 | (code >> 6 & 0x3F)));
        push_byte(out, (unsigned char)(0x80 | (code & 0x3F)));
    }
}

/* Reads the code point at units[*i], moving *i past it. Half a surrogate pair comes out as it is. */
static uint32_t next_code(const uint16_t *units, size_t len, size_t *i)
{
    uint32_t c = units[(*i)++];
    if (c >= 0xD800 && c < 0xDC00 && *i < len && units[*i] >= 0xDC00 && units[*i] < 0xE000)
        return 0x10000 + ((c - 0xD800) << 10) + (units[(*i)++] - 0xDC00u);
    return c;
}

/* Appends one code point of a string literal to out, escaped where it cannot stand as it is; next is the unit after it. */
static void push_escaped(out_buffer *out, uint32_t code, char quote, uint32_t next)
{
    static const char named[] = "\b\f\n\r\t\v";
    static const char letters[] = "bfnrtv";
    char text[8];
    const char *at = code != 0 && code < 0x20 ? strchr(named, (int)code) : NULL;
    if (at != NULL) {
        push_byte(out, '\\');
        push_byte(out, (unsigned char)letters[at - named]);
    } else if (code == '\\' || code == (unsigned char)quote) {
        push_byte(out, '\\');
        push_byte(out, (unsigned char)code);
    } else if (code == 0 && !(next >= '0' && next <= '9')) {
        push_text(out, (const unsigned char *)"\\0", 2);
    } else if (code < 0x20 || (code >= 0x7F && code < 0xA0)) {
        snprintf(text, sizeof text, "\\x%02x", (unsigned)code);
        push_text(out, (const unsigned char *)text, 4);
    } else if ((code >= 0xD800 && code < 0xE000) || code == 0x2028 || code == 0x2029 || code == 0xFEFF) {
        snprintf(text, sizeof text, "\\u%04x", (unsigned)code);
        push_text(out, (const unsigned char *)text, 6);
    } else {
        push_code(out, code);
    }
}

void const_print(const_pool *pool, uint32_t x, char quote, out_buffer *out)
{
    size_t len;
    const uint16_t *units = const_text(pool, x, &len);
    int has[2] = {0, 0};
    if (units == NULL) {
        out->failed |= pool->failed;
        return;
    }
    for (size_t i = 0; i < len; i++) {
        has[0] |= units[i] == '\'';
        has[1] |= units[i] == '"';
    }
    if (quote == '\'' ? has[0] && !has[1] : has[1] && !has[0])
        quote = quote == '\'' ? '"' : '\'';
    push_byte(out, (unsigned char)quote);
    for (size_t i = 0; i < len;) {
        uint32_t code = next_code(units, len, &i);
        push_escaped(out, code, quote, i < len ? units[i] : 0);
    }
    push_byte(out, (unsigned char)quote);
}

void const_write_utf8(const_pool *pool, uint32_t x, out_buffer *out)
{
    size_t len;
    const uint16_t *units = const_text(pool, x, &len);
    for (size_t i = 0; units != NULL && i < len;) {
        uint32_t code = next_code(units, len, &i);
        push_code(out, code >= 0xD800 && code < 0xE000 ? 0xFFFD : code);
    }
}
