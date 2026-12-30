#include "manifest.h"

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* A growable byte buffer. */
typedef struct {
    unsigned char *data;
    size_t len;
    size_t cap;
} byte_buf;

/* What manifest_strings() looks for, what it found of it so far, and room for the key at hand and for open brackets. */
typedef struct {
    const char *section;
    const char *const *names;
    size_t count;
    byte_buf value[MANIFEST_MAX_NAMES];
    int set[MANIFEST_MAX_NAMES];
    byte_buf key;
    byte_buf open;
} member_search;

/* Read position in the JSON text, and whether memory ran out. */
typedef struct {
    const unsigned char *p;
    const unsigned char *end;
    int oom;
} cursor;

/* Appends len bytes to b. Returns 0 on success, -1 if memory runs out. */
static int append(byte_buf *b, const void *data, size_t len)
{
    if (len > b->cap - b->len) {
        size_t cap = b->cap ? b->cap : 64;
        while (cap - b->len < len) {
            if (cap > SIZE_MAX / 2)
                return -1;
            cap *= 2;
        }
        unsigned char *bigger = realloc(b->data, cap);
        if (bigger == NULL)
            return -1;
        b->data = bigger;
        b->cap = cap;
    }
    memcpy(b->data + b->len, data, len);
    b->len += len;
    return 0;
}

/* Appends code point cp as UTF-8, surrogates included. Returns 0 or -1 on no memory. */
static int append_utf8(byte_buf *b, uint32_t cp)
{
    unsigned char u[4];
    size_t n;
    if (cp < 0x80) {
        u[0] = (unsigned char)cp;
        n = 1;
    } else if (cp < 0x800) {
        u[0] = (unsigned char)(0xC0 | (cp >> 6));
        u[1] = (unsigned char)(0x80 | (cp & 0x3F));
        n = 2;
    } else if (cp < 0x10000) {
        u[0] = (unsigned char)(0xE0 | (cp >> 12));
        u[1] = (unsigned char)(0x80 | ((cp >> 6) & 0x3F));
        u[2] = (unsigned char)(0x80 | (cp & 0x3F));
        n = 3;
    } else {
        u[0] = (unsigned char)(0xF0 | (cp >> 18));
        u[1] = (unsigned char)(0x80 | ((cp >> 12) & 0x3F));
        u[2] = (unsigned char)(0x80 | ((cp >> 6) & 0x3F));
        u[3] = (unsigned char)(0x80 | (cp & 0x3F));
        n = 4;
    }
    return append(b, u, n);
}

/* Moves c past JSON whitespace. */
static void skip_ws(cursor *c)
{
    while (c->p < c->end && (*c->p == ' ' || *c->p == '\t' || *c->p == '\n' || *c->p == '\r'))
        c->p++;
}

/*
 * Reads the 4 hex digits of a \u escape at c into *out.
 * Returns 0 on success, -1 if they are not 4 hex digits.
 */
static int read_hex4(cursor *c, uint32_t *out)
{
    if (c->end - c->p < 4)
        return -1;
    uint32_t v = 0;
    for (int i = 0; i < 4; i++) {
        unsigned char h = c->p[i];
        uint32_t d;
        if (h >= '0' && h <= '9')
            d = h - '0';
        else if (h >= 'a' && h <= 'f')
            d = h - 'a' + 10;
        else if (h >= 'A' && h <= 'F')
            d = h - 'A' + 10;
        else
            return -1;
        v = v * 16 + d;
    }
    c->p += 4;
    *out = v;
    return 0;
}

/*
 * Parses the JSON string at c and, when out is not NULL, appends its
 * decoded bytes to out. A high surrogate escape followed by a low one is
 * joined into one code point. Returns 0 on success, -1 if the string is
 * not valid JSON or memory runs out (then c->oom is set).
 */
static int parse_string(cursor *c, byte_buf *out)
{
    if (c->p >= c->end || *c->p != '"')
        return -1;
    c->p++;
    for (;;) {
        const unsigned char *run = c->p;
        while (c->p < c->end && *c->p != '"' && *c->p != '\\' && *c->p >= 0x20)
            c->p++;
        if (out != NULL && c->p > run && append(out, run, (size_t)(c->p - run)) != 0) {
            c->oom = 1;
            return -1;
        }
        if (c->p >= c->end || *c->p < 0x20)
            return -1;
        if (*c->p == '"') {
            c->p++;
            return 0;
        }
        c->p++;
        if (c->p >= c->end)
            return -1;
        unsigned char e = *c->p++;
        uint32_t cp;
        switch (e) {
        case '"': cp = '"'; break;
        case '\\': cp = '\\'; break;
        case '/': cp = '/'; break;
        case 'b': cp = '\b'; break;
        case 'f': cp = '\f'; break;
        case 'n': cp = '\n'; break;
        case 'r': cp = '\r'; break;
        case 't': cp = '\t'; break;
        case 'u':
            if (read_hex4(c, &cp) != 0)
                return -1;
            if (cp >= 0xD800 && cp < 0xDC00 && c->end - c->p >= 6 && c->p[0] == '\\' && c->p[1] == 'u') {
                cursor look = {c->p + 2, c->end, 0};
                uint32_t low;
                if (read_hex4(&look, &low) == 0 && low >= 0xDC00 && low < 0xE000) {
                    cp = 0x10000 + ((cp - 0xD800) << 10) + (low - 0xDC00);
                    c->p = look.p;
                }
            }
            break;
        default:
            return -1;
        }
        if (out != NULL && append_utf8(out, cp) != 0) {
            c->oom = 1;
            return -1;
        }
    }
}

/* Parses a JSON number at c. Returns 0 on success, -1 if it is not one. */
static int parse_number(cursor *c)
{
    if (c->p < c->end && *c->p == '-')
        c->p++;
    if (c->p >= c->end)
        return -1;
    if (*c->p == '0') {
        c->p++;
    } else if (*c->p >= '1' && *c->p <= '9') {
        while (c->p < c->end && *c->p >= '0' && *c->p <= '9')
            c->p++;
    } else {
        return -1;
    }
    if (c->p < c->end && *c->p == '.') {
        c->p++;
        if (c->p >= c->end || *c->p < '0' || *c->p > '9')
            return -1;
        while (c->p < c->end && *c->p >= '0' && *c->p <= '9')
            c->p++;
    }
    if (c->p < c->end && (*c->p == 'e' || *c->p == 'E')) {
        c->p++;
        if (c->p < c->end && (*c->p == '+' || *c->p == '-'))
            c->p++;
        if (c->p >= c->end || *c->p < '0' || *c->p > '9')
            return -1;
        while (c->p < c->end && *c->p >= '0' && *c->p <= '9')
            c->p++;
    }
    return 0;
}

/* Parses the key of an object member at c and the colon behind it, keeping nothing. Returns 0 on success, -1 if invalid. */
static int skip_key(cursor *c)
{
    skip_ws(c);
    if (parse_string(c, NULL) != 0)
        return -1;
    skip_ws(c);
    if (c->p >= c->end || *c->p != ':')
        return -1;
    c->p++;
    return 0;
}

/* Parses the string, number, true, false or null at c, keeping nothing. Returns 0 on success, -1 if it is none. */
static int skip_plain(cursor *c)
{
    if (*c->p == '"')
        return parse_string(c, NULL);
    static const char *const words[] = {"true", "false", "null"};
    for (size_t i = 0; i < sizeof words / sizeof words[0]; i++) {
        size_t n = strlen(words[i]);
        if ((size_t)(c->end - c->p) >= n && memcmp(c->p, words[i], n) == 0) {
            c->p += n;
            return 0;
        }
    }
    return parse_number(c);
}

/*
 * Moves c past every bracket in open that closes behind a value, and past the
 * comma and the key in front of the next value. Returns 0 on success, -1 if
 * invalid.
 */
static int close_brackets(cursor *c, byte_buf *open)
{
    while (open->len > 0) {
        unsigned char close = open->data[open->len - 1];
        skip_ws(c);
        if (c->p >= c->end || (*c->p != close && *c->p != ','))
            return -1;
        if (*c->p++ != close)
            return close == '}' ? skip_key(c) : 0;
        open->len--;
    }
    return 0;
}

/*
 * Parses the JSON value at c, keeping nothing. Like npm it reads any depth of
 * nesting: the closing brackets that are still to come are in open, which is
 * emptied first, and not on the C stack. Returns 0 on success, -1 if invalid or
 * memory runs out (then c->oom is set).
 */
static int skip_value(cursor *c, byte_buf *open)
{
    open->len = 0;
    do {
        skip_ws(c);
        if (c->p >= c->end)
            return -1;
        if (*c->p == '{' || *c->p == '[') {
            unsigned char close = *c->p++ == '{' ? '}' : ']';
            if (append(open, &close, 1) != 0) {
                c->oom = 1;
                return -1;
            }
            skip_ws(c);
            if (c->p >= c->end || *c->p != close) {
                if (close == '}' && skip_key(c) != 0)
                    return -1;
                continue;
            }
        } else if (skip_plain(c) != 0) {
            return -1;
        }
        if (close_brackets(c, open) != 0)
            return -1;
    } while (open->len > 0);
    return 0;
}

/* Returns 1 when the key at hand of s is name, otherwise 0. */
static int has_key(const member_search *s, const char *name)
{
    return s->key.len == strlen(name) && (s->key.len == 0 || memcmp(s->key.data, name, s->key.len) == 0);
}

/* Returns the index of the name that is the key at hand of s, or s->count if it is none of them. */
static size_t name_index(const member_search *s)
{
    size_t i = 0;
    while (i < s->count && !has_key(s, s->names[i]))
        i++;
    return i;
}

/*
 * Parses the object at c member by member. With inside
 * set it is the object to search: string members with one of the names of s
 * are decoded into s->value and s->set says whether the last one was a
 * string. Otherwise it is the top-level object, and each member called
 * s->section clears what was found and, if it is an object, is parsed with
 * inside set. Returns 0 on success, -1 if invalid or out of memory (then
 * c->oom is set).
 */
static int parse_object(cursor *c, int inside, member_search *s)
{
    skip_ws(c);
    if (c->p >= c->end || *c->p != '{')
        return -1;
    c->p++;
    skip_ws(c);
    if (c->p < c->end && *c->p == '}') {
        c->p++;
        return 0;
    }
    for (;;) {
        skip_ws(c);
        s->key.len = 0;
        if (parse_string(c, &s->key) != 0)
            return -1;
        skip_ws(c);
        if (c->p >= c->end || *c->p != ':')
            return -1;
        c->p++;
        skip_ws(c);

        size_t found = inside ? name_index(s) : s->count;
        if (found < s->count) {
            s->set[found] = 0;
            if (c->p < c->end && *c->p == '"') {
                s->value[found].len = 0;
                if (parse_string(c, &s->value[found]) != 0)
                    return -1;
                s->set[found] = 1;
            } else if (skip_value(c, &s->open) != 0) {
                return -1;
            }
        } else if (!inside && has_key(s, s->section)) {
            for (size_t i = 0; i < s->count; i++)
                s->set[i] = 0;
            if (c->p < c->end && *c->p == '{') {
                if (parse_object(c, 1, s) != 0)
                    return -1;
            } else if (skip_value(c, &s->open) != 0) {
                return -1;
            }
        } else if (skip_value(c, &s->open) != 0) {
            return -1;
        }

        skip_ws(c);
        if (c->p >= c->end)
            return -1;
        if (*c->p == '}') {
            c->p++;
            return 0;
        }
        if (*c->p != ',')
            return -1;
        c->p++;
    }
}

int manifest_strings(const unsigned char *json, size_t len, const char *section, const char *const *names,
                     size_t count, unsigned char **out, size_t *out_len, string_ends *ends)
{
    if (out == NULL || out_len == NULL || (json == NULL && len > 0) || count > MANIFEST_MAX_NAMES)
        return -1;
    *out = NULL;
    *out_len = 0;
    ends->count = 0;

    cursor c = {json, json + len, 0};
    if (len >= 3 && json[0] == 0xEF && json[1] == 0xBB && json[2] == 0xBF)
        c.p += 3;
    member_search s = {.section = section, .names = names, .count = count};
    byte_buf text = {0};
    int rc = 0;

    int valid = parse_object(&c, section == NULL, &s) == 0;
    if (c.oom) {
        rc = -1;
        goto done;
    }
    skip_ws(&c);
    if (!valid || c.p != c.end)
        goto done;
    for (size_t i = 0; i < count; i++) {
        if (!s.set[i] || s.value[i].len == 0)
            continue;
        if (append(&text, s.value[i].data, s.value[i].len) != 0 || append(&text, "\n", 1) != 0) {
            rc = -1;
            goto done;
        }
        ends->ends[ends->count++] = text.len;
    }
    *out = text.data;
    *out_len = text.len;
    text.data = NULL;

done:
    free(text.data);
    free(s.key.data);
    free(s.open.data);
    for (size_t i = 0; i < count; i++)
        free(s.value[i].data);
    return rc;
}

/* Returns 1 when the JSON value in p[0..len), which is valid, is something other than "", {}, [], 0, false or null. */
static int has_content(const unsigned char *p, size_t len)
{
    cursor inside = {p + 1, p + len, 0};
    if (*p == '"')
        return len > 2;
    if (*p == '{' || *p == '[') {
        skip_ws(&inside);
        return *inside.p != '}' && *inside.p != ']';
    }
    if (*p == '-' || (*p >= '0' && *p <= '9')) {
        for (size_t i = 0; i < len && p[i] != 'e' && p[i] != 'E'; i++)
            if (p[i] >= '1' && p[i] <= '9')
                return 1;
        return 0;
    }
    return *p == 't';
}

int manifest_filled(const unsigned char *json, size_t len, const char *const *names, size_t count, uint64_t *filled)
{
    *filled = 0;
    if (count > 64)
        return -1;
    cursor c = {json, json + len, 0};
    if (len >= 3 && json[0] == 0xEF && json[1] == 0xBB && json[2] == 0xBF)
        c.p += 3;
    member_search s = {.names = names, .count = count};
    uint64_t found = 0;
    skip_ws(&c);
    int is_open = c.p < c.end && *c.p == '{';
    c.p += is_open;
    skip_ws(&c);
    int is_valid = is_open && c.p < c.end && *c.p == '}';
    int more = is_open && !is_valid;
    while (more) {
        s.key.len = 0;
        skip_ws(&c);
        if (parse_string(&c, &s.key) != 0)
            break;
        skip_ws(&c);
        if (c.p >= c.end || *c.p++ != ':')
            break;
        skip_ws(&c);
        const unsigned char *value = c.p;
        if (skip_value(&c, &s.open) != 0)
            break;
        size_t i = name_index(&s);
        if (i < count)
            found = (found & ~(UINT64_C(1) << i)) | (uint64_t)has_content(value, (size_t)(c.p - value)) << i;
        skip_ws(&c);
        is_valid = c.p < c.end && *c.p == '}';
        more = c.p < c.end && *c.p == ',';
        c.p += more;
    }
    free(s.key.data);
    free(s.open.data);
    if (is_valid) {
        c.p++;
        skip_ws(&c);
    }
    if (c.oom)
        return -1;
    if (!is_valid || c.p != c.end)
        return 1;
    *filled = found;
    return 0;
}

int install_scripts(const unsigned char *json, size_t len, unsigned char **out, size_t *out_len, string_ends *ends)
{
    static const char *const hooks[] = {"preinstall", "install", "postinstall"};
    return manifest_strings(json, len, "scripts", hooks, sizeof hooks / sizeof hooks[0], out, out_len, ends);
}
