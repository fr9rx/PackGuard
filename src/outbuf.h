#ifndef PACKGUARD_OUTBUF_H
#define PACKGUARD_OUTBUF_H

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/* A growable byte buffer for a token stream; failed is set once memory runs out. */
typedef struct {
    unsigned char *data;
    size_t len;
    size_t cap;
    int failed;
} out_buffer;

/* Ensures that extra more bytes fit in b, growing it when needed. */
static inline int reserve(out_buffer *b, size_t extra)
{
    if (b->failed)
        return -1;
    if (extra > SIZE_MAX - b->len) {
        b->failed = 1;
        return -1;
    }
    size_t need = b->len + extra;
    if (need <= b->cap)
        return 0;
    size_t cap = b->cap ? b->cap : 256;
    while (cap < need) {
        if (cap > SIZE_MAX / 2) {
            b->failed = 1;
            return -1;
        }
        cap *= 2;
    }
    unsigned char *bigger = realloc(b->data, cap);
    if (bigger == NULL) {
        b->failed = 1;
        return -1;
    }
    b->data = bigger;
    b->cap = cap;
    return 0;
}

/* Appends one byte to b. */
static inline void push_byte(out_buffer *b, unsigned char c)
{
    if (reserve(b, 1) != 0)
        return;
    b->data[b->len++] = c;
}

/* Appends n bytes of s to b. */
static inline void push_text(out_buffer *b, const unsigned char *s, size_t n)
{
    if (n == 0 || reserve(b, n) != 0)
        return;
    memcpy(b->data + b->len, s, n);
    b->len += n;
}

/* Appends one token and a separator space to b. */
static inline void push_token(out_buffer *b, const unsigned char *s, size_t n)
{
    push_text(b, s, n);
    push_byte(b, ' ');
}

/*
 * Hands the bytes of b to the caller, who frees them, and stores how many
 * there are in *len; an empty buffer gives an allocation too. Returns NULL,
 * with everything freed, when memory ran out here or earlier.
 */
static inline unsigned char *take_bytes(out_buffer *b, size_t *len)
{
    if (!b->failed && b->data == NULL)
        b->data = malloc(1);
    if (b->failed || b->data == NULL) {
        free(b->data);
        *b = (out_buffer){0};
        return NULL;
    }
    unsigned char *data = b->data;
    *len = b->len;
    *b = (out_buffer){0};
    return data;
}

#endif
