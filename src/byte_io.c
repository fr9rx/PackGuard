#include "byte_io.h"

#include "message.h"

#include <errno.h>
#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Returns the 64-bit FNV-1a hash of len bytes of data. */
static uint64_t checksum_of(const unsigned char *data, size_t len)
{
    uint64_t h = UINT64_C(0xcbf29ce484222325);
    for (size_t i = 0; i < len; i++)
        h = (h ^ data[i]) * UINT64_C(0x100000001b3);
    return h;
}

int is_model_word(const unsigned char *s, size_t n)
{
    if (n == 0 || n > MODEL_WORD_MOST)
        return 0;
    for (size_t i = 0; i < n; i++)
        if (s[i] <= ' ' || s[i] > '~')
            return 0;
    return 1;
}

void put_bytes(byte_writer *w, const void *s, size_t n)
{
    if (w->failed || n == 0)
        return;
    if (n > w->cap - w->len) {
        size_t cap = w->cap ? w->cap : 4096;
        while (cap - w->len < n)
            cap *= 2;
        unsigned char *more = realloc(w->data, cap);
        if (more == NULL) {
            w->failed = 1;
            return;
        }
        w->data = more;
        w->cap = cap;
    }
    memcpy(w->data + w->len, s, n);
    w->len += n;
}

void put_fixed(byte_writer *w, uint64_t x, size_t n)
{
    unsigned char bytes[8];
    for (size_t i = 0; i < n; i++)
        bytes[i] = (unsigned char)(x >> (8 * i));
    put_bytes(w, bytes, n);
}

void put_number(byte_writer *w, uint64_t x)
{
    unsigned char bytes[10];
    size_t n = 0;
    for (; x >= 0x80; x >>= 7)
        bytes[n++] = (unsigned char)(x | 0x80);
    bytes[n++] = (unsigned char)x;
    put_bytes(w, bytes, n);
}

void put_double(byte_writer *w, double x)
{
    uint64_t bits;
    memcpy(&bits, &x, sizeof bits);
    put_fixed(w, bits, 8);
}

void put_text(byte_writer *w, const char *s)
{
    size_t n = strlen(s);
    put_fixed(w, n, 4);
    put_bytes(w, s, n);
}

void put_words(byte_writer *w, const char *const *words, size_t count)
{
    for (size_t i = 0; i < count; i++) {
        size_t n = strlen(words[i]);
        w->failed |= !is_model_word((const unsigned char *)words[i], n);
        put_fixed(w, n, 1);
        put_bytes(w, words[i], n);
    }
}

void put_view(byte_writer *w, const view_options *view)
{
    put_fixed(w, (uint64_t)view->normalise, 1);
    put_fixed(w, (uint64_t)view->decode, 1);
    put_fixed(w, (uint64_t)view->collapse, 1);
    put_fixed(w, (uint64_t)view->clean, 1);
    put_fixed(w, (uint64_t)view->fixed_names, 1);
}

const unsigned char *take_bytes(byte_reader *r, size_t n)
{
    if (r->failed || n > r->len - r->at) {
        r->failed = 1;
        return NULL;
    }
    r->at += n;
    return r->data + r->at - n;
}

uint64_t take_fixed(byte_reader *r, size_t n)
{
    const unsigned char *s = take_bytes(r, n);
    uint64_t x = 0;
    for (size_t i = 0; s != NULL && i < n; i++)
        x |= (uint64_t)s[i] << (8 * i);
    return x;
}

uint64_t take_up_to(byte_reader *r, size_t n, uint64_t most)
{
    uint64_t x = take_fixed(r, n);
    r->failed |= x > most;
    return r->failed ? 0 : x;
}

uint64_t take_number(byte_reader *r)
{
    uint64_t x = 0;
    for (unsigned shift = 0; shift < 64 && !r->failed && r->at < r->len; shift += 7) {
        uint64_t byte = r->data[r->at++], part = byte & 0x7f;
        if (shift == 63 && part > 1)
            break;
        x |= part << shift;
        if (byte < 0x80)
            return x;
    }
    r->failed = 1;
    return 0;
}

double take_double(byte_reader *r)
{
    uint64_t bits = take_fixed(r, 8);
    double x;
    memcpy(&x, &bits, sizeof x);
    r->failed |= !isfinite(x);
    return r->failed ? 0.0 : x;
}

char *take_text(byte_reader *r)
{
    size_t n = (size_t)take_fixed(r, 4);
    const unsigned char *s = take_bytes(r, n);
    char *text = s != NULL ? malloc(n + 1) : NULL;
    if (text == NULL) {
        r->failed = 1;
        return NULL;
    }
    memcpy(text, s, n);
    text[n] = '\0';
    return text;
}

const char **take_words(byte_reader *r, size_t count)
{
    byte_reader ahead = *r;
    size_t text = 0;
    for (size_t i = 0; i < count && !ahead.failed; i++) {
        size_t n = (size_t)take_fixed(&ahead, 1);
        const unsigned char *s = take_bytes(&ahead, n);
        ahead.failed |= s == NULL || !is_model_word(s, n);
        text += n + 1;
    }
    const char **words = ahead.failed ? NULL : malloc(count * sizeof *words + text + 1);
    r->failed |= words == NULL;
    char *to = words != NULL ? (char *)(words + count) : NULL;
    for (size_t i = 0; i < count && !r->failed; i++) {
        size_t n = (size_t)take_fixed(r, 1);
        memcpy(to, take_bytes(r, n), n);
        to[n] = '\0';
        words[i] = to;
        to += n + 1;
        r->failed |= i > 0 && strcmp(words[i - 1], words[i]) >= 0;
    }
    if (r->failed) {
        free(words);
        return NULL;
    }
    return words;
}

view_options take_view(byte_reader *r)
{
    view_options view = {0};
    view.normalise = (int)take_up_to(r, 1, 2);
    view.decode = (int)take_up_to(r, 1, 2);
    view.collapse = (int)take_up_to(r, 1, 1);
    view.clean = (int)take_up_to(r, 1, CLEAN_BOTH);
    view.fixed_names = (int)take_up_to(r, 1, 1);
    return view;
}

void start_model_file(byte_writer *w, const char *magic)
{
    put_bytes(w, magic, MODEL_MAGIC_BYTES);
    put_fixed(w, 0, 8);
    put_fixed(w, 0, 8);
}

int finish_model_file(byte_writer *w, const char *path, uint64_t most, uint64_t *checksum)
{
    if (w->failed || w->len > most) {
        free(w->data);
        *w = (byte_writer){0};
        complain("%s: the model cannot be written: it is too large, holds an odd word, or memory ran out", path);
        return -1;
    }
    uint64_t length = w->len - MODEL_HEADER_BYTES;
    *checksum = checksum_of(w->data + MODEL_HEADER_BYTES, w->len - MODEL_HEADER_BYTES);
    for (size_t i = 0; i < 8; i++) {
        w->data[8 + i] = (unsigned char)(length >> (8 * i));
        w->data[16 + i] = (unsigned char)(*checksum >> (8 * i));
    }
    FILE *f = fopen(path, "wb");
    int ok = f != NULL && fwrite(w->data, 1, w->len, f) == w->len;
    if (f != NULL && fclose(f) != 0)
        ok = 0;
    free(w->data);
    *w = (byte_writer){0};
    if (!ok)
        complain("%s: %s", path, strerror(errno));
    return ok ? 0 : -1;
}

int open_model_file(byte_reader *r, const char *magic, uint64_t *checksum)
{
    const unsigned char *start = take_bytes(r, MODEL_MAGIC_BYTES);
    if (start == NULL || memcmp(start, magic, MODEL_MAGIC_BYTES) != 0)
        return -1;
    uint64_t length = take_fixed(r, 8);
    *checksum = take_fixed(r, 8);
    if (r->failed || length != r->len - r->at || checksum_of(r->data + r->at, r->len - r->at) != *checksum)
        return -1;
    return 0;
}
