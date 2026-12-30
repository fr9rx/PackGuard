#ifndef PACKGUARD_BYTE_IO_H
#define PACKGUARD_BYTE_IO_H

#include "scanner.h"

#include <stddef.h>
#include <stdint.h>

#define MODEL_MAGIC_BYTES  8u
#define MODEL_HEADER_BYTES 24u
#define MODEL_WORD_MOST    255u

/* Bytes being put together, and whether something went wrong on the way. */
typedef struct {
    unsigned char *data;
    size_t len;
    size_t cap;
    int failed;
} byte_writer;

/* Bytes being taken apart, how far that is, and whether they ended early or held something impossible. */
typedef struct {
    const unsigned char *data;
    size_t len;
    size_t at;
    int failed;
} byte_reader;

/* Returns 1 when the n bytes at s can be a word of a model file: 1 to MODEL_WORD_MOST printable ASCII characters, no space. */
int is_model_word(const unsigned char *s, size_t n);

/* Appends n bytes of s to w. */
void put_bytes(byte_writer *w, const void *s, size_t n);

/* Appends the low n bytes of x to w, lowest first. */
void put_fixed(byte_writer *w, uint64_t x, size_t n);

/* Appends x to w in groups of 7 bits, low ones first, the high bit set on all but the last byte. */
void put_number(byte_writer *w, uint64_t x);

/* Appends the 64 bits of x to w. */
void put_double(byte_writer *w, double x);

/* Appends the text s with its length in front to w. */
void put_text(byte_writer *w, const char *s);

/* Appends count words to w, each with its length in front. w has failed when one of them is no is_model_word(). */
void put_words(byte_writer *w, const char *const *words, size_t count);

/* Appends how code is read to w. */
void put_view(byte_writer *w, const view_options *view);

/* Returns the next n bytes of r and moves past them, or NULL, and r has failed, when there are fewer. */
const unsigned char *take_bytes(byte_reader *r, size_t n);

/* Returns the next number of n bytes, lowest first, or 0 when r ends before. */
uint64_t take_fixed(byte_reader *r, size_t n);

/* Returns the next number of n bytes when it is at most most; otherwise r has failed and the result is 0. */
uint64_t take_up_to(byte_reader *r, size_t n, uint64_t most);

/* Returns the next number that put_number() wrote, or 0, and r has failed, when it ends early or has more than 64 bits. */
uint64_t take_number(byte_reader *r);

/* Returns the next double, which must be a finite number. */
double take_double(byte_reader *r);

/* Returns the next text, malloc'd, or NULL, and r has failed. */
char *take_text(byte_reader *r);

/*
 * Returns count words of r in one allocation: the pointers and behind them the
 * text. The words must be in rising strcmp() order. Returns NULL, and r has
 * failed, when they are not, r ends before or memory runs out.
 */
const char **take_words(byte_reader *r, size_t count);

/* Returns how code is read as put_view() wrote it; r has failed when a value is impossible. */
view_options take_view(byte_reader *r);

/* Starts a model file in the empty w: magic, which has MODEL_MAGIC_BYTES characters, and room for the rest of the header. */
void start_model_file(byte_writer *w, const char *magic);

/*
 * Fills in the header of the file in w, which start_model_file() began: the
 * length of what follows it and its 64-bit FNV-1a checksum, which is also
 * stored in *checksum. Then puts the file at path with replace_file(), and
 * frees w in every case.
 * Returns 0 on success, -1 (with a message) when w has failed, the file is
 * larger than most bytes or it cannot be written; a file that was at path is
 * then as it was.
 */
int finish_model_file(byte_writer *w, const char *path, uint64_t most, uint64_t *checksum);

/* Moves r past the header of a model file. Returns 0, or -1 when its magic, length or checksum is not right. */
int open_model_file(byte_reader *r, const char *magic, uint64_t *checksum);

#endif
