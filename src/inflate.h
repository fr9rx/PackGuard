#ifndef PACKGUARD_INFLATE_H
#define PACKGUARD_INFLATE_H

#include <stddef.h>
#include <stdint.h>

/* Takes the next len unpacked bytes. Returns 0 to go on, anything else to stop. */
typedef int (*byte_sink)(void *context, const unsigned char *data, size_t len);

typedef enum {
    INFLATE_OK,
    INFLATE_DAMAGED,
    INFLATE_STOPPED
} inflate_result;

/*
 * Unpacks the raw deflate stream (RFC 1951) at the start of in, which holds
 * len bytes, and hands the result to sink in pieces of at most 64 KiB. It
 * accepts and rejects the same streams as zlib. It allocates nothing and
 * never reads past len. On INFLATE_OK *used is the number of bytes the stream
 * took.
 *
 * Returns INFLATE_DAMAGED when the stream is invalid or cut off, and
 * INFLATE_STOPPED when sink asked to stop.
 */
inflate_result inflate_bytes(const unsigned char *in, size_t len, size_t *used, byte_sink sink, void *context);

/* Returns the CRC-32 of zip and gzip over len more bytes of data, going on from crc (0 at the start). */
uint32_t crc32_bytes(uint32_t crc, const unsigned char *data, size_t len);

/* Returns the CRC-32 register crc after one byte, without the inversions of crc32_bytes(). */
uint32_t crc32_step(uint32_t crc, unsigned char byte);

#endif
