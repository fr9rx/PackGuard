#include "inflate.h"

#include <string.h>

#define WINDOW_SIZE   65536u
#define WINDOW_MASK   (WINDOW_SIZE - 1u)
#define MAX_BITS      15
#define FAST_BITS     10
#define FAST_SIZE     (1u << FAST_BITS)
#define MAX_LITERALS  286
#define MAX_DISTANCES 30
#define ALL_LITERALS  288
#define END_OF_BLOCK  256
#define LENGTH_CODES  19

/* A canonical Huffman code: codes per length, symbols in code order, and a table for the short codes. */
typedef struct {
    uint16_t fast[FAST_SIZE];
    uint16_t count[MAX_BITS + 1];
    uint16_t symbol[ALL_LITERALS];
} huffman;

/* The state of one stream: what is left to read, the bits held, the window and where the output goes. */
typedef struct {
    const unsigned char *next;
    const unsigned char *end;
    uint64_t hold;
    unsigned bits;
    byte_sink sink;
    void *context;
    uint64_t written;
    size_t at;
    unsigned char window[WINDOW_SIZE];
} stream;

static const uint16_t length_base[29] = {3,  4,  5,  6,  7,  8,  9,  10, 11,  13,  15,  17,  19,  23, 27,
                                         31, 35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258};
static const uint8_t length_extra[29] = {0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0};
static const uint16_t distance_base[30] = {1,   2,   3,   4,   5,   7,    9,    13,   17,   25,   33,   49,   65,    97,    129,
                                           193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577};
static const uint8_t distance_extra[30] = {0, 0, 0, 0, 1, 1, 2, 2,  3,  3,  4,  4,  5,  5,  6,
                                           6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13};

/* Returns the entry of the CRC-32 table for index, made one bit at a time. */
static uint32_t crc_entry(uint32_t index)
{
    for (int bit = 0; bit < 8; bit++)
        index = index & 1u ? 0xEDB88320u ^ (index >> 1) : index >> 1;
    return index;
}

/* Returns the CRC-32 table, filled on the first call, which must come from the main thread. */
static const uint32_t *crc_table(void)
{
    static uint32_t table[256];
    if (table[1] == 0)
        for (uint32_t i = 0; i < 256; i++)
            table[i] = crc_entry(i);
    return table;
}

uint32_t crc32_step(uint32_t crc, unsigned char byte)
{
    return crc_table()[(crc ^ byte) & 0xFFu] ^ (crc >> 8);
}

uint32_t crc32_bytes(uint32_t crc, const unsigned char *data, size_t len)
{
    const uint32_t *table = crc_table();
    crc = ~crc;
    for (size_t i = 0; i < len; i++)
        crc = table[(crc ^ data[i]) & 0xFFu] ^ (crc >> 8);
    return ~crc;
}

/* Fills the bit buffer of s as far as the input goes, to at least 56 bits when there is enough of it. */
static void refill(stream *s)
{
    while (s->bits <= 56 && s->next < s->end) {
        s->hold |= (uint64_t)*s->next++ << s->bits;
        s->bits += 8;
    }
}

/* Drops n bits that s holds. */
static void drop_bits(stream *s, unsigned n)
{
    s->hold >>= n;
    s->bits -= n;
}

/* Reads n (at most 16) bits into *out. Returns 0 on success, -1 when the input ends first. */
static int read_bits(stream *s, unsigned n, unsigned *out)
{
    if (s->bits < n)
        refill(s);
    if (s->bits < n)
        return -1;
    *out = (unsigned)(s->hold & ((UINT64_C(1) << n) - 1u));
    drop_bits(s, n);
    return 0;
}

/* Hands the bytes of the window that were not handed out yet to the sink. Returns what the sink returned. */
static int flush_window(stream *s)
{
    size_t len = s->at;
    s->at = 0;
    return len == 0 ? 0 : s->sink(s->context, s->window, len);
}

/* Writes one byte of output. Returns 0 on success, -1 when the sink stopped. */
static int put_byte(stream *s, unsigned char byte)
{
    s->window[s->at++] = byte;
    s->written++;
    return s->at == WINDOW_SIZE ? -(flush_window(s) != 0) : 0;
}

/*
 * Builds the code h for lengths[0..n). A set of lengths that no prefix code
 * can have is refused, and so is one that leaves codes unused, except, as in
 * zlib, an empty one and a single code of one bit when loose is set.
 * Returns 0 on success, -1 otherwise.
 */
static int build_code(huffman *h, const uint8_t *lengths, size_t n, int loose)
{
    uint16_t offsets[MAX_BITS + 1];
    uint16_t codes[MAX_BITS + 1];
    memset(h->fast, 0, sizeof h->fast);
    memset(h->count, 0, sizeof h->count);
    for (size_t i = 0; i < n; i++)
        h->count[lengths[i]]++;
    size_t used = n - h->count[0];
    int left = 1;
    for (int len = 1; len <= MAX_BITS; len++) {
        left = left * 2 - h->count[len];
        if (left < 0)
            return -1;
    }
    if (left > 0 && !(loose && (used == 0 || (used == 1 && h->count[1] == 1))))
        return -1;
    h->count[0] = 0;
    offsets[1] = 0;
    codes[1] = 0;
    for (int len = 1; len < MAX_BITS; len++) {
        offsets[len + 1] = (uint16_t)(offsets[len] + h->count[len]);
        codes[len + 1] = (uint16_t)((codes[len] + h->count[len]) << 1);
    }
    for (size_t i = 0; i < n; i++) {
        unsigned len = lengths[i];
        if (len == 0)
            continue;
        h->symbol[offsets[len]++] = (uint16_t)i;
        unsigned code = codes[len]++;
        if (len > FAST_BITS)
            continue;
        unsigned reversed = 0;
        for (unsigned bit = 0; bit < len; bit++)
            reversed |= ((code >> bit) & 1u) << (len - 1u - bit);
        for (unsigned slot = reversed; slot < FAST_SIZE; slot += 1u << len)
            h->fast[slot] = (uint16_t)(len << 9 | i);
    }
    return 0;
}

/* Reads one symbol of the code h. Returns it, or -1 when the input ends or holds no such code. */
static int read_symbol(stream *s, const huffman *h)
{
    if (s->bits < MAX_BITS)
        refill(s);
    unsigned entry = h->fast[s->hold & (FAST_SIZE - 1u)];
    if (entry != 0) {
        unsigned len = entry >> 9;
        if (len > s->bits)
            return -1;
        drop_bits(s, len);
        return (int)(entry & 0x1FFu);
    }
    int code = 0;
    int first = 0;
    int index = 0;
    for (unsigned len = 1; len <= MAX_BITS && len <= s->bits; len++) {
        code |= (int)((s->hold >> (len - 1u)) & 1u);
        int count = h->count[len];
        if (code - count < first) {
            drop_bits(s, len);
            return h->symbol[index + (code - first)];
        }
        index += count;
        first = (first + count) << 1;
        code <<= 1;
    }
    return -1;
}

/* Copies len bytes of output from distance bytes back. */
static inflate_result copy_back(stream *s, size_t distance, size_t len)
{
    if (distance > s->written)
        return INFLATE_DAMAGED;
    for (size_t from = (s->at - distance) & WINDOW_MASK; len > 0; len--, from = (from + 1) & WINDOW_MASK)
        if (put_byte(s, s->window[from]) != 0)
            return INFLATE_STOPPED;
    return INFLATE_OK;
}

/* Unpacks the rest of a compressed block with its two codes. */
static inflate_result read_codes(stream *s, const huffman *literals, const huffman *distances)
{
    for (;;) {
        int symbol = read_symbol(s, literals);
        if (symbol < 0)
            return INFLATE_DAMAGED;
        if (symbol == END_OF_BLOCK)
            return INFLATE_OK;
        if (symbol < END_OF_BLOCK) {
            if (put_byte(s, (unsigned char)symbol) != 0)
                return INFLATE_STOPPED;
            continue;
        }
        symbol -= END_OF_BLOCK + 1;
        unsigned more;
        if (symbol >= 29 || read_bits(s, length_extra[symbol], &more) != 0)
            return INFLATE_DAMAGED;
        size_t len = length_base[symbol] + more;
        symbol = read_symbol(s, distances);
        if (symbol < 0 || symbol >= MAX_DISTANCES || read_bits(s, distance_extra[symbol], &more) != 0)
            return INFLATE_DAMAGED;
        inflate_result result = copy_back(s, distance_base[symbol] + more, len);
        if (result != INFLATE_OK)
            return result;
    }
}

/* Copies a stored block to the output. */
static inflate_result read_stored(stream *s)
{
    unsigned len, check;
    drop_bits(s, s->bits & 7u);
    if (read_bits(s, 16, &len) != 0 || read_bits(s, 16, &check) != 0 || len != (check ^ 0xFFFFu))
        return INFLATE_DAMAGED;
    for (; len > 0; len--) {
        unsigned byte;
        if (read_bits(s, 8, &byte) != 0)
            return INFLATE_DAMAGED;
        if (put_byte(s, (unsigned char)byte) != 0)
            return INFLATE_STOPPED;
    }
    return INFLATE_OK;
}

/* Unpacks a block that uses the fixed codes of the format. */
static inflate_result read_fixed(stream *s)
{
    huffman literals, distances;
    uint8_t lengths[ALL_LITERALS];
    for (size_t i = 0; i < ALL_LITERALS; i++)
        lengths[i] = i < 144 ? 8 : i < 256 ? 9 : i < 280 ? 7 : 8;
    if (build_code(&literals, lengths, ALL_LITERALS, 0) != 0)
        return INFLATE_DAMAGED;
    memset(lengths, 5, 32);
    if (build_code(&distances, lengths, 32, 0) != 0)
        return INFLATE_DAMAGED;
    return read_codes(s, &literals, &distances);
}

/*
 * Reads the code lengths of a block's two codes, total of them, into lengths
 * with the code h of the length symbols.
 * Returns 0 on success, -1 when they are invalid.
 */
static int read_lengths(stream *s, const huffman *h, uint8_t *lengths, size_t total)
{
    size_t n = 0;
    while (n < total) {
        int symbol = read_symbol(s, h);
        if (symbol < 0)
            return -1;
        if (symbol < 16) {
            lengths[n++] = (uint8_t)symbol;
            continue;
        }
        if (symbol == 16 && n == 0)
            return -1;
        uint8_t value = symbol == 16 ? lengths[n - 1] : 0;
        unsigned extra = symbol == 16 ? 2 : symbol == 17 ? 3 : 7;
        unsigned repeat;
        if (read_bits(s, extra, &repeat) != 0)
            return -1;
        repeat += symbol == 18 ? 11 : 3;
        if (repeat > total - n)
            return -1;
        memset(lengths + n, value, repeat);
        n += repeat;
    }
    return 0;
}

/* Unpacks a block that brings its own codes. */
static inflate_result read_dynamic(stream *s)
{
    static const uint8_t order[LENGTH_CODES] = {16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15};
    huffman literals, distances;
    uint8_t lengths[MAX_LITERALS + MAX_DISTANCES] = {0};
    unsigned nliterals, ndistances, ncodes;
    if (read_bits(s, 5, &nliterals) != 0 || read_bits(s, 5, &ndistances) != 0 || read_bits(s, 4, &ncodes) != 0)
        return INFLATE_DAMAGED;
    nliterals += 257;
    ndistances += 1;
    ncodes += 4;
    if (nliterals > MAX_LITERALS || ndistances > MAX_DISTANCES)
        return INFLATE_DAMAGED;
    for (unsigned i = 0; i < ncodes; i++) {
        unsigned len;
        if (read_bits(s, 3, &len) != 0)
            return INFLATE_DAMAGED;
        lengths[order[i]] = (uint8_t)len;
    }
    if (build_code(&literals, lengths, LENGTH_CODES, 0) != 0)
        return INFLATE_DAMAGED;
    memset(lengths, 0, sizeof lengths);
    if (read_lengths(s, &literals, lengths, nliterals + ndistances) != 0 || lengths[END_OF_BLOCK] == 0)
        return INFLATE_DAMAGED;
    if (build_code(&literals, lengths, nliterals, 1) != 0
        || build_code(&distances, lengths + nliterals, ndistances, 1) != 0)
        return INFLATE_DAMAGED;
    return read_codes(s, &literals, &distances);
}

inflate_result inflate_bytes(const unsigned char *in, size_t len, size_t *used, byte_sink sink, void *context)
{
    stream s;
    s.next = in;
    s.end = in + len;
    s.hold = 0;
    s.bits = 0;
    s.sink = sink;
    s.context = context;
    s.written = 0;
    s.at = 0;
    for (;;) {
        unsigned last, type;
        if (read_bits(&s, 1, &last) != 0 || read_bits(&s, 2, &type) != 0 || type == 3)
            return INFLATE_DAMAGED;
        inflate_result result = type == 0 ? read_stored(&s) : type == 1 ? read_fixed(&s) : read_dynamic(&s);
        if (result != INFLATE_OK)
            return result;
        if (last)
            break;
    }
    if (flush_window(&s) != 0)
        return INFLATE_STOPPED;
    *used = (size_t)(s.next - in) - s.bits / 8u;
    return INFLATE_OK;
}
