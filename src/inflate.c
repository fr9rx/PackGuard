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

static const uint32_t crc_table[256] = {
    0x00000000u, 0x77073096u, 0xee0e612cu, 0x990951bau, 0x076dc419u, 0x706af48fu, 0xe963a535u, 0x9e6495a3u,
    0x0edb8832u, 0x79dcb8a4u, 0xe0d5e91eu, 0x97d2d988u, 0x09b64c2bu, 0x7eb17cbdu, 0xe7b82d07u, 0x90bf1d91u,
    0x1db71064u, 0x6ab020f2u, 0xf3b97148u, 0x84be41deu, 0x1adad47du, 0x6ddde4ebu, 0xf4d4b551u, 0x83d385c7u,
    0x136c9856u, 0x646ba8c0u, 0xfd62f97au, 0x8a65c9ecu, 0x14015c4fu, 0x63066cd9u, 0xfa0f3d63u, 0x8d080df5u,
    0x3b6e20c8u, 0x4c69105eu, 0xd56041e4u, 0xa2677172u, 0x3c03e4d1u, 0x4b04d447u, 0xd20d85fdu, 0xa50ab56bu,
    0x35b5a8fau, 0x42b2986cu, 0xdbbbc9d6u, 0xacbcf940u, 0x32d86ce3u, 0x45df5c75u, 0xdcd60dcfu, 0xabd13d59u,
    0x26d930acu, 0x51de003au, 0xc8d75180u, 0xbfd06116u, 0x21b4f4b5u, 0x56b3c423u, 0xcfba9599u, 0xb8bda50fu,
    0x2802b89eu, 0x5f058808u, 0xc60cd9b2u, 0xb10be924u, 0x2f6f7c87u, 0x58684c11u, 0xc1611dabu, 0xb6662d3du,
    0x76dc4190u, 0x01db7106u, 0x98d220bcu, 0xefd5102au, 0x71b18589u, 0x06b6b51fu, 0x9fbfe4a5u, 0xe8b8d433u,
    0x7807c9a2u, 0x0f00f934u, 0x9609a88eu, 0xe10e9818u, 0x7f6a0dbbu, 0x086d3d2du, 0x91646c97u, 0xe6635c01u,
    0x6b6b51f4u, 0x1c6c6162u, 0x856530d8u, 0xf262004eu, 0x6c0695edu, 0x1b01a57bu, 0x8208f4c1u, 0xf50fc457u,
    0x65b0d9c6u, 0x12b7e950u, 0x8bbeb8eau, 0xfcb9887cu, 0x62dd1ddfu, 0x15da2d49u, 0x8cd37cf3u, 0xfbd44c65u,
    0x4db26158u, 0x3ab551ceu, 0xa3bc0074u, 0xd4bb30e2u, 0x4adfa541u, 0x3dd895d7u, 0xa4d1c46du, 0xd3d6f4fbu,
    0x4369e96au, 0x346ed9fcu, 0xad678846u, 0xda60b8d0u, 0x44042d73u, 0x33031de5u, 0xaa0a4c5fu, 0xdd0d7cc9u,
    0x5005713cu, 0x270241aau, 0xbe0b1010u, 0xc90c2086u, 0x5768b525u, 0x206f85b3u, 0xb966d409u, 0xce61e49fu,
    0x5edef90eu, 0x29d9c998u, 0xb0d09822u, 0xc7d7a8b4u, 0x59b33d17u, 0x2eb40d81u, 0xb7bd5c3bu, 0xc0ba6cadu,
    0xedb88320u, 0x9abfb3b6u, 0x03b6e20cu, 0x74b1d29au, 0xead54739u, 0x9dd277afu, 0x04db2615u, 0x73dc1683u,
    0xe3630b12u, 0x94643b84u, 0x0d6d6a3eu, 0x7a6a5aa8u, 0xe40ecf0bu, 0x9309ff9du, 0x0a00ae27u, 0x7d079eb1u,
    0xf00f9344u, 0x8708a3d2u, 0x1e01f268u, 0x6906c2feu, 0xf762575du, 0x806567cbu, 0x196c3671u, 0x6e6b06e7u,
    0xfed41b76u, 0x89d32be0u, 0x10da7a5au, 0x67dd4accu, 0xf9b9df6fu, 0x8ebeeff9u, 0x17b7be43u, 0x60b08ed5u,
    0xd6d6a3e8u, 0xa1d1937eu, 0x38d8c2c4u, 0x4fdff252u, 0xd1bb67f1u, 0xa6bc5767u, 0x3fb506ddu, 0x48b2364bu,
    0xd80d2bdau, 0xaf0a1b4cu, 0x36034af6u, 0x41047a60u, 0xdf60efc3u, 0xa867df55u, 0x316e8eefu, 0x4669be79u,
    0xcb61b38cu, 0xbc66831au, 0x256fd2a0u, 0x5268e236u, 0xcc0c7795u, 0xbb0b4703u, 0x220216b9u, 0x5505262fu,
    0xc5ba3bbeu, 0xb2bd0b28u, 0x2bb45a92u, 0x5cb36a04u, 0xc2d7ffa7u, 0xb5d0cf31u, 0x2cd99e8bu, 0x5bdeae1du,
    0x9b64c2b0u, 0xec63f226u, 0x756aa39cu, 0x026d930au, 0x9c0906a9u, 0xeb0e363fu, 0x72076785u, 0x05005713u,
    0x95bf4a82u, 0xe2b87a14u, 0x7bb12baeu, 0x0cb61b38u, 0x92d28e9bu, 0xe5d5be0du, 0x7cdcefb7u, 0x0bdbdf21u,
    0x86d3d2d4u, 0xf1d4e242u, 0x68ddb3f8u, 0x1fda836eu, 0x81be16cdu, 0xf6b9265bu, 0x6fb077e1u, 0x18b74777u,
    0x88085ae6u, 0xff0f6a70u, 0x66063bcau, 0x11010b5cu, 0x8f659effu, 0xf862ae69u, 0x616bffd3u, 0x166ccf45u,
    0xa00ae278u, 0xd70dd2eeu, 0x4e048354u, 0x3903b3c2u, 0xa7672661u, 0xd06016f7u, 0x4969474du, 0x3e6e77dbu,
    0xaed16a4au, 0xd9d65adcu, 0x40df0b66u, 0x37d83bf0u, 0xa9bcae53u, 0xdebb9ec5u, 0x47b2cf7fu, 0x30b5ffe9u,
    0xbdbdf21cu, 0xcabac28au, 0x53b39330u, 0x24b4a3a6u, 0xbad03605u, 0xcdd70693u, 0x54de5729u, 0x23d967bfu,
    0xb3667a2eu, 0xc4614ab8u, 0x5d681b02u, 0x2a6f2b94u, 0xb40bbe37u, 0xc30c8ea1u, 0x5a05df1bu, 0x2d02ef8du};

uint32_t crc32_step(uint32_t crc, unsigned char byte)
{
    return crc_table[(crc ^ byte) & 0xFFu] ^ (crc >> 8);
}

uint32_t crc32_bytes(uint32_t crc, const unsigned char *data, size_t len)
{
    crc = ~crc;
    for (size_t i = 0; i < len; i++)
        crc = crc_table[(crc ^ data[i]) & 0xFFu] ^ (crc >> 8);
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
