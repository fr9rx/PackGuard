#include "keyed_hash.h"

#include "platform.h"

#include <string.h>

static uint64_t hash_key[2];

void keyed_hash_start(void)
{
    random_bytes(hash_key, sizeof hash_key);
}

/* Returns x turned left by n bits, 0 < n < 64. */
static uint64_t turn(uint64_t x, unsigned n)
{
    return x << n | x >> (64 - n);
}

/* Mixes the state v once. */
static void mix_state(uint64_t v[4])
{
    v[0] += v[1];
    v[1] = turn(v[1], 13) ^ v[0];
    v[0] = turn(v[0], 32);
    v[2] += v[3];
    v[3] = turn(v[3], 16) ^ v[2];
    v[0] += v[3];
    v[3] = turn(v[3], 21) ^ v[0];
    v[2] += v[1];
    v[1] = turn(v[1], 17) ^ v[2];
    v[2] = turn(v[2], 32);
}

/* Takes the word x into the state v. */
static void take_word(uint64_t v[4], uint64_t x)
{
    v[3] ^= x;
    mix_state(v);
    v[0] ^= x;
}

uint64_t keyed_hash(uint64_t number, const void *data, size_t len)
{
    const unsigned char *s = data;
    uint64_t v[4] = {hash_key[0] ^ UINT64_C(0x736f6d6570736575), hash_key[1] ^ UINT64_C(0x646f72616e646f6d),
                     hash_key[0] ^ UINT64_C(0x6c7967656e657261), hash_key[1] ^ UINT64_C(0x7465646279746573)};
    uint64_t last = (uint64_t)len << 56;
    take_word(v, number);
    for (; len >= 8; len -= 8, s += 8) {
        uint64_t x;
        memcpy(&x, s, 8);
        take_word(v, x);
    }
    for (size_t i = 0; i < len; i++)
        last |= (uint64_t)s[i] << (8 * i);
    take_word(v, last);
    v[2] ^= 0xff;
    for (int i = 0; i < 3; i++)
        mix_state(v);
    return v[0] ^ v[1] ^ v[2] ^ v[3];
}
