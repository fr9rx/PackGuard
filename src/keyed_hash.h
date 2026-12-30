#ifndef PACKGUARD_KEYED_HASH_H
#define PACKGUARD_KEYED_HASH_H

#include <stddef.h>
#include <stdint.h>

/*
 * Picks a new random key for keyed_hash(). Called once when the program starts,
 * before there are other threads. Without it the key is zero.
 */
void keyed_hash_start(void);

/*
 * Returns the SipHash-1-3 of number and the len bytes at data, which may be
 * NULL when len is 0. Nobody who does not know the key can choose names that
 * land in the same slot of a table. The result is different in every run, so it
 * may only decide where something is stored and never what a report says.
 */
uint64_t keyed_hash(uint64_t number, const void *data, size_t len);

#endif
