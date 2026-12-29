#include "keyed_hash.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BUCKETS 4096u
#define NAMES   4096u

static int failures;

/* Prints one PASS or FAIL line and counts a failure. */
static void check(const char *name, int ok)
{
    printf("%s %s\n", ok ? "PASS" : "FAIL", name);
    failures += !ok;
}

/* Writes the i-th name of a, b, ..., z, ba, ... to out and returns its length. */
static size_t make_name(size_t i, char out[16])
{
    size_t n = 0;
    do {
        out[n++] = (char)('a' + i % 26);
        i /= 26;
    } while (i > 0);
    return n;
}

/* Returns how many of NAMES names, all with the same low 12 bits of their FNV-1a hash when chosen is set, share one of BUCKETS. */
static unsigned fullest(int chosen)
{
    static unsigned used[BUCKETS];
    unsigned most = 0;
    memset(used, 0, sizeof used);
    for (size_t i = 0, found = 0; found < NAMES; i++) {
        char name[16];
        size_t n = make_name(i, name);
        uint32_t fnv = 2166136261u;
        for (size_t k = 0; k < n; k++)
            fnv = (fnv ^ (unsigned char)name[k]) * 16777619u;
        if (chosen && (fnv & (BUCKETS - 1)) != 77)
            continue;
        unsigned count = ++used[keyed_hash(1, name, n) & (BUCKETS - 1)];
        most = count > most ? count : most;
        found++;
    }
    return most;
}

/* keyed_hash_check: checks that hashes depend on the key, the number and every byte, and spread names chosen to collide. */
int main(void)
{
    unsigned char text[40], plain[40];
    uint64_t before = keyed_hash(7, "a name", 6);
    keyed_hash_start();
    check("the key differs from no key", keyed_hash(7, "a name", 6) != before);
    before = keyed_hash(7, "a name", 6);
    check("the same name gives the same hash", keyed_hash(7, "a name", 6) == before);
    check("another number gives another hash", keyed_hash(8, "a name", 6) != before);
    keyed_hash_start();
    check("every start has a key of its own", keyed_hash(7, "a name", 6) != before);
    int differ = 1;
    for (size_t i = 0; i < sizeof text; i++)
        text[i] = plain[i] = (unsigned char)(i * 37);
    for (size_t len = 0; len <= sizeof text; len++) {
        before = keyed_hash(0, plain, len);
        for (size_t i = 0; i < sizeof text; i++) {
            text[i] ^= 1;
            differ &= (keyed_hash(0, text, len) != before) == (i < len);
            text[i] ^= 1;
        }
        differ &= len == sizeof text || keyed_hash(0, plain, len + 1) != before;
    }
    check("every byte and the length count, and no byte behind the end", differ);
    check("ordinary names are spread", fullest(0) < 12);
    check("so are names whose FNV-1a hashes collide", fullest(1) < 12);
    printf(failures ? "%d FAILED\n" : "ALL PASS\n", failures);
    return failures != 0;
}
