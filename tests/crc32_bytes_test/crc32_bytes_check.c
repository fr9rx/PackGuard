#include "inflate.h"

#include <stdio.h>
#include <string.h>

/* Returns the CRC-32 of data[0..len) from its definition, one bit at a time and without a table. */
static uint32_t by_definition(const unsigned char *data, size_t len)
{
    uint32_t crc = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++) {
        crc ^= data[i];
        for (int bit = 0; bit < 8; bit++)
            crc = crc & 1u ? 0xEDB88320u ^ (crc >> 1) : crc >> 1;
    }
    return ~crc;
}

/* Prints PASS or FAIL with what was checked. Returns 1 when it failed. */
static int check(int right, const char *what)
{
    printf("%s %s\n", right ? "PASS" : "FAIL", what);
    return !right;
}

/*
 * Checks the CRC-32 of zip and gzip against its definition: every single byte,
 * which uses every entry of the table, the published check value, a longer text
 * in one go and in two parts, and the step of one byte.
 */
int main(void)
{
    int failed = 0, bytes = 1, parts = 1;
    for (int i = 0; i < 256; i++) {
        unsigned char byte = (unsigned char)i;
        bytes &= crc32_bytes(0, &byte, 1) == by_definition(&byte, 1);
        bytes &= ~crc32_step(0xFFFFFFFFu, byte) == by_definition(&byte, 1);
    }
    failed += check(bytes, "every byte alone");
    failed += check(crc32_bytes(0, (const unsigned char *)"123456789", 9) == 0xCBF43926u, "the published check value");
    failed += check(crc32_bytes(0, NULL, 0) == 0, "nothing at all");
    unsigned char text[4096];
    for (size_t i = 0; i < sizeof text; i++)
        text[i] = (unsigned char)(i * 31u + (i >> 5));
    uint32_t whole = by_definition(text, sizeof text);
    for (size_t cut = 0; cut <= sizeof text; cut += 37)
        parts &= crc32_bytes(crc32_bytes(0, text, cut), text + cut, sizeof text - cut) == whole;
    failed += check(parts, "a long text in two parts, cut anywhere");
    return failed != 0;
}
