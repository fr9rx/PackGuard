#include "../../src/archive.h"
#include "../../src/chunker.h"
#include "../../src/message.h"
#include "../../src/scanner.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Returns the next number of a small random generator (xorshift64). */
static uint64_t next_random(uint64_t *state)
{
    *state ^= *state << 13;
    *state ^= *state >> 7;
    *state ^= *state << 17;
    return *state;
}

/* Writes the right checksum into every tar header of data, so that damage reaches the code behind that check. */
static void fix_checksums(unsigned char *data, size_t len)
{
    for (size_t at = 0; at + 512 <= len; at += 512) {
        unsigned char *h = data + at;
        unsigned sum = 0;
        char text[8];
        if (memcmp(h + 257, "ustar", 5) != 0)
            continue;
        for (size_t i = 0; i < 512; i++)
            sum += i >= 148 && i < 156 ? ' ' : h[i];
        snprintf(text, sizeof text, "%06o", sum);
        memcpy(h + 148, text, 7);
        h[155] = ' ';
    }
}

/* Damages data in place in one to eight random places and returns its new length, which is never larger. */
static size_t damage(unsigned char *data, size_t len, uint64_t *state)
{
    static const unsigned char special[] = {0x00, 0xFF, 0x7F, 0x80, '/', '.', '0', '9'};
    size_t edits = 1 + (size_t)(next_random(state) % 8);
    for (size_t i = 0; i < edits && len > 0; i++) {
        size_t at = (size_t)(next_random(state) % len);
        uint64_t kind = next_random(state) % 10;
        if (kind < 4)
            data[at] ^= (unsigned char)(1u << (next_random(state) % 8));
        else if (kind < 7)
            data[at] = special[next_random(state) % sizeof special];
        else if (kind < 9)
            memmove(data + at, data + (size_t)(next_random(state) % len) / 2, (len - at) / 4);
        else
            len = at;
    }
    return len;
}

/* file_filter that keeps what a scan would read. */
static int accept_scanned(void *context, const char *name, uint64_t size)
{
    (void)context;
    (void)size;
    return is_scanned_name(name);
}

/* Opens the archive at path and reads all of its files. Returns 1 when that worked, otherwise 0. */
static int read_all(const char *path, int is_zip)
{
    archive a;
    char *paths[] = {(char *)path};
    if ((is_zip ? archive_open_zips(&a, paths, 1, "infected") : archive_open_tgz(&a, path, accept_scanned, NULL)) != 0)
        return 0;
    int ok = 1;
    for (size_t i = 0; i < a.count; i++) {
        size_t size = 0;
        unsigned char *data = archive_read(&a, i, &size);
        ok &= data != NULL;
        free(data);
    }
    archive_free(&a);
    return ok;
}

/*
 * mutate_archive <count> <seed> <scratch file> <archive>...: reads count
 * damaged copies of the archives in turn, each written to the scratch file
 * first, and prints how many could still be read. Meant to run under
 * AddressSanitizer and UndefinedBehaviorSanitizer.
 */
int main(int argc, char **argv)
{
    if (argc < 5)
        return 2;
    size_t count = strtoul(argv[1], NULL, 10);
    uint64_t state = strtoull(argv[2], NULL, 10) * 2654435761u + 1;
    size_t readable = 0;
    for (size_t i = 0; i < count; i++) {
        const char *name = argv[4 + i % (size_t)(argc - 4)];
        size_t len = 0;
        unsigned char *data = read_file(name, &len);
        if (data == NULL)
            return 1;
        size_t name_len = strlen(name);
        len = damage(data, len, &state);
        if (strcmp(name + name_len - 4, ".tar") == 0 && next_random(&state) % 8 != 0)
            fix_checksums(data, len);
        FILE *f = fopen(argv[3], "wb");
        if (f == NULL || fwrite(data, 1, len, f) != len || fclose(f) != 0)
            return 1;
        free(data);
        readable += (size_t)read_all(argv[3], strcmp(name + name_len - 4, ".zip") == 0);
    }
    printf("%zu damaged archives, %zu still readable\n", count, readable);
    return 0;
}
