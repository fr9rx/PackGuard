#include "../../src/archive.h"
#include "../../src/inflate.h"
#include "../../src/message.h"
#include "../../src/scanner.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* file_filter that keeps every file, or only what a scan would read when context is not NULL. */
static int accept(void *context, const char *name, uint64_t size)
{
    (void)size;
    return context == NULL || is_scanned_name(name);
}

/*
 * Prints "name size crc32" for every file of the archive at argv[1], read as a
 * zip when its name ends in .zip and otherwise as an npm package file. With
 * "scanned" as argv[2] a package file lists only what a scan would read.
 * Exits with 1 when the archive or one of its files cannot be read.
 */
int main(int argc, char **argv)
{
    archive a;
    size_t len = argc > 1 ? strlen(argv[1]) : 0;
    if (len < 4)
        return 2;
    int is_zip = strcmp(argv[1] + len - 4, ".zip") == 0;
    int rc = is_zip ? archive_open_zips(&a, &argv[1], 1, "infected")
                    : archive_open_tgz(&a, argv[1], accept, argc > 2 ? argv[2] : NULL);
    if (rc != 0)
        return 1;
    for (size_t i = 0; i < a.count && rc == 0; i++) {
        size_t size = 0;
        unsigned char *data = archive_read(&a, i, &size);
        if (data == NULL)
            rc = 1;
        else
            printf("%s %zu %08x\n", a.files[i].path, size, (unsigned)crc32_bytes(0, data, size));
        free(data);
    }
    archive_free(&a);
    return rc;
}
