#include "ast_view.h"
#include "chunker.h"

#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define PATH_BYTES 8192

/* Returns the 64-bit FNV-1a hash of len bytes of data. */
static uint64_t fnv1a(const unsigned char *data, size_t len)
{
    uint64_t h = UINT64_C(14695981039346656037);
    for (size_t i = 0; i < len; i++) {
        h ^= data[i];
        h *= UINT64_C(1099511628211);
    }
    return h;
}

/*
 * Reads paths from stdin and prints, for each, the length and the hash of
 * its ast_js() stream with decoding on. Built once against each of two
 * versions of the source, it shows whether they give the same bytes.
 */
int main(void)
{
    char path[PATH_BYTES];
    int failed = 0;
    while (fgets(path, sizeof path, stdin) != NULL) {
        path[strcspn(path, "\r\n")] = '\0';
        size_t len = 0;
        size_t out_len = 0;
        unsigned char *data = read_file(path, &len);
        unsigned char *stream = data != NULL ? ast_js(data, len, 1, &out_len) : NULL;
        if (stream == NULL) {
            printf("%s\tFAILED\n", path);
            failed = 1;
        } else {
            printf("%s\t%zu\t%016" PRIx64 "\n", path, out_len, fnv1a(stream, out_len));
        }
        free(stream);
        free(data);
    }
    return failed;
}
