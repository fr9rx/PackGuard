#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "normalise.h"

/*
 * Reads the whole file at path into a malloc'd buffer and stores its length
 * in *len. Returns the buffer, or NULL when the file cannot be read.
 */
static unsigned char *read_file(const char *path, size_t *len)
{
    FILE *f = fopen(path, "rb");
    if (f == NULL)
        return NULL;
    size_t cap = 65536, used = 0;
    unsigned char *buf = malloc(cap);
    while (buf != NULL) {
        size_t n = fread(buf + used, 1, cap - used, f);
        used += n;
        if (used < cap)
            break;
        unsigned char *bigger = realloc(buf, cap * 2);
        if (bigger == NULL) {
            free(buf);
            buf = NULL;
            break;
        }
        buf = bigger;
        cap *= 2;
    }
    fclose(f);
    *len = used;
    return buf;
}

/*
 * Returns the normalised view of len bytes of JavaScript as packguard
 * --mode known builds it (inline payload decoding, then repeat collapsing),
 * storing its length in *out_len, or NULL on failure.
 */
static unsigned char *known_view(const unsigned char *data, size_t len, size_t *out_len)
{
    unsigned char *norm = normalise_js(data, len, 1, out_len);
    if (norm != NULL)
        *out_len = collapse_repeats(norm, *out_len);
    return norm;
}

/*
 * Prints the normalised chunk a packguard --mode known report names: the
 * file at argv[1] (with an optional #payload<n> suffix for a decoded
 * payload), from byte argv[2] of its normalised view, argv[3] bytes long
 * (0 prints to the end). Used to read normalised matches by hand.
 * Returns 0 on success, 1 on failure.
 */
int main(int argc, char **argv)
{
    if (argc != 4) {
        fprintf(stderr, "usage: normview <file[#payloadN]> <start> <length>\n");
        return 1;
    }
    size_t arg_len = strlen(argv[1]) + 1;
    char *path = malloc(arg_len);
    if (path != NULL)
        memcpy(path, argv[1], arg_len);
    size_t payload = 0;
    char *hash = path != NULL ? strstr(path, "#payload") : NULL;
    if (hash != NULL) {
        payload = strtoul(hash + 8, NULL, 10);
        *hash = '\0';
    }
    size_t start = strtoul(argv[2], NULL, 10);
    size_t want = strtoul(argv[3], NULL, 10);
    size_t len = 0;
    unsigned char *data = path != NULL ? read_file(path, &len) : NULL;
    if (data == NULL) {
        fprintf(stderr, "normview: cannot read %s\n", argv[1]);
        free(path);
        return 1;
    }
    payload_list payloads = {0};
    const unsigned char *src = data;
    size_t src_len = len;
    if (payload > 0) {
        find_payloads(data, len, &payloads);
        if (payload > payloads.count) {
            fprintf(stderr, "normview: %s has %zu payloads\n", path, payloads.count);
            free_payloads(&payloads);
            free(data);
            free(path);
            return 1;
        }
        src = payloads.data[payload - 1];
        src_len = payloads.len[payload - 1];
    }
    size_t norm_len = 0;
    unsigned char *norm = known_view(src, src_len, &norm_len);
    int rc = 1;
    if (norm != NULL && start <= norm_len) {
        size_t n = want == 0 || start + want > norm_len ? norm_len - start : want;
        fwrite(norm + start, 1, n, stdout);
        fputc('\n', stdout);
        rc = 0;
    }
    free(norm);
    free_payloads(&payloads);
    free(data);
    free(path);
    return rc;
}
