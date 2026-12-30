#include "archive.h"
#include "chunker.h"
#include "inflate.h"
#include "message.h"
#include "outbuf.h"

#include <errno.h>
#include <stdlib.h>
#include <string.h>

#define BLOCK 512u

typedef enum {
    BODY_SKIP,
    BODY_KEEP,
    BODY_LONG_NAME,
    BODY_LONG_LINK,
    BODY_PAX,
    BODY_PAX_GLOBAL
} body_kind;

/* The state of reading a tar stream piece by piece: the entry at hand, what the next one inherits, and limits. */
typedef struct {
    archive *files;
    file_filter wanted;
    void *context;
    const char *problem;
    unsigned char header[BLOCK];
    size_t have;
    body_kind kind;
    uint64_t left;
    size_t padding;
    out_buffer body;
    char *name;
    char *next_name;
    uint64_t next_size;
    int has_next_size;
    int has_next_link;
    int zero_blocks;
    uint64_t stream;
    uint64_t kept;
    size_t entries;
} tar_reader;

/* Notes the first problem of the stream. Always returns -1. */
static int fail(tar_reader *t, const char *problem)
{
    if (t->problem == NULL)
        t->problem = problem;
    return -1;
}

/* Returns a malloc'd, zero-ended copy of the text of at most len bytes at p, or NULL if memory runs out. */
static char *copy_name(const unsigned char *p, size_t len)
{
    size_t n = 0;
    while (n < len && p[n] != '\0')
        n++;
    char *copy = malloc(n + 1);
    if (copy != NULL) {
        if (n > 0)
            memcpy(copy, p, n);
        copy[n] = '\0';
    }
    return copy;
}

/*
 * Reads a number field of a tar header, octal text or the binary form for
 * large numbers, into *out. Returns 0 on success, -1 when it is neither.
 */
static int read_number(const unsigned char *p, size_t len, uint64_t *out)
{
    uint64_t value = 0;
    size_t i = 0;
    if (p[0] & 0x80u) {
        if (p[0] != 0x80u)
            return -1;
        for (i = 1; i < len; i++) {
            if (value >> 56 != 0)
                return -1;
            value = value << 8 | p[i];
        }
        *out = value;
        return 0;
    }
    while (i < len && p[i] == ' ')
        i++;
    for (; i < len && p[i] >= '0' && p[i] <= '7'; i++)
        value = value << 3 | (uint64_t)(p[i] - '0');
    for (; i < len; i++)
        if (p[i] != ' ' && p[i] != '\0')
            return -1;
    *out = value;
    return 0;
}

/*
 * Returns 1 when the checksum of a tar header is right, otherwise 0. It has to
 * be octal text that ends inside its field, because npm reads on after it.
 */
static int checksum_fits(const unsigned char *h)
{
    uint64_t want;
    uint64_t sum = 0;
    if ((h[148] & 0x80u) || (h[155] >= '0' && h[155] <= '7') || read_number(h + 148, 8, &want) != 0)
        return 0;
    for (size_t i = 0; i < BLOCK; i++)
        sum += i >= 148 && i < 156 ? ' ' : h[i];
    return sum == want;
}

/*
 * Returns 1 when npm can read the number field of a tar header, otherwise 0:
 * text of any kind, or a binary number that is below 2^53 without its sign.
 */
static int npm_reads_number(const unsigned char *p, size_t len)
{
    if (!(p[0] & 0x80u))
        return 1;
    if (p[0] != 0x80u && p[0] != 0xFFu)
        return 0;
    unsigned char fill = p[0] == 0xFFu ? 0xFFu : 0;
    uint64_t value = fill ? UINT64_MAX : 0;
    for (size_t i = 1; i < len; i++) {
        if (len - i > 8 && p[i] != fill)
            return 0;
        value = value << 8 | p[i];
    }
    return (fill ? 0 - value : value) < UINT64_C(1) << 53;
}

/*
 * Returns 1 when a text field of a tar header, or a long name, is read the same
 * by npm: npm leaves out what follows a zero byte only up to the next line end.
 */
static int npm_ends_text(const unsigned char *p, size_t len)
{
    const unsigned char *zero = len > 0 ? memchr(p, '\0', len) : NULL;
    for (; zero != NULL && zero < p + len; zero++)
        if (*zero == '\n' || *zero == '\r' || *zero == 0xE2u)
            return 0;
    return 1;
}

/*
 * Returns NULL when npm takes the header h as the start of an entry, otherwise
 * what is wrong with it. npm passes over a header it does not like without a
 * word and reads the body as further headers, where files could hide.
 */
static const char *header_problem(const unsigned char *h)
{
    static const size_t numbers[][2] = {{100, 8}, {108, 8}, {116, 8}, {136, 12},
                                        {329, 8}, {337, 8}, {476, 12}, {488, 12}};
    int has_prefix = memcmp(h + 257, "ustar\0" "00", 8) == 0;
    size_t count = !has_prefix ? 4 : h[475] != '\0' ? 6 : 8;
    unsigned char type = h[156];
    for (size_t i = 0; i < count; i++)
        if (!npm_reads_number(h + numbers[i][0], numbers[i][1]))
            return "it is damaged: a header of the tar file is invalid";
    if (!npm_ends_text(h, 100) || !npm_ends_text(h + 157, 100)
        || (has_prefix && !npm_ends_text(h + 345, h[475] != '\0' ? 155 : 130)))
        return "a name in a header holds a zero byte";
    if (has_prefix && h[475] != '\0' && h[345] == '\0')
        return "a header has an empty folder name";
    if (type != 'x' && type != 'g' && (type == '1' || type == '2') != (h[157] != '\0'))
        return "a header has a link name where none belongs, or lacks one";
    return NULL;
}

/* Returns 1 when text of len bytes is valid UTF-8, otherwise 0. */
static int is_utf8(const unsigned char *p, size_t len)
{
    for (size_t i = 0; i < len;) {
        unsigned char c = p[i++];
        size_t more = c < 0x80u ? 0 : c < 0xE0u ? 1 : c < 0xF0u ? 2 : 3;
        if ((c >= 0x80u && c < 0xC2u) || c > 0xF4u || more > len - i)
            return 0;
        if (more > 1 && ((c == 0xE0u && p[i] < 0xA0u) || (c == 0xEDu && p[i] > 0x9Fu) || (c == 0xF0u && p[i] < 0x90u)
                         || (c == 0xF4u && p[i] > 0x8Fu)))
            return 0;
        for (; more > 0; more--)
            if ((p[i++] & 0xC0u) != 0x80u)
                return 0;
    }
    return 1;
}

/* Returns the malloc'd name a header itself gives its entry, prefix included, or NULL if memory runs out. */
static char *header_name(const unsigned char *h)
{
    char *name = copy_name(h, 100);
    if (name == NULL || memcmp(h + 257, "ustar\0" "00", 8) != 0 || h[345] == '\0')
        return name;
    char *prefix = copy_name(h + 345, h[475] != '\0' ? 155 : 130);
    size_t len = prefix != NULL ? strlen(prefix) + strlen(name) + 2 : 0;
    char *whole = prefix != NULL ? malloc(len) : NULL;
    if (whole != NULL)
        snprintf(whole, len, "%s/%s", prefix, name);
    free(prefix);
    free(name);
    return whole;
}

/*
 * Returns 1 when a value of a pax record holds a line end that npm, which reads
 * line by line, can take for the start of another record, otherwise 0.
 */
static int hides_record(const unsigned char *p, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        if (p[i] != '\n')
            continue;
        size_t next = i + 1;
        while (next < len && (p[next] <= ' ' || p[next] == '+' || p[next] >= 0x80u) && p[next] != '\n')
            next++;
        if (next < len && p[next] >= '0' && p[next] <= '9')
            return 1;
    }
    return 0;
}

/*
 * Reads the records of a pax header in t->body. A path, link path or size of an
 * entry's own header goes to the next entry; in a global header they are
 * refused, and so is every header that npm reads in another way.
 * Returns 0 on success, -1 when the header is invalid.
 */
static int read_pax(tar_reader *t, int global)
{
    const unsigned char *p = t->body.data;
    size_t left = t->body.len;
    while (left > 0 && p[left - 1] == '\0')
        left--;
    while (left > 0) {
        size_t len = 0;
        size_t i = 0;
        for (; i < left && i < 8 && p[i] >= '0' && p[i] <= '9'; i++)
            len = len * 10 + (size_t)(p[i] - '0');
        if (i == 0 || p[0] == '0' || i >= left || p[i] != ' ' || len > left || len < i + 3 || p[len - 1] != '\n')
            return fail(t, "a pax header is invalid");
        const unsigned char *key = p + i + 1;
        size_t text = len - i - 2;
        const unsigned char *equals = memchr(key, '=', text);
        if (equals == NULL)
            return fail(t, "a pax header is invalid");
        const unsigned char *value = equals + 1;
        size_t key_len = (size_t)(equals - key);
        size_t value_len = text - key_len - 1;
        int is_path = key_len == 4 && memcmp(key, "path", 4) == 0;
        int is_size = key_len == 4 && memcmp(key, "size", 4) == 0;
        int is_link = key_len == 8 && memcmp(key, "linkpath", 8) == 0;
        if (global && (is_path || is_size || is_link))
            return fail(t, "a global pax header renames or resizes files");
        if (hides_record(key, text))
            return fail(t, "a pax header holds a record inside another one");
        if ((is_path || is_link)
            && (memchr(value, '\0', value_len) != NULL || memchr(value, '\n', value_len) != NULL
                || !is_utf8(value, value_len)))
            return fail(t, "a file name holds a zero byte, a line end or invalid text");
        if (is_path) {
            free(t->next_name);
            t->next_name = copy_name(value, value_len);
            if (t->next_name == NULL)
                return fail(t, "out of memory");
        } else if (is_link) {
            t->has_next_link = 1;
        } else if (is_size) {
            uint64_t size = 0;
            if (value_len == 0 || value_len > 15)
                return fail(t, "a pax header is invalid");
            for (size_t d = 0; d < value_len; d++) {
                if (value[d] < '0' || value[d] > '9')
                    return fail(t, "a pax header is invalid");
                size = size * 10 + (uint64_t)(value[d] - '0');
            }
            t->next_size = size;
            t->has_next_size = 1;
        }
        p += len;
        left -= len;
    }
    return 0;
}

/* Puts what the body of the entry at hand was collected for in its place. Returns 0 on success, -1 on failure. */
static int finish_body(tar_reader *t)
{
    int rc = 0;
    if (t->body.failed)
        return fail(t, "out of memory");
    if (t->kind == BODY_KEEP) {
        archive_file file = {.size = t->body.len};
        file.data = take_bytes(&t->body, &file.size);
        if (file.data == NULL)
            return fail(t, "out of memory");
        unsigned char *exact = realloc(file.data, file.size ? file.size : 1);
        if (exact != NULL)
            file.data = exact;
        rc = archive_add(t->files, t->name, 1, file);
        if (rc != 0)
            free(file.data);
        if (rc < 0)
            return fail(t, "out of memory");
    } else if (t->kind == BODY_LONG_LINK) {
        t->has_next_link |= t->body.len > 0;
    } else if (t->kind == BODY_LONG_NAME && t->body.len > 0) {
        if (!npm_ends_text(t->body.data, t->body.len))
            return fail(t, "a file name holds a zero byte, a line end or invalid text");
        free(t->next_name);
        t->next_name = copy_name(t->body.data, t->body.len);
        if (t->next_name == NULL)
            return fail(t, "out of memory");
    } else if (t->kind == BODY_PAX || t->kind == BODY_PAX_GLOBAL) {
        rc = read_pax(t, t->kind == BODY_PAX_GLOBAL);
    }
    t->body.len = 0;
    t->kind = BODY_SKIP;
    free(t->name);
    t->name = NULL;
    return rc < 0 ? -1 : 0;
}

/* Returns 1 when name is package.json but for the case of its letters, which Windows and macOS do not tell apart. */
static int is_misspelt_manifest(const char *name)
{
    static const char manifest[] = "package.json";
    size_t i = 0;
    while (manifest[i] != '\0'
           && (name[i] == manifest[i] || (name[i] >= 'A' && name[i] <= 'Z' && name[i] + 32 == manifest[i])))
        i++;
    return manifest[i] == '\0' && name[i] == '\0' && strcmp(name, manifest) != 0;
}

/*
 * Returns NULL when npm puts a file called name (with the package's own folder
 * in front) in the same place on every system, otherwise what is wrong.
 */
static const char *name_problem(const char *name)
{
    size_t len = strlen(name);
    size_t folders = 0;
    for (size_t i = 0; i < len; i++)
        folders += name[i] == '/';
    if (memchr(name, '\\', len) != NULL)
        return "a file name holds a backslash, which only Windows takes for a folder";
    if (folders > ARCHIVE_MAX_TAR_DEPTH)
        return "a file lies more than 1,000 folders deep";
    if (len > 0 && name[len - 1] == '/')
        return "a file has the name of a folder";
    const char *rest = strchr(name, '/');
    while (rest != NULL && *rest == '/')
        rest++;
    int is_drive = rest != NULL && (*rest | 32) >= 'a' && (*rest | 32) <= 'z' && rest[1] == ':';
    if (is_drive || (rest != NULL && rest[0] == '?' && rest[1] == '/'))
        return "a file name starts with a drive";
    return NULL;
}

/*
 * Returns 1 when the file called name (with the package's own folder in
 * front), of size bytes, is wanted, 0 when it is not, and -1 when npm may put
 * it elsewhere or memory runs out.
 */
static int is_wanted(tar_reader *t, const char *name, uint64_t size)
{
    const char *problem = name_problem(name);
    if (problem != NULL)
        return fail(t, problem);
    archive probe = {0};
    int rc = archive_add(&probe, name, 1, (archive_file){0});
    int wanted = rc == 0 && t->wanted(t->context, probe.files[0].path, size);
    int misspelt = rc == 0 && is_misspelt_manifest(probe.files[0].path);
    archive_free(&probe);
    if (rc < 0)
        return fail(t, "a file name leads outside the package");
    if (misspelt)
        return fail(t, "its package.json is spelt with other letters");
    return wanted;
}

/* Starts the entry whose header is complete in t->header. Returns 0 on success, -1 on failure. */
static int start_entry(tar_reader *t)
{
    const unsigned char *h = t->header;
    unsigned char type = h[156];
    uint64_t size;
    size_t zero = 0;
    while (zero < BLOCK && h[zero] == 0)
        zero++;
    if (zero == BLOCK) {
        t->zero_blocks++;
        return 0;
    }
    t->zero_blocks = 0;
    if (!checksum_fits(h) || read_number(h + 124, 12, &size) != 0)
        return fail(t, "it is damaged: a header of the tar file is invalid");
    if (++t->entries > ARCHIVE_MAX_TAR_FILES)
        return fail(t, "it holds more than 500,000 entries");
    const char *problem = header_problem(h);
    if (problem != NULL)
        return fail(t, problem);

    int is_long = type == 'L' || type == 'N' || type == 'K';
    int is_note = type == 'x' || type == 'X' || type == 'g' || is_long;
    int is_normal = type == '\0' || (type >= '0' && type <= '7') || type == 'D';
    if (h[0] == '\0' && (!is_normal || t->next_name == NULL))
        return fail(t, "an entry has no name");
    if (is_note) {
        if (size > ARCHIVE_MAX_TAR_NOTE)
            return fail(t, "a name or pax header is larger than 1 MiB");
        if (t->has_next_size)
            return fail(t, "a pax header with a size is not followed by its file");
        t->kind = type == 'g' ? BODY_PAX_GLOBAL : !is_long ? BODY_PAX : type == 'K' ? BODY_LONG_LINK : BODY_LONG_NAME;
    } else {
        int is_file = type == '0' || type == '\0' || type == '7';
        if (is_normal && t->next_name != NULL) {
            t->name = t->next_name;
            t->next_name = NULL;
        } else {
            t->name = header_name(h);
        }
        if (t->name == NULL)
            return fail(t, "out of memory");
        size_t len = strlen(t->name);
        if (len == 0 || len > ARCHIVE_MAX_TAR_NAME)
            return fail(t, len == 0 ? "an entry has no name" : "a file name is longer than 4,096 bytes");
        if (t->has_next_link && type != '1' && type != '2')
            return fail(t, "a file that is not a link has a link name");
        int is_folder = type == '5' || (is_file && type != '7' && t->name[len - 1] == '/');
        if (t->has_next_size && is_normal)
            size = t->next_size;
        if (is_folder)
            size = 0;
        free(t->next_name);
        t->next_name = NULL;
        t->has_next_size = 0;
        t->has_next_link = 0;
        int wanted = is_file && !is_folder ? is_wanted(t, t->name, size) : 0;
        if (wanted < 0)
            return -1;
        t->kind = wanted ? BODY_KEEP : BODY_SKIP;
        if (wanted && (size > ARCHIVE_MAX_TAR_KEPT || t->kept + size + len > ARCHIVE_MAX_TAR_KEPT))
            return fail(t, "it holds more than 512 MiB of JavaScript");
        if (wanted)
            t->kept += size + len;
    }
    if (size > ARCHIVE_MAX_TAR_STREAM)
        return fail(t, "it unpacks to more than 4 GiB");
    t->left = size;
    t->padding = (size_t)((BLOCK - size % BLOCK) % BLOCK);
    return size == 0 ? finish_body(t) : 0;
}

/* byte_sink that reads a tar stream into a tar_reader. */
static int read_tar(void *context, const unsigned char *data, size_t len)
{
    tar_reader *t = context;
    t->stream += len;
    if (t->stream > ARCHIVE_MAX_TAR_STREAM)
        return fail(t, "it unpacks to more than 4 GiB");
    while (len > 0) {
        size_t n;
        if (t->zero_blocks >= 2) {
            for (n = 0; n < len; n++)
                if (data[n] != 0)
                    return fail(t, "it holds data after its end");
        } else if (t->left > 0) {
            n = t->left < len ? (size_t)t->left : len;
            if (t->kind != BODY_SKIP)
                push_text(&t->body, data, n);
            t->left -= n;
            if (t->left == 0 && finish_body(t) != 0)
                return -1;
        } else if (t->padding > 0) {
            n = t->padding < len ? t->padding : len;
            t->padding -= n;
        } else {
            n = BLOCK - t->have < len ? BLOCK - t->have : len;
            memcpy(t->header + t->have, data, n);
            t->have += n;
            if (t->have == BLOCK) {
                t->have = 0;
                if (start_entry(t) != 0)
                    return -1;
            }
        }
        data += n;
        len -= n;
    }
    return 0;
}

/* Returns how long the gzip header at p is, or 0 when there is none or it is cut off. */
static size_t gzip_header(const unsigned char *p, size_t len)
{
    if (len < 10 || p[0] != 0x1F || p[1] != 0x8B || p[2] != 8 || (p[3] & 0xE0u) != 0)
        return 0;
    size_t at = 10;
    if (p[3] & 4u) {
        if (len - at < 2)
            return 0;
        at += 2u + (size_t)(p[at] | p[at + 1] << 8);
    }
    for (unsigned flag = 8; flag <= 16; flag *= 2) {
        if (!(p[3] & flag))
            continue;
        while (at < len && p[at] != 0)
            at++;
        at++;
    }
    if (p[3] & 2u)
        at += 2;
    return at < len ? at : 0;
}

/* What a gzip member unpacks to, on its way to the tar reader: its CRC-32 and size so far. */
typedef struct {
    tar_reader *tar;
    uint32_t crc;
    uint32_t size;
} gzip_member;

/* byte_sink that checks a gzip member's bytes and passes them on to its tar_reader. */
static int read_member(void *context, const unsigned char *data, size_t len)
{
    gzip_member *m = context;
    m->crc = crc32_bytes(m->crc, data, len);
    m->size += (uint32_t)len;
    return read_tar(m->tar, data, len);
}

/* Unpacks every gzip member of data[0..len) into t. Returns 0 on success, -1 on failure. */
static int read_gzip(tar_reader *t, const unsigned char *data, size_t len)
{
    size_t at = 0;
    while (len - at >= 2 && data[at] == 0x1F && data[at + 1] == 0x8B) {
        gzip_member member = {.tar = t};
        size_t head = gzip_header(data + at, len - at);
        size_t used = 0;
        if (head == 0)
            return fail(t, "its gzip header is invalid");
        at += head;
        if (inflate_bytes(data + at, len - at, &used, read_member, &member) != INFLATE_OK)
            return fail(t, "it is damaged: its gzip data is invalid or cut off");
        at += used;
        if (len - at < 8)
            return fail(t, "it is damaged: its gzip data is invalid or cut off");
        uint32_t crc = 0;
        uint32_t size = 0;
        for (unsigned i = 0; i < 4; i++) {
            crc |= (uint32_t)data[at + i] << (8 * i);
            size |= (uint32_t)data[at + 4 + i] << (8 * i);
        }
        at += 8;
        if (crc != member.crc || size != member.size)
            return fail(t, "it is damaged: its checksum is wrong");
    }
    for (; at < len; at++)
        if (data[at] != 0)
            return fail(t, "it holds data after its end");
    return 0;
}

/*
 * Reads the file at path whole when it is not larger than ARCHIVE_MAX_TGZ.
 * Returns NULL on failure (with a message).
 */
static unsigned char *read_package_file(const char *path, size_t *len)
{
    FILE *f = fopen(path, "rb");
    long size = -1;
    if (f != NULL && fseek(f, 0, SEEK_END) == 0)
        size = ftell(f);
    if (f != NULL)
        fclose(f);
    if (f == NULL) {
        complain("%s: %s", path, strerror(errno));
        return NULL;
    }
    if (size < 0 || (unsigned long)size > ARCHIVE_MAX_TGZ) {
        complain("%s: the package file is larger than 512 MiB", path);
        return NULL;
    }
    unsigned char *data = read_file(path, len);
    if (data == NULL)
        complain("%s: %s", path, strerror(errno));
    return data;
}

int archive_open_tgz(archive *a, const char *path, file_filter wanted, void *context)
{
    *a = (archive){0};
    size_t len = 0;
    unsigned char *data = read_package_file(path, &len);
    if (data == NULL)
        return -1;
    tar_reader *t = calloc(1, sizeof *t);
    if (t == NULL) {
        complain("%s: out of memory", path);
        free(data);
        return -1;
    }
    t->files = a;
    t->wanted = wanted;
    t->context = context;
    int is_gzip = len >= 2 && data[0] == 0x1F && data[1] == 0x8B;
    int rc = is_gzip ? read_gzip(t, data, len) : read_tar(t, data, len);
    if (rc == 0 && (t->left > 0 || t->have > 0))
        rc = fail(t, "it is cut off");
    if (rc == 0 && t->entries == 0)
        rc = fail(t, "it holds no files");
    free(data);
    if (rc != 0) {
        complain("%s: the package file cannot be read: %s", path, t->problem);
        archive_free(a);
    }
    archive_sort(a);
    a->work = t->stream + len;
    free(t->body.data);
    free(t->name);
    free(t->next_name);
    free(t);
    return rc;
}
