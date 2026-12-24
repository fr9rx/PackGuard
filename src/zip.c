#include "archive.h"
#include "inflate.h"
#include "message.h"

#include <errno.h>
#include <limits.h>
#include <stdlib.h>
#include <string.h>

#define END_SIZE       22u
#define ENTRY_SIZE     46u
#define LOCAL_SIZE     30u
#define MAX_COMMENT    65535u
#define CRYPT_HEADER   12u
#define FLAG_ENCRYPTED 0x0001u
#define FLAG_LATE_CRC  0x0008u
#define FLAG_PATCH     0x0020u
#define FLAG_STRONG    0x0040u
#define FLAG_HIDDEN    0x2000u

/* The three keys of the classic zip encryption. */
typedef struct {
    uint32_t key[3];
} zip_keys;

/* Where unpacked bytes go: a buffer of a known size, and how much of it is filled. */
typedef struct {
    unsigned char *data;
    size_t len;
    size_t size;
} fixed_buffer;

/* Returns the 16-bit little-endian number at p. */
static uint16_t le16(const unsigned char *p)
{
    return (uint16_t)(p[0] | p[1] << 8);
}

/* Returns the 32-bit little-endian number at p. */
static uint32_t le32(const unsigned char *p)
{
    return (uint32_t)le16(p) | (uint32_t)le16(p + 2) << 16;
}

/* Reads len bytes at offset of f into out. Returns 0 on success, -1 otherwise. */
static int read_at(FILE *f, size_t offset, unsigned char *out, size_t len)
{
    if (offset > LONG_MAX || fseek(f, (long)offset, SEEK_SET) != 0)
        return -1;
    return fread(out, 1, len, f) == len ? 0 : -1;
}

/* Mixes one plain byte into the keys. */
static void update_keys(zip_keys *k, unsigned char plain)
{
    k->key[0] = crc32_step(k->key[0], plain);
    k->key[1] = (k->key[1] + (k->key[0] & 0xFFu)) * 134775813u + 1u;
    k->key[2] = crc32_step(k->key[2], (unsigned char)(k->key[1] >> 24));
}

/* Decrypts len bytes of data in place, going on from the state of the keys. */
static void decrypt(zip_keys *k, unsigned char *data, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        uint32_t t = (k->key[2] | 2u) & 0xFFFFu;
        data[i] ^= (unsigned char)((t * (t ^ 1u)) >> 8);
        update_keys(k, data[i]);
    }
}

/* byte_sink that appends to a fixed_buffer and stops when the data is larger than announced. */
static int fill_buffer(void *context, const unsigned char *data, size_t len)
{
    fixed_buffer *b = context;
    if (len > b->size - b->len)
        return -1;
    memcpy(b->data + b->len, data, len);
    b->len += len;
    return 0;
}

/*
 * Finds the end record of the zip f of size bytes and reads the list of files
 * it points to into a malloc'd buffer of *len bytes, with *entries of them.
 * Returns NULL on failure (with a message naming name).
 */
static unsigned char *read_directory(FILE *f, size_t size, const char *name, size_t *len, size_t *entries)
{
    size_t tail_len = size < END_SIZE + MAX_COMMENT ? size : END_SIZE + MAX_COMMENT;
    unsigned char *tail = malloc(tail_len ? tail_len : 1);
    unsigned char *list = NULL;
    size_t end = SIZE_MAX;
    if (tail == NULL) {
        complain("%s: out of memory", name);
        return NULL;
    }
    if (tail_len >= END_SIZE && read_at(f, size - tail_len, tail, tail_len) == 0)
        for (size_t i = tail_len - END_SIZE + 1; i-- > 0 && end == SIZE_MAX;)
            if (le32(tail + i) == 0x06054B50u && le16(tail + i + 20) == tail_len - i - END_SIZE)
                end = i;
    if (end == SIZE_MAX) {
        complain("%s: not a zip file, or its end is missing", name);
        goto done;
    }
    const unsigned char *record = tail + end;
    size_t end_at = size - tail_len + end;
    size_t list_len = le32(record + 12);
    size_t list_at = le32(record + 16);
    *entries = le16(record + 10);
    if (*entries == 0xFFFFu || list_len == 0xFFFFFFFFu || list_at == 0xFFFFFFFFu) {
        complain("%s: zip64 files are not supported", name);
        goto done;
    }
    if (le16(record + 4) != 0 || le16(record + 6) != 0 || le16(record + 8) != *entries) {
        complain("%s: zip files in several parts are not supported", name);
        goto done;
    }
    if (list_len > end_at || list_at != end_at - list_len) {
        complain("%s: the zip file is damaged: its list of files is not where it should be", name);
        goto done;
    }
    list = malloc(list_len ? list_len : 1);
    if (list == NULL) {
        complain("%s: out of memory", name);
    } else if (read_at(f, list_at, list, list_len) != 0) {
        complain("%s: the list of files cannot be read", name);
        free(list);
        list = NULL;
    }
    *len = list_len;

done:
    free(tail);
    return list;
}

/*
 * Returns what is wrong with a file as the zip lists it, for a message, or
 * NULL when this program can read it.
 */
static const char *entry_problem(const archive_file *file, const char *name, size_t name_len, size_t disk)
{
    size_t head = file->flags & FLAG_ENCRYPTED ? CRYPT_HEADER : 0;
    if (memchr(name, '\0', name_len) != NULL)
        return "its name holds a zero byte";
    if (name[0] == '/' || name[0] == '\\' || (name_len > 1 && name[1] == ':'))
        return "its name is an absolute path";
    if (file->flags & (FLAG_STRONG | FLAG_HIDDEN | FLAG_PATCH))
        return "it uses an encryption or format that is not supported";
    if (file->method == 99)
        return "AES encryption is not supported, only the classic zip password";
    if (file->method != 0 && file->method != 8)
        return "its compression method is not supported, only deflate and stored";
    if (file->size == 0xFFFFFFFFu || file->packed == 0xFFFFFFFFu || file->offset == 0xFFFFFFFFu || disk != 0)
        return "zip64 and zips in parts are not supported";
    if (file->size > ARCHIVE_MAX_ZIP_FILE)
        return "it is larger than 256 MiB";
    if (file->packed < head || (file->method == 0 && file->packed - head != file->size))
        return "its sizes do not fit together";
    return NULL;
}

/*
 * Appends the entries files listed in list[0..len) of zip number zip to a and
 * adds their sizes to *total.
 * Returns 0 on success, -1 on failure (with a message).
 */
static int add_entries(archive *a, size_t zip, const unsigned char *list, size_t len, size_t entries,
                       uint64_t *total)
{
    const char *zip_name = a->zip_names[zip];
    size_t at = 0;
    for (size_t i = 0; i < entries; i++) {
        if (len - at < ENTRY_SIZE || le32(list + at) != 0x02014B50u) {
            complain("%s: the zip file is damaged: file %zu of its list is missing", zip_name, i + 1);
            return -1;
        }
        const unsigned char *e = list + at;
        size_t name_len = le16(e + 28);
        size_t rest = name_len + le16(e + 30) + le16(e + 32);
        if (len - at - ENTRY_SIZE < rest || name_len == 0) {
            complain("%s: the zip file is damaged: file %zu of its list is cut off", zip_name, i + 1);
            return -1;
        }
        archive_file file = {.zip = zip, .flags = le16(e + 8), .method = le16(e + 10), .time = le16(e + 12),
                             .crc = le32(e + 16), .packed = le32(e + 20), .size = le32(e + 24),
                             .offset = le32(e + 42)};
        const char *raw_name = (const char *)e + ENTRY_SIZE;
        at += ENTRY_SIZE + rest;
        if (raw_name[name_len - 1] == '/')
            continue;
        const char *problem = entry_problem(&file, raw_name, name_len, le16(e + 34));
        if (problem != NULL) {
            complain("%s: %.*s: %s", zip_name, (int)name_len, raw_name, problem);
            return -1;
        }
        *total += file.size;
        if (a->count >= ARCHIVE_MAX_ZIP_FILES || *total > ARCHIVE_MAX_ZIP_TOTAL) {
            complain("%s: too much data: at most %u files and 8 GiB are read from zips", zip_name,
                     ARCHIVE_MAX_ZIP_FILES);
            return -1;
        }
        char *name = malloc(name_len + 1);
        int rc = -1;
        if (name != NULL) {
            memcpy(name, raw_name, name_len);
            name[name_len] = '\0';
            rc = archive_add(a, name, 0, file);
            free(name);
        }
        if (rc < 0) {
            complain("%s: %.*s: its name leads outside the zip, or memory ran out", zip_name, (int)name_len,
                     raw_name);
            return -1;
        }
    }
    if (at != len) {
        complain("%s: the zip file is damaged: its list holds more than %zu files", zip_name, entries);
        return -1;
    }
    return 0;
}

/* Returns the size of the open file f, or -1 when it cannot be told or is over 2 GiB. */
static long file_size(FILE *f)
{
    if (fseek(f, 0, SEEK_END) != 0)
        return -1;
    return ftell(f);
}

/* Returns a malloc'd copy of text, or NULL if memory runs out. */
static char *copy_text(const char *text)
{
    size_t len = strlen(text) + 1;
    char *copy = malloc(len);
    if (copy != NULL)
        memcpy(copy, text, len);
    return copy;
}

int archive_open_zips(archive *a, char *const *paths, size_t count, const char *password)
{
    *a = (archive){0};
    if (count > ARCHIVE_MAX_ZIPS) {
        complain("at most %u zip files can be read at once", ARCHIVE_MAX_ZIPS);
        return -1;
    }
    a->zips = calloc(count ? count : 1, sizeof *a->zips);
    a->zip_names = calloc(count ? count : 1, sizeof *a->zip_names);
    a->password = copy_text(password);
    if (a->zips == NULL || a->zip_names == NULL || a->password == NULL) {
        complain("out of memory");
        archive_free(a);
        return -1;
    }
    uint64_t total = 0;
    for (size_t i = 0; i < count; i++) {
        int rc = -1;
        a->zip_count = i + 1;
        a->zip_names[i] = copy_text(paths[i]);
        a->zips[i] = a->zip_names[i] != NULL ? fopen(paths[i], "rb") : NULL;
        if (a->zips[i] == NULL) {
            complain("%s: %s", paths[i], strerror(errno));
        } else {
            long size = file_size(a->zips[i]);
            size_t len = 0;
            size_t entries = 0;
            unsigned char *list = NULL;
            if (size < 0)
                complain("%s: cannot be read, or is larger than 2 GiB", paths[i]);
            else
                list = read_directory(a->zips[i], (size_t)size, paths[i], &len, &entries);
            if (list != NULL)
                rc = add_entries(a, i, list, len, entries, &total);
            free(list);
        }
        if (rc != 0) {
            archive_free(a);
            return -1;
        }
    }
    archive_sort(a);
    return 0;
}

/*
 * Reads the packed bytes of file into a malloc'd buffer and decrypts them.
 * *skip receives how many bytes at its start belong to the encryption.
 * Returns NULL on failure (with a message).
 */
static unsigned char *read_packed(const archive *a, const archive_file *file, size_t *skip)
{
    FILE *f = a->zips[file->zip];
    const char *zip_name = a->zip_names[file->zip];
    unsigned char local[LOCAL_SIZE];
    unsigned char *packed = malloc(file->packed ? file->packed : 1);
    *skip = 0;
    if (packed == NULL) {
        complain("%s: %s: out of memory", zip_name, file->path);
        return NULL;
    }
    if (read_at(f, file->offset, local, sizeof local) != 0 || le32(local) != 0x04034B50u
        || read_at(f, file->offset + LOCAL_SIZE + le16(local + 26) + le16(local + 28), packed, file->packed) != 0) {
        complain("%s: %s: the zip file is damaged: the file is not where the list says", zip_name, file->path);
        free(packed);
        return NULL;
    }
    if (!(file->flags & FLAG_ENCRYPTED))
        return packed;
    zip_keys keys = {{0x12345678u, 0x23456789u, 0x34567890u}};
    for (const char *p = a->password; *p != '\0'; p++)
        update_keys(&keys, (unsigned char)*p);
    decrypt(&keys, packed, file->packed);
    unsigned char check = (unsigned char)(file->flags & FLAG_LATE_CRC ? file->time >> 8 : file->crc >> 24);
    if (packed[CRYPT_HEADER - 1] != check) {
        complain("%s: %s: wrong password (see --zip-password)", zip_name, file->path);
        free(packed);
        return NULL;
    }
    *skip = CRYPT_HEADER;
    return packed;
}

unsigned char *archive_read(const archive *a, size_t index, size_t *len)
{
    const archive_file *file = &a->files[index];
    fixed_buffer out = {malloc(file->size ? file->size : 1), 0, file->size};
    if (out.data == NULL) {
        complain("%s: out of memory", file->path);
        return NULL;
    }
    *len = file->size;
    if (file->data != NULL) {
        memcpy(out.data, file->data, file->size);
        return out.data;
    }
    if (a->zip_count == 0)
        return out.data;
    size_t skip;
    unsigned char *packed = read_packed(a, file, &skip);
    if (packed == NULL) {
        free(out.data);
        return NULL;
    }
    int ok;
    if (file->method == 0) {
        ok = fill_buffer(&out, packed + skip, file->packed - skip) == 0;
    } else {
        size_t used = 0;
        ok = inflate_bytes(packed + skip, file->packed - skip, &used, fill_buffer, &out) == INFLATE_OK;
    }
    free(packed);
    if (!ok || out.len != file->size || crc32_bytes(0, out.data, out.len) != file->crc) {
        complain("%s: %s: the file is damaged, or the password is wrong", a->zip_names[file->zip], file->path);
        free(out.data);
        return NULL;
    }
    return out.data;
}
