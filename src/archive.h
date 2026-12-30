#ifndef PACKGUARD_ARCHIVE_H
#define PACKGUARD_ARCHIVE_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#define ARCHIVE_MAX_ZIPS       256u
#define ARCHIVE_MAX_ZIP_FILES  2000000u
#define ARCHIVE_MAX_ZIP_FILE   (256u << 20)
#define ARCHIVE_MAX_ZIP_TOTAL  (UINT64_C(8) << 30)
#define ARCHIVE_MAX_TGZ        (512u << 20)
#define ARCHIVE_MAX_TAR_STREAM (UINT64_C(4) << 30)
#define ARCHIVE_MAX_TAR_FILES  500000u
#define ARCHIVE_MAX_TAR_KEPT   (UINT64_C(512) << 20)
#define ARCHIVE_MAX_TAR_NOTE   (1u << 20)
#define ARCHIVE_MAX_TAR_NAME   4096u
#define ARCHIVE_MAX_TAR_DEPTH  1000u

/* One file of an archive: its name, its size, and its bytes (tar) or where a zip holds them. */
typedef struct {
    char *path;
    size_t size;
    size_t order;
    unsigned char *data;
    size_t zip;
    size_t offset;
    size_t packed;
    uint32_t crc;
    uint16_t flags;
    uint16_t method;
    uint16_t time;
} archive_file;

/* The files of one or more archives in the order a folder walk meets them, the zips they are read from, or what a tar took to read. */
typedef struct {
    archive_file *files;
    size_t count;
    size_t cap;
    uint64_t work;
    FILE **zips;
    char **zip_names;
    size_t zip_count;
    char *password;
} archive;

/*
 * Lists the files of the zip files named by paths, as if all of them were
 * unpacked into one folder one after another: a name that comes twice stands
 * for its last file. Nothing is unpacked yet, and the zips stay open until
 * archive_free(). password opens files that use the classic zip encryption.
 *
 * Supported are stored and deflated files, plain or with that encryption.
 * Any other method or encryption, zip64, zips in parts, names that are
 * absolute or lead outside, damage, and more or larger files than the
 * ARCHIVE_MAX_ZIP limits give an error.
 *
 * Returns 0 on success, -1 on failure (with a message on stderr); a is then
 * empty.
 */
int archive_open_zips(archive *a, char *const *paths, size_t count, const char *password);

/* Says for archive_open_tgz() whether to keep the file called name, of size bytes: 1 to keep it, 0 to leave it out. */
typedef int (*file_filter)(void *context, const char *name, uint64_t size);

/*
 * Reads the npm package file at path, a tar file with or without gzip, into
 * memory. As npm does when it installs one, it takes the first folder off
 * every name, leaves out links and entries directly at the top, and lets the
 * last entry with a name win. wanted() is asked with context about every file,
 * in the order of the archive, and only files it accepts keep their bytes and
 * are listed. a->work gets the bytes of the package file and all that they unpack
 * to, which is what reading it once more costs.
 *
 * Damage, names that lead outside the package and more data than the
 * ARCHIVE_MAX_TAR limits give an error, so that a package that cannot be read
 * in full is never judged on a part. So does everything that npm itself would
 * skip without a word, or read or place differently on another system: headers
 * it does not accept, odd pax records, backslashes and drives in file names,
 * and a package.json spelt with capitals.
 *
 * Returns 0 on success, -1 on failure (with a message on stderr); a is then
 * empty.
 */
int archive_open_tgz(archive *a, const char *path, file_filter wanted, void *context);

/*
 * Returns a malloc'd copy of the bytes of file index and stores their number
 * in *len. A file of a zip is unpacked now and checked against its size and
 * CRC-32. Main thread only. Returns NULL on failure (with a message on
 * stderr).
 */
unsigned char *archive_read(const archive *a, size_t index, size_t *len);

/* Frees everything a holds, closes its zips and leaves it empty. */
void archive_free(archive *a);

/*
 * Appends a file with the given name to a. The name is split at '/', empty
 * parts and "." are left out, and the first skip parts are taken off before
 * that. Takes over file.data on success.
 *
 * Returns 0 when the file was added, 1 when nothing of the name is left, and
 * -1 when a part is ".." or memory runs out.
 */
int archive_add(archive *a, const char *name, size_t skip, archive_file file);

/*
 * Sorts the files of a in the order collect_files() walks a folder with the
 * same content, and keeps the last added one of each name.
 */
void archive_sort(archive *a);

/* Returns the index of the file called name in a, whose files archive_sort() has sorted, or SIZE_MAX without one. */
size_t archive_find(const archive *a, const char *name);

#endif
