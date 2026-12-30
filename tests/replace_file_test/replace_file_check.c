#define _XOPEN_SOURCE 700

#include "platform.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <direct.h>
#define make_folder(path) _mkdir(path)
#else
#include <sys/stat.h>
#include <unistd.h>
#define make_folder(path) mkdir(path, 0777)
#endif

#define LARGE ((size_t)3 << 20)

static int failures;

/* Prints one PASS or FAIL line and counts a failure. */
static void check(const char *name, int ok)
{
    printf("%s %s\n", ok ? "PASS" : "FAIL", name);
    failures += !ok;
}

/* Returns 1 when the file at path holds exactly the len bytes at data, otherwise 0. */
static int holds(const char *path, const void *data, size_t len)
{
    char *found = malloc(len + 1);
    FILE *in = fopen(path, "rb");
    size_t n = in != NULL && found != NULL ? fread(found, 1, len + 1, in) : 0;
    int same = in != NULL && found != NULL && n == len && memcmp(found, data, len) == 0;
    if (in != NULL)
        fclose(in);
    free(found);
    return same;
}

/*
 * Stores in path the name of a file in folder that is so long that little fits behind it: 245 characters, on Windows with
 * the folders before it. Returns 1, or 0 when there is no room for one.
 */
static int long_name(char *path, size_t size, const char *folder)
{
    size_t before = 0;
#ifdef _WIN32
    char full[600];
    before = _fullpath(full, folder, sizeof full) != NULL ? strlen(full) + 1 : 245;
#endif
    if (before + 1 > 245)
        return 0;
    int n = snprintf(path, size, "%s/", folder);
    memset(path + n, 'n', 245 - before);
    path[(size_t)n + 245 - before] = '\0';
    return 1;
}

/* replace_file_check: replaces files in the folder given as the only argument, which must exist, and tries what must fail. */
int main(int argc, char **argv)
{
    char file[600], part[640], folder[600], missing[600], longest[1200];
    char *large = malloc(LARGE);
    if (argc != 2 || large == NULL)
        return 2;
    snprintf(file, sizeof file, "%s/file.bin", argv[1]);
    snprintf(part, sizeof part, "%s.part", file);
    snprintf(folder, sizeof folder, "%s/folder.bin", argv[1]);
    snprintf(missing, sizeof missing, "%s/no such folder/file.bin", argv[1]);
    for (size_t i = 0; i < LARGE; i++)
        large[i] = (char)(i * 31 >> 3);
    remove(file);
    FILE *own = fopen(part, "wb");
    if (own != NULL) {
        fputs("own", own);
        fclose(own);
    }
    check("a new file is written", replace_file(file, "first", 5) == 0 && holds(file, "first", 5));
    check("it is replaced by a larger one", replace_file(file, large, LARGE) == 0 && holds(file, large, LARGE));
    check("and by a smaller one", replace_file(file, "second", 6) == 0 && holds(file, "second", 6));
    check("an empty file is written", replace_file(file, "", 0) == 0 && holds(file, "", 0));
    check("a file that somebody has beside it stays as it is", holds(part, "own", 3) && remove(part) == 0);
    errno = 0;
    check("a folder that is missing is an error", replace_file(missing, "x", 1) == -1 && errno != 0);
    if (long_name(longest, sizeof longest, argv[1])) {
        check("a file with a very long name is written", replace_file(longest, "long", 4) == 0 && holds(longest, "long", 4));
        check("and replaced", replace_file(longest, "again", 5) == 0 && holds(longest, "again", 5) && remove(longest) == 0);
    }
    make_folder(folder);
    errno = 0;
    check("a folder is not replaced", replace_file(folder, "new", 3) == -1 && errno != 0 && path_type(folder) == PATH_DIR);
    char **names = NULL;
    size_t count = 0, parts = 0;
    int listed = list_dir(argv[1], &names, &count) == 0;
    for (size_t i = 0; i < count; i++)
        parts += strstr(names[i], ".part") != NULL;
    check("nothing is left beside them", listed && parts == 0);
    free_names(names, count);
#ifdef _WIN32
    check("a device is written in place", replace_file("NUL", "x", 1) == 0);
#else
    char link[600];
    snprintf(link, sizeof link, "%s/link.bin", argv[1]);
    remove(link);
    check("a link is followed and stays a link", symlink("file.bin", link) == 0 && replace_file(link, "through", 7) == 0
          && is_link(link) && holds(file, "through", 7));
    remove(link);
    check("a device is written in place", replace_file("/dev/null", "x", 1) == 0 && path_type("/dev/null") == PATH_OTHER);
#endif
    replace_file(file, "last", 4);
    free(large);
    printf(failures ? "%d FAILED\n" : "ALL PASS\n", failures);
    return failures != 0;
}
