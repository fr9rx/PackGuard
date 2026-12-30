#include "facts.h"

#include "manifest.h"

#include <stdlib.h>
#include <string.h>

#define BIT(fact)     (UINT64_C(1) << (fact))
#define README_LEAST  200u
#define HIGH_VERSION  90

#define FACTS(X)                                                                                                              \
    X(HOOK_JS, "package.install_runs_code") X(HOOK_OTHER, "package.install_runs_command")                                     \
    X(NO_REPOSITORY, "package.no_repository") X(NO_DESCRIPTION, "package.no_description") X(NO_LICENSE, "package.no_license") \
    X(NO_README, "package.no_readme") X(FILES_3, "package.up_to_3_files") X(FILES_8, "package.up_to_8_files")                 \
    X(BYTES_5K, "package.under_5_kb") X(BYTES_50K, "package.under_50_kb") X(BYTES_1M, "package.over_1_mb")                    \
    X(NO_DEPENDENCIES, "package.no_dependencies") X(VERSION_HIGH, "package.version_over_90")                                  \
    X(VERSION_FIRST, "package.version_1.0.0") X(VERSION_0, "package.version_0") X(HAS_PROGRAM, "package.has_program")         \
    X(NO_MAIN, "package.no_main_file") X(NO_TEST, "package.empty_test") X(HAS_BUILD, "package.has_build")                     \
    X(HAS_DEV, "package.has_dev_dependencies") X(NO_AUTHOR, "package.no_author") X(HAS_TYPES, "package.has_types")            \
    X(HAS_TESTS, "package.has_tests") X(NO_KEYWORDS, "package.no_keywords") X(HAS_NATIVE, "package.has_native_file")          \
    X(HAS_SHELL, "package.has_shell_file") X(HAS_DIST, "package.has_built_folder") X(SCOPED, "package.scoped")                \
    X(ONE_SCRIPT, "package.one_js_file")

#define AS_ENUM(name, text) name,
#define AS_TEXT(name, text) text,

enum { FACTS(AS_ENUM) FACT_COUNT };

_Static_assert(FACT_COUNT <= 64, "a map has 64 bits for facts");

static const char *const fact_names[] = {FACTS(AS_TEXT)};

static const char *const native_endings[] = {".node", ".exe", ".dll", ".so", ".dylib", ".bin", ".scr", NULL};
static const char *const shell_endings[] = {".sh", ".bat", ".cmd", ".ps1", ".vbs", NULL};
static const char *const script_endings[] = {".js", ".cjs", ".mjs", NULL};
static const char *const type_endings[] = {".d.ts", NULL};
static const char *const built_folders[] = {"dist/", "lib/", "build/", NULL};
static const char *const test_folders[] = {"test/", "tests/", "__test/", "__tests/", "test__/", "tests__/", "__test__/", "__tests__/", NULL};

/* What the names and sizes of the files of a package add up to. */
typedef struct {
    size_t files;
    size_t scripts;
    uint64_t bytes;
    uint64_t readme;
    uint64_t facts;
} file_sums;

/* Returns c in lower case when it is a capital ASCII letter, otherwise c. */
static char fold(char c)
{
    return c >= 'A' && c <= 'Z' ? (char)(c + 32) : c;
}

/* Returns 1 when text starts with start, which is in lower case, with any_case set whatever the case of its letters. */
static int starts_with(const char *text, const char *start, int any_case)
{
    for (; *start != '\0'; text++, start++)
        if ((any_case ? fold(*text) : *text) != *start)
            return 0;
    return 1;
}

/* Returns 1 when text starts with one of list, which NULL ends. */
static int starts_with_any(const char *text, const char *const *list)
{
    for (; *list != NULL; list++)
        if (starts_with(text, *list, 0))
            return 1;
    return 0;
}

/* Returns 1 when name ends in one of list, which NULL ends, with any_case set whatever the case of its letters. */
static int ends_in(const char *name, const char *const *list, int any_case)
{
    size_t len = strlen(name);
    for (; *list != NULL; list++) {
        size_t n = strlen(*list);
        if (len >= n && starts_with(name + len - n, *list, any_case))
            return 1;
    }
    return 0;
}

/* Returns 1 when a folder or a file of the path name is called as tests are, otherwise 0. */
static int is_test(const char *name)
{
    if (strstr(name, ".test.") != NULL || strstr(name, ".spec.") != NULL)
        return 1;
    for (const char *part = name; part != NULL; part = strchr(part, '/')) {
        part += *part == '/';
        if (starts_with_any(part, test_folders))
            return 1;
    }
    return 0;
}

/* Returns 1 when the file called name belongs to the package itself, otherwise 0. */
static int is_own_file(const char *name)
{
    return !starts_with(name, "node_modules/", 0) && strstr(name, "/node_modules/") == NULL && !starts_with(name, "package_info-", 0);
}

/* Returns what the names and sizes of the files say. */
static file_sums sum_files(const name_list *names)
{
    file_sums sums = {0};
    for (size_t i = 0; i < names->count; i++) {
        const char *name = names->items[i].name;
        uint64_t size = names->items[i].size;
        if (!is_own_file(name))
            continue;
        sums.files++;
        sums.bytes += size;
        sums.scripts += (size_t)ends_in(name, script_endings, 0);
        if (starts_with(name, "readme", 1) && (name[6] == '.' || name[6] == '\0') && size > sums.readme)
            sums.readme = size;
        sums.facts |= ends_in(name, type_endings, 0) ? BIT(HAS_TYPES) : 0;
        sums.facts |= ends_in(name, native_endings, 1) ? BIT(HAS_NATIVE) : 0;
        sums.facts |= ends_in(name, shell_endings, 1) ? BIT(HAS_SHELL) : 0;
        sums.facts |= starts_with_any(name, built_folders) ? BIT(HAS_DIST) : 0;
        sums.facts |= is_test(name) ? BIT(HAS_TESTS) : 0;
    }
    return sums;
}

/*
 * Stores in *text the string called name in the object section of a package.json, or in the package.json itself when section is
 * NULL, ending in a zero byte, and NULL when there is none or it is empty. Returns 0, or -1 when memory runs out.
 */
static int read_string(const unsigned char *manifest, size_t len, const char *section, const char *name, char **text)
{
    unsigned char *found;
    size_t found_len;
    string_ends ends;
    *text = NULL;
    if (manifest_strings(manifest, len, section, &name, 1, &found, &found_len, &ends) != 0)
        return -1;
    if (found_len > 0) {
        found[found_len - 1] = '\0';
        *text = (char *)found;
    } else {
        free(found);
    }
    return 0;
}

/* Returns 1 when command starts node or bun, otherwise 0. */
static int runs_script(const char *command)
{
    command += strspn(command, " \t\r\n");
    size_t len = starts_with(command, "node", 0) ? 4 : starts_with(command, "bun", 0) ? 3 : 0;
    return len > 0 && command[len] != '\0' && strchr(" \t\r\n", command[len]) != NULL;
}

/* Adds to *facts what the strings of a package.json say: its install scripts, test, build, version and name. Returns 0 or -1. */
static int add_strings(uint64_t *facts, const unsigned char *manifest, size_t len)
{
    enum { HOOKS = 3, TEST = HOOKS, BUILD, VERSION, NAME, STRINGS };
    static const char *const names[STRINGS] = {"preinstall", "install", "postinstall", "test", "build", "version", "name"};
    for (int i = 0; i < STRINGS; i++) {
        char *text;
        if (read_string(manifest, len, i < VERSION ? "scripts" : NULL, names[i], &text) != 0)
            return -1;
        if (text == NULL)
            continue;
        if (i < HOOKS)
            *facts |= runs_script(text) ? BIT(HOOK_JS) : BIT(HOOK_OTHER);
        else if (i == TEST)
            *facts |= strstr(text, "no test specified") != NULL ? BIT(NO_TEST) : 0;
        else if (i == BUILD)
            *facts |= BIT(HAS_BUILD);
        else if (i == NAME)
            *facts |= text[0] == '@' ? BIT(SCOPED) : 0;
        else
            *facts |= (strtoul(text, NULL, 10) >= HIGH_VERSION && text[0] >= '0' && text[0] <= '9' ? BIT(VERSION_HIGH) : 0)
                      | (strcmp(text, "1.0.0") == 0 ? BIT(VERSION_FIRST) : 0) | (starts_with(text, "0.", 0) ? BIT(VERSION_0) : 0);
        free(text);
    }
    return 0;
}

int package_facts(uint64_t *facts, const unsigned char *manifest, size_t len, const name_list *names)
{
    enum { REPOSITORY, HOMEPAGE, DESCRIPTION, LICENSE, DEPENDENCIES, PROGRAM, MAIN, EXPORTS, DEV, AUTHOR, KEYWORDS, MEMBERS };
    static const char *const members[MEMBERS] = {"repository", "homepage", "description", "license", "dependencies", "bin",
                                                 "main", "exports", "devDependencies", "author", "keywords"};
    uint64_t filled;
    *facts = 0;
    int rc = manifest_filled(manifest, len, members, MEMBERS, &filled);
    if (rc != 0)
        return rc < 0 ? -1 : 0;
    file_sums sums = sum_files(names);
    uint64_t found = sums.facts;
    found |= (filled & (BIT(REPOSITORY) | BIT(HOMEPAGE))) == 0 ? BIT(NO_REPOSITORY) : 0;
    found |= (filled & BIT(DESCRIPTION)) == 0 ? BIT(NO_DESCRIPTION) : 0;
    found |= (filled & BIT(LICENSE)) == 0 ? BIT(NO_LICENSE) : 0;
    found |= (filled & BIT(DEPENDENCIES)) == 0 ? BIT(NO_DEPENDENCIES) : 0;
    found |= (filled & BIT(PROGRAM)) != 0 ? BIT(HAS_PROGRAM) : 0;
    found |= (filled & (BIT(MAIN) | BIT(EXPORTS))) == 0 ? BIT(NO_MAIN) : 0;
    found |= (filled & BIT(DEV)) != 0 ? BIT(HAS_DEV) : 0;
    found |= (filled & BIT(AUTHOR)) == 0 ? BIT(NO_AUTHOR) : 0;
    found |= (filled & BIT(KEYWORDS)) == 0 ? BIT(NO_KEYWORDS) : 0;
    found |= sums.readme < README_LEAST ? BIT(NO_README) : 0;
    found |= (sums.files <= 3 ? BIT(FILES_3) : 0) | (sums.files <= 8 ? BIT(FILES_8) : 0);
    found |= (sums.bytes < 5000 ? BIT(BYTES_5K) : 0) | (sums.bytes < 50000 ? BIT(BYTES_50K) : 0);
    found |= sums.bytes > 1000000 ? BIT(BYTES_1M) : 0;
    found |= sums.scripts == 1 ? BIT(ONE_SCRIPT) : 0;
    if (add_strings(&found, manifest, len) != 0)
        return -1;
    *facts = found;
    return 0;
}

const char *fact_name(int i)
{
    return i >= 0 && i < FACT_COUNT ? fact_names[i] : NULL;
}
