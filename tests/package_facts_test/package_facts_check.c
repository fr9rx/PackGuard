#include "facts.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define FILES_MOST 10

/* A file of a package by name and size. */
typedef struct {
    const char *name;
    uint64_t size;
} test_file;

/* A package: what the case shows, its package.json or NULL, its files, and the names of its facts with a blank behind each. */
typedef struct {
    const char *what;
    const char *manifest;
    test_file files[FILES_MOST];
    const char *facts;
} test_case;

#define CARED_FOR                                                                                                              \
    "\"name\":\"@a/b\",\"version\":\"2.3.4\",\"repository\":{\"url\":\"x\"},\"description\":\"d\",\"license\":\"MIT\","        \
    "\"dependencies\":{\"c\":\"1\"},\"bin\":\"cli.js\",\"main\":\"a.js\",\"author\":\"n\",\"keywords\":[\"k\"],"               \
    "\"devDependencies\":{\"t\":\"1\"},\"scripts\":{\"build\":\"tsc\",\"test\":\"jest\"}"
#define NOTHING_SAID                                                                                                           \
    "package.no_repository package.no_description package.no_license "
#define NOTHING_KEPT "package.no_main_file package.no_author package.no_keywords "

static const test_case cases[] = {
    {"a package that is looked after", "{" CARED_FOR "}",
     {{"README.md", 5000}, {"package.json", 900}, {"dist/a.js", 40000}, {"dist/a.d.ts", 2000}, {"cli.js", 900}, {"src/__tests__/a.js", 900},
      {"LICENSE", 1000}, {"lib/b.mjs", 100}, {"lib/c.cjs", 100}},
     "package.has_program package.has_build package.has_dev_dependencies package.has_types package.has_tests package.has_built_folder "
     "package.scoped "},
    {"a package that only has to be installed", "{\"name\":\"a\",\"version\":\"99.9.9\",\"scripts\":{\"preinstall\":\"node index.js\"}}",
     {{"package.json", 90}, {"index.js", 700}},
     "package.install_runs_code " NOTHING_SAID "package.no_readme package.up_to_3_files package.up_to_8_files package.under_5_kb "
     "package.under_50_kb package.no_dependencies package.version_over_90 " NOTHING_KEPT "package.one_js_file "},
    {"empty values say nothing, a homepage stands for a repository, exports for a main file",
     "{\"name\":\"\",\"version\":\"1.0.0\",\"homepage\":\"h\",\"description\":\"\",\"license\":null,\"dependencies\":{ },\"bin\":{},"
     "\"exports\":\"./a.js\",\"author\":false,\"keywords\":[ ],\"scripts\":{\"test\":\"echo \\\"Error: no test specified\\\" && exit 1\"}}",
     {{"package.json", 90}, {"readme", 200}, {"a.js", 6000}, {"b.js", 1}},
     "package.no_description package.no_license package.up_to_8_files package.under_50_kb package.no_dependencies package.version_1.0.0 "
     "package.empty_test package.no_author package.no_keywords "},
    {"two hooks, native and shell files, whatever the case of their endings",
     "{" CARED_FOR ",\"version\":\"0.1.0\",\"scripts\":{\"install\":\" node-gyp rebuild\",\"postinstall\":\"\\tbun  x.ts\"}}",
     {{"package.json", 90}, {"ReadMe", 199}, {"a/b.NODE", 1000000}, {"run.PS1", 800}, {"a.JS", 1}},
     "package.install_runs_code package.install_runs_command package.no_readme package.up_to_8_files package.over_1_mb package.version_0 "
     "package.has_program package.has_dev_dependencies package.has_native_file package.has_shell_file package.scoped "},
    {"other packages inside it and what a data set added do not count",
     "{" CARED_FOR "}",
     {{"package.json", 90}, {"README.md", 900}, {"a.test.js", 10}, {"node_modules/x/b.exe", 2000000}, {"src/node_modules/x/c.sh", 9},
      {"package_info-a.json", 9000000}},
     "package.up_to_3_files package.up_to_8_files package.under_5_kb package.under_50_kb package.has_program package.has_build "
     "package.has_dev_dependencies package.has_tests package.scoped package.one_js_file "},
    {"names that only look like tests, a readme or a built folder",
     "{" CARED_FOR ",\"version\":\"90\"}",
     {{"package.json", 6000}, {"docs/readme.md", 900}, {"readmes.md", 900}, {"latest/a.js", 1}, {"a/dist/b.js", 1}, {"test", 1}, {"contests/c.js", 1}},
     "package.no_readme package.up_to_8_files package.under_50_kb package.version_over_90 package.has_program package.has_build "
     "package.has_dev_dependencies package.scoped "},
    {"a package.json that npm would not install", "{" CARED_FOR ",}", {{"package.json", 90}}, ""},
    {"no package.json", NULL, {{"a.js", 90}}, ""},
};

/* Runs one case. Returns 1 when the facts are others than those wanted. */
static int run(const test_case *c)
{
    name_list names = {0};
    for (size_t i = 0; i < FILES_MOST && c->files[i].name != NULL; i++)
        list_name(&names, c->files[i].name, c->files[i].size);
    uint64_t facts = UINT64_MAX;
    char got[4096] = "";
    int rc = package_facts(&facts, (const unsigned char *)c->manifest, c->manifest != NULL ? strlen(c->manifest) : 0, &names);
    for (int i = 0; fact_name(i) != NULL; i++)
        if (facts >> i & 1) {
            strcat(got, fact_name(i));
            strcat(got, " ");
        }
    free_name_list(&names);
    int right = rc == 0 && strcmp(got, c->facts) == 0;
    printf("%s %s\n", right ? "PASS" : "FAIL", c->what);
    if (!right)
        printf("  got    %s\n  wanted %s\n", got, c->facts);
    return !right;
}

/*
 * Reads count copies of the first package.json that are cut and have a few bytes changed, each in memory of exactly its size so
 * that a sanitizer sees every step past its end. Returns 1 when one of them gets no answer.
 */
static int run_damaged(int count)
{
    static const char signs[] = "{}[]\",:\\u0/ \n\x01\x80";
    const char *whole = cases[0].manifest;
    size_t len = strlen(whole);
    uint32_t chance = 21;
    int failed = 0, answered = 0;
    name_list names = {0};
    list_name(&names, "a.js", 9);
    for (int i = 0; i < count; i++) {
        size_t n = i % 3 == 0 ? (chance = chance * 1664525 + 1013904223) % (len + 1) : len;
        unsigned char *text = malloc(n ? n : 1);
        if (text == NULL)
            return 1;
        memcpy(text, whole, n);
        for (int k = 0; k < i % 4 && n > 0; k++) {
            chance = chance * 1664525 + 1013904223;
            text[(chance >> 8) % n] = (unsigned char)signs[(chance >> 3) % (sizeof signs - 1)];
        }
        uint64_t facts = 0;
        failed += package_facts(&facts, text, n, &names) != 0;
        answered += facts != 0;
        free(text);
    }
    free_name_list(&names);
    printf("%s %d damaged package.json files get an answer, %d of them still with facts\n", failed ? "FAIL" : "PASS", count, answered);
    return failed != 0;
}

/* package_facts_check: compares the facts of small made-up packages with those that a person reads off them. */
int main(void)
{
    int failed = run_damaged(30000);
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++)
        failed += run(&cases[i]);
    int past = fact_name(-1) == NULL && fact_name(64) == NULL;
    printf("%s there is no fact before the first or past the last one\n", past ? "PASS" : "FAIL");
    failed += !past;
    printf(failed ? "%d FAILED\n" : "ALL PASS\n", failed);
    return failed != 0;
}
