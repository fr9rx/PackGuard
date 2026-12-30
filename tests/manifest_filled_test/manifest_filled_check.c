#include "manifest.h"

#include <stdio.h>
#include <string.h>

/* A package.json, the result wanted, and which of a, b and c have something in them, as bits. */
typedef struct {
    const char *json;
    int rc;
    uint64_t filled;
} test_case;

static const test_case cases[] = {
    {"{}", 0, 0},
    {" { } ", 0, 0},
    {"\xEF\xBB\xBF{\"a\":1}", 0, 1},
    {"{\"a\":\"x\",\"b\":{\"k\":0},\"c\":[null]}", 0, 7},
    {"{\"a\":\"\",\"b\":{},\"c\":[]}", 0, 0},
    {"{\"a\" : \"\" , \"b\" : { \n } , \"c\" : [\t] }", 0, 0},
    {"{\"a\":null,\"b\":false,\"c\":true}", 0, 4},
    {"{\"a\":0,\"b\":-0.0e5,\"c\":0.01}", 0, 4},
    {"{\"a\":\" \",\"b\":\"\\u0000\",\"c\":-7}", 0, 7},
    {"{\"a\":\"x\",\"a\":\"\"}", 0, 0},
    {"{\"a\":\"\",\"a\":\"x\"}", 0, 1},
    {"{\"\\u0061\":\"x\"}", 0, 1},
    {"{\"x\":{\"a\":\"x\"},\"b\":\"x\"}", 0, 2},
    {"{\"A\":\"x\",\"aa\":\"x\",\"\":\"x\"}", 0, 0},
    {"", 1, 0},
    {"   ", 1, 0},
    {"[1]", 1, 0},
    {"\"a\":1}", 1, 0},
    {" \"a\":1}", 1, 0},
    {"{\"a\":1", 1, 0},
    {"{\"a\":1,", 1, 0},
    {"{\"a\":1,}", 1, 0},
    {"{\"a\":}", 1, 0},
    {"{\"a\"", 1, 0},
    {"{\"a\" 1}", 1, 0},
    {"{\"a\":1} x", 1, 0},
    {"{\"a\":1}}", 1, 0},
    {"{a:1}", 1, 0},
    {"{\"a\":01}", 1, 0},
    {"{", 1, 0},
};

/* manifest_filled_check: compares which members of small package.json texts have something in them with what a person sees. */
int main(void)
{
    static const char *const names[] = {"a", "b", "c"};
    int failed = 0;
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        const test_case *c = &cases[i];
        uint64_t filled = 99;
        int rc = manifest_filled((const unsigned char *)c->json, strlen(c->json), names, 3, &filled);
        int right = rc == c->rc && filled == c->filled;
        printf("%s %s\n", right ? "PASS" : "FAIL", c->json);
        if (!right)
            printf("  got %d and %llu\n", rc, (unsigned long long)filled);
        failed += !right;
    }
    uint64_t filled;
    int right = manifest_filled(NULL, 0, names, 3, &filled) == 1 && manifest_filled((const unsigned char *)"{}", 2, names, 65, &filled) == -1;
    printf("%s no text at all, and more names than bits\n", right ? "PASS" : "FAIL");
    failed += !right;
    printf(failed ? "%d FAILED\n" : "ALL PASS\n", failed);
    return failed != 0;
}
