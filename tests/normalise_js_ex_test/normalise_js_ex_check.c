#include "normalise.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Some code and its two normalised streams: with fixed names and with all names hidden. */
typedef struct {
    const char *code;
    const char *fixed;
    const char *hidden;
} view_case;

static int failures;

/* Checks one stream of code against the expected text. */
static void check_stream(const char *code, int fixed_names, const char *expected)
{
    size_t len = 0;
    unsigned char *out = normalise_js_ex((const unsigned char *)code, strlen(code), 0, fixed_names, &len);
    int ok = out != NULL && len == strlen(expected) && memcmp(out, expected, len) == 0;
    printf("%s %s: %s\n", ok ? "PASS" : "FAIL", fixed_names ? "fixed" : "hidden", code);
    if (!ok)
        printf("  expected %s\n  got      %.*s\n", expected, (int)len, out != NULL ? (const char *)out : "");
    failures += !ok;
    free(out);
}

/* Checks that two pieces of code give the same stream with fixed names. */
static void check_same(const char *what, const char *a, const char *b)
{
    size_t alen = 0, blen = 0;
    unsigned char *an = normalise_js_ex((const unsigned char *)a, strlen(a), 0, 1, &alen);
    unsigned char *bn = normalise_js_ex((const unsigned char *)b, strlen(b), 0, 1, &blen);
    int ok = an != NULL && bn != NULL && alen == blen && memcmp(an, bn, alen) == 0;
    printf("%s %s\n", ok ? "PASS" : "FAIL", what);
    if (!ok)
        printf("  %.*s\n  %.*s\n", (int)alen, an != NULL ? (const char *)an : "", (int)blen, bn != NULL ? (const char *)bn : "");
    failures += !ok;
    free(an);
    free(bn);
}

/* Runs all cases. */
int main(void)
{
    static const view_case cases[] = {
        {"dns.lookup(os.hostname())", "I .lookup (I .hostname ())", "I .I (I .I ())"},
        {"list.map(x).push(y)", "I .I (I ).I (I )", "I .I (I ).I (I )"},
        {"const { exec, spawn: run } = require('child_process')",
         "const {exec ,spawn :I }=require (\"child_process\" )", "const {I ,I :I }=require (S )"},
        {"import { exec as run, spawn } from 'node:child_process'",
         "import {exec I I ,spawn }from \"child_process\" ", "import {I I I ,I }from S "},
        {"exec('whoami')", "I (S )", "I (S )"},
        {"if (a) { exec(b) }", "if (I ){I (I )}", "if (I ){I (I )}"},
        {"fetch('https://example.com')", "fetch (\"WEB\" )", "I (S )"},
        {"var hostname = 1", "var I =N ", "var I =N "},
        {"f(hostname, exec)", "I (I ,I )", "I (I ,I )"},
        {"[hostname, exec]", "[I ,I ]", "[I ,I ]"},
        {"os['hostname']()", "I [hostname ]()", "I [S ]()"},
        {"os?.['hostname']", "I ?.[hostname ]", "I ?.[S ]"},
        {"process['env']", "process [env ]", "process [S ]"},
        {"return ['hostname']", "return [S ]", "return [S ]"},
        {"x = ['exec', 'fs']", "I =[S ,\"fs\" ]", "I =[S ,S ]"},
        {"x = {'hostname': 1, exec: 2}", "I ={hostname :N ,exec :N }", "I ={S :N ,I :N }"},
        {"x = {/* a */ exec /* b */ : 2}", "I ={exec :N }", "I ={I :N }"},
        {"a.b.c.exec", "I .I .I .exec ", "I .I .I .I "},
        {"f(...exec)", "I (...I )", "I (...I )"},
        {"class A { #fetch = 1 }", "class I {#I =N }", "class I {#I =N }"},
        {"exec: for(;;);", "I :for ()", "I :for ()"},
        {"process.env.exec", "process .env .exec ", "process .I .I "},
        {"`https://${a}`", "\"WEB\" ", "S "},
        {"'a' + \"b\"", "S +S ", "S +S "},
        {"'unfinished", "S ", "S "},
        {"x = '", "I =S ", "I =S "},
        {"a.exec", "I .exec ", "I .I "},
        {"{exec", "{I ", "{I "},
        {"", "", ""},
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        check_stream(cases[i].code, 1, cases[i].fixed);
        check_stream(cases[i].code, 0, cases[i].hidden);
    }
    check_same("a renamed copy gives the same stream",
               "const { exec: run } = require('child_process'); const os = require('os'); function send(name) { run('curl -d ' + name); }"
               "send(os.hostname());",
               "const { exec: _0x1 } = require('child_process'); const _0x2 = require('os'); function _0x3(_0x4) { _0x1('curl -d ' + _0x4); }"
               "_0x3(_0x2.hostname());");
    check_same("another address gives the same stream", "fetch('https://a.example.com/x')", "fetch(\"http://b.example.org\")");
    enum { DEEP = 5000 };
    char *deep = malloc(2 * DEEP + 16);
    if (deep == NULL)
        return 1;
    memset(deep, '{', DEEP);
    memcpy(deep + DEEP, "exec:1", 6);
    memset(deep + DEEP + 6, '}', DEEP);
    size_t len = 0;
    unsigned char *out = normalise_js_ex((const unsigned char *)deep, 2 * DEEP + 6, 0, 1, &len);
    int ok = out != NULL && len == 2 * DEEP + 5;
    printf("%s brackets nested deeper than the limit: %zu bytes\n", ok ? "PASS" : "FAIL", len);
    failures += !ok;
    free(out);
    free(deep);
    printf("%s\n", failures ? "SOME FAILED" : "ALL PASS");
    return failures != 0;
}
