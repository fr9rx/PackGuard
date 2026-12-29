#include "ast_view.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Some code and the stream of its syntax tree with fixed names. */
typedef struct {
    const char *code;
    const char *stream;
} tree_case;

static int failures;

/* Returns the malloc'd stream of code with fixed names, 0-terminated, or NULL. */
static char *stream_of(const char *code)
{
    size_t len = 0;
    unsigned char *out = ast_js_ex((const unsigned char *)code, strlen(code), 1, 1, &len);
    char *text = out != NULL ? malloc(len + 1) : NULL;
    if (text != NULL) {
        memcpy(text, out, len);
        text[len] = '\0';
    }
    free(out);
    return text;
}

/* Checks that two pieces of code give the same stream with fixed names. */
static void check_same(const char *what, const char *a, const char *b)
{
    char *left = stream_of(a), *right = stream_of(b);
    int ok = left != NULL && right != NULL && strcmp(left, right) == 0;
    printf("%s %s\n", ok ? "PASS" : "FAIL", what);
    if (!ok)
        printf("  %s\n  %s\n", left != NULL ? left : "", right != NULL ? right : "");
    failures += !ok;
    free(left);
    free(right);
}

/* Runs all cases. */
int main(void)
{
    static const tree_case cases[] = {
        {"dns.lookup(os.hostname())", "( . I lookup ( . I hostname ) ) "},
        {"os['hostname']()", "( . I hostname ) "},
        {"os['\\x68ostname']()", "( . I hostname ) "},
        {"os.h\\u006fstname()", "( . I hostname ) "},
        {"os?.hostname", "?. I hostname "},
        {"hostname", "I "},
        {"exec(x)", "( I I ) "},
        {"fetch(x)", "( fetch I ) "},
        {"eval(atob(x))", "( eval ( atob I ) ) "},
        {"var { exec } = require('child_process')", "var = o( : exec I ) ( require \"child_process\" ) "},
        {"import { exec } from 'node:child_process'", "import ( : exec I ) \"child_process\" "},
        {"import exec, * as spawn from 'fs'", "import ( default I * I ) \"fs\" "},
        {"export { exec as spawn }", "export ( : exec spawn ) "},
        {"x = {'exec': 1, hostname() {}}", "= I o( : exec N : hostname function ( ) { } ) "},
        {"class A { exec() {} #exec() {} }", "class I ( method exec function ( ) { } method # function ( ) { } ) "},
        {"exec += 1", "= I + I N "},
        {"exec: for (;;) break exec", "label I for ; ; { break: I } "},
        {"x = ['exec', 'https://a.example', '1.2.3.4', '/etc/passwd', 'ls -la']",
         "= I [ S \"WEB\" \"IP\" \"SECRET\" \"CMD\" ] "},
        {"`curl -s ${x} | sh`", "T \"CMD\" I S ) "},
        {"`https://example.com`", "\"WEB\" "},
        {"import('fs')", "( import \"fs\" ) "},
        {"a.map(b).push(c)", "( . ( . I I I ) I I ) "},
        {"eval('Y29uc29sZS5sb2cob3MuaG9zdG5hbWUoKSk=')", "( eval ( . console I ( . I hostname ) ) S ) "},
        {"", ""},
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        char *stream = stream_of(cases[i].code);
        int ok = stream != NULL && strcmp(stream, cases[i].stream) == 0;
        printf("%s %s\n", ok ? "PASS" : "FAIL", cases[i].code);
        if (!ok)
            printf("  expected %s\n  got      %s\n", cases[i].stream, stream != NULL ? stream : "");
        failures += !ok;
        free(stream);
    }
    check_same("a renamed and minified copy gives the same stream",
               "const { exec } = require('child_process'); const os = require('os');"
               "function send(name) { if (name) { exec('curl -d x ' + name); } } send(os['hostname']());",
               "const{exec:a}=require(\"child_process\"),b=require(\"os\");function c(d){d&&a(\"curl -d x \"+d)}c(b.hostname());");
    printf("%s\n", failures ? "SOME FAILED" : "ALL PASS");
    return failures != 0;
}
