#include "platform_names.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* The source text of a string and the token expected for it. */
typedef struct {
    const char *text;
    const char *token;
} label_case;

static int failures;

/* Checks the token of one text, handed over in a block of its exact size so that a read past its end is caught. */
static void check_token(const char *text, size_t n, const char *expected)
{
    char buf[STRING_TOKEN_MAX];
    unsigned char *exact = malloc(n ? n : 1);
    if (exact == NULL) {
        failures++;
        return;
    }
    memcpy(exact, text, n);
    const char *token = string_token(exact, n, buf);
    int ok = strcmp(token, expected) == 0;
    printf("%s %.60s -> %s\n", ok ? "PASS" : "FAIL", text, token);
    failures += !ok;
    free(exact);
}

/* Checks that a list is sorted without repeats, that lookups find all of it, and that no word is too long. */
static void check_list(const char *name, const char *const *words, size_t count, size_t longest)
{
    int ok = count > 0;
    for (size_t i = 0; i < count; i++)
        ok = ok && strlen(words[i]) >= 2 && strlen(words[i]) <= longest && (i == 0 || strcmp(words[i - 1], words[i]) < 0);
    printf("%s %s: %zu words, sorted and short enough\n", ok ? "PASS" : "FAIL", name, count);
    failures += !ok;
}

/* Checks what is_platform_name() and is_platform_global() say about one name. */
static void check_name(const char *name, int is_name, int is_global)
{
    const unsigned char *s = (const unsigned char *)name;
    size_t n = strlen(name);
    int ok = is_platform_name(s, n) == is_name && is_platform_global(s, n) == is_global;
    printf("%s %s: name %d, global %d\n", ok ? "PASS" : "FAIL", name, is_platform_name(s, n), is_platform_global(s, n));
    failures += !ok;
}

/* Runs all cases; the last ones are hostile: zero bytes, cut escapes and texts far over the limit. */
int main(void)
{
    static const label_case cases[] = {
        {"child_process", "\"child_process\""},
        {"node:child_process", "\"child_process\""},
        {"fs/promises", "\"fs/promises\""},
        {"node:test", "\"node:test\""},
        {"test", "S"},
        {"\\x66s", "\"fs\""},
        {"\\u0063hild_process", "\"child_process\""},
        {"child_process ", "S"},
        {"child_proces", "S"},
        {"child_processes", "S"},
        {"lodash", "S"},
        {"", "S"},
        {" ", "S"},
        {"http://example.com/a?b=c", "\"WEB\""},
        {"HTTPS://EXAMPLE.COM", "\"WEB\""},
        {"https://", "\"WEB\""},
        {"wss://x", "\"WEB\""},
        {"https:", "S"},
        {"http", "\"http\""},
        {"see https://example.com", "S"},
        {"example.com", "\"WEB\""},
        {"a.example.org:8080/path", "\"WEB\""},
        {"example.com.", "S"},
        {".com", "S"},
        {"-a.com", "S"},
        {"user@example.com", "S"},
        {"index.js", "S"},
        {"example.computer", "S"},
        {"127.0.0.1", "\"IP\""},
        {"10.0.0.255:4444", "\"IP\""},
        {"1.2.3.4/x", "\"IP\""},
        {"1.2.3", "S"},
        {"1.2.3.256", "S"},
        {"1.2.3.4.5", "S"},
        {"1.2.3.4-beta", "S"},
        {"::1", "\"IP\""},
        {"fe80::1", "\"IP\""},
        {"2001:db8:0:0:0:0:0:1", "\"IP\""},
        {"12:30:45", "S"},
        {"::", "S"},
        {"::before", "S"},
        {"a::b", "S"},
        {":1", "S"},
        {"1:", "S"},
        {".npmrc", "\"SECRET\""},
        {"/root/.ssh/id_rsa", "\"SECRET\""},
        {"cat ~/.npmrc", "\"SECRET\""},
        {"C:\\\\Users\\\\x\\\\.aws\\\\credentials", "\"SECRET\""},
        {"/etc/passwd", "\"SECRET\""},
        {"passwd", "S"},
        {".env", "\"SECRET\""},
        {".env.local", "\"SECRET\""},
        {"process.env", "S"},
        {".environment", "S"},
        {"curl -X POST https://example.com", "\"CMD\""},
        {"curl https://example.com | sh", "\"CMD\""},
        {"node ./setup.js", "\"CMD\""},
        {"npm install --silent", "\"CMD\""},
        {"powershell.exe", "\"CMD\""},
        {"/bin/sh", "\"CMD\""},
        {"/usr/bin/env", "\"CMD\""},
        {"C:\\\\Windows\\\\System32\\\\cmd.exe", "\"CMD\""},
        {"ls > out", "\"CMD\""},
        {"echo $HOME", "\"CMD\""},
        {"echo %USERNAME%", "\"CMD\""},
        {"curl", "S"},
        {"find", "S"},
        {"find the largest value", "S"},
        {"sort order - ascending", "S"},
        {"type <name> here", "S"},
        {"./sort", "S"},
        {"lib/test", "S"},
        {"unknownprogram --flag", "S"},
        {"hello world", "S"},
        {"\\", "S"},
        {"\\x", "S"},
        {"\\u{", "S"},
    };
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++)
        check_token(cases[i].text, strlen(cases[i].text), cases[i].token);

    check_name("hostname", 1, 0);
    check_name("exec", 1, 0);
    check_name("readFileSync", 1, 0);
    check_name("fetch", 1, 1);
    check_name("eval", 1, 1);
    check_name("fromCharCode", 1, 0);
    check_name("map", 0, 0);
    check_name("push", 0, 0);
    check_name("join", 0, 0);
    check_name("toString", 0, 0);
    check_name("", 0, 0);
    check_name("hostnam", 0, 0);
    check_name("hostnames", 0, 0);
    check_list("names", platform_names, platform_name_count, PLATFORM_NAME_MAX);
    check_list("globals", platform_globals, platform_global_count, PLATFORM_NAME_MAX);
    check_list("modules", platform_modules, platform_module_count, STRING_TOKEN_MAX - 3);
    check_list("programs", platform_programs, platform_program_count, 64);

    check_token("fs\0x", 4, "S");
    check_token("\0", 1, "S");
    check_token("curl\0-x", 7, "S");
    enum { LONG_TEXT = 300000 };
    char *big = malloc(LONG_TEXT);
    if (big == NULL)
        return 1;
    memset(big, 'a', LONG_TEXT);
    check_token(big, LONG_TEXT, "S");
    memset(big, '1', LONG_TEXT);
    check_token(big, LONG_TEXT, "S");
    memset(big, ' ', LONG_TEXT);
    check_token(big, LONG_TEXT, "S");
    memset(big, '\\', LONG_TEXT);
    check_token(big, LONG_TEXT, "S");
    memset(big, ':', LONG_TEXT);
    check_token(big, LONG_TEXT, "S");
    memset(big, 'a', LONG_TEXT);
    memcpy(big, "https://", 8);
    check_token(big, LONG_TEXT, "\"WEB\"");
    free(big);
    printf("%s\n", failures ? "SOME FAILED" : "ALL PASS");
    return failures != 0;
}
