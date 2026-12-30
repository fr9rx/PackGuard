#include "jsloads.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define COUNT(a) (sizeof(a) / sizeof(a)[0])

/* One piece of code and what find_mentions() shows of it: words in brackets, commands behind "run" or "run here". */
typedef struct {
    const char *what;
    const char *code;
    const char *shown;
} mention_case;

/* One text and whether it is JavaScript. */
typedef struct {
    const char *what;
    const char *text;
    int is_code;
} code_case;

static const mention_case cases[] = {
    {"a name in a variable", "const n = './f.dat'; require(n);", "[./f.dat]"},
    {"words of a text", "x = 'cd a && node b.js;sh \"c d\"';", "[cd][a][node][b.js][sh][c][d][cd a && node b.js;sh \"c d\"]"},
    {"escapes in a text", "x = '\\x2e/f\\u002ejs\\n\\\nh';", "[./f.js][h][./f.js\nh]"},
    {"a name with a blank", "const n = './my f.dat'; require(n);", "[./my][f.dat][./my f.dat]"},
    {"a name in two pieces", "const n = './f' + '.dat'; require(n);", "[./f][./f.dat][.dat]"},
    {"a name put together by a call", "const n = path.join(__dirname, 'a', 'f.dat');", "[./a/f.dat][a][f.dat]"},
    {"a name with a part that is not known", "const n = './a/' + b + '.dat';", "[./a/][.dat]"},
    {"pieces of a template", "x = `./a ${b} c.js`;", "[./a][c.js]"},
    {"a template without a gap", "x = `./a.js`;", "[./a.js][./a.js]"},
    {"numbers, patterns and comments", "x = 12 + /a.js/ // 'b.js'\n", ""},
    {"a command", "require('child_process').execSync('node f.dat');", "[child_process]run node f.dat;[node][f.dat][node f.dat]"},
    {"a program and its arguments", "cp.spawn('node', ['f.dat', '-x']);", "run node f.dat -x;[node][f.dat][-x]"},
    {"node by its path", "cp.execFile(process.execPath, [__dirname + '/f.dat']);", "run here node ./f.dat;[./f.dat][/f.dat]"},
    {"an argument of more than one word", "spawn('sh', ['-c', 'node f.dat']);", "run sh -c \"node f.dat\";[sh][-c][node][f.dat][node f.dat]"},
    {"a part that is not known", "exec('node ' + f + '.js');", "run node $x.js;[node][node ][.js]"},
    {"one of two programs", "spawn(a ? 'npm.cmd' : 'npm', ['run', 'x']);", "run npm.cmd run x;run npm run x;[npm.cmd][npm][run][x]"},
    {"a list in front","execa(['node', 'f.dat']);", "run node f.dat;[node][f.dat]"},
    {"a call without arguments", "exec(); spawn();", ""},
    {"nothing", "", ""},
};

static const code_case codes[] = {
    {"a program", "const a = require('./b'); a.go();", 1},
    {"a module", "import a from './b.mjs'; export default a;", 1},
    {"a program behind #!", "#!/usr/bin/env node\nrun();", 1},
    {"code behind a letter at the start of a compiled program", "\x7f" "a = 1;", 0},
    {"a sentence","This is what the package does, and how it is used.", 0},
    {"a list of settings", "name: a\non: [push]\nsteps:\n  - run: npm test\n", 0},
    {"a shell script", "#!/bin/sh\nif [ -f a ]; then rm a; fi\n", 0},
};

/* mention_sink that writes what it is shown to the text at context, which has room for 1,000 bytes. */
static void write_shown(void *context, const char *text, int is_command, int from_file)
{
    char *out = context;
    size_t len = strlen(out);
    const char *form = !is_command ? "[%s]" : from_file ? "run here %s;" : "run %s;";
    snprintf(out + len, 1000 - len, form, text);
}

/* Checks that a word of MENTION_MOST bytes is shown and that one with a byte more is not. Returns how often that is wrong. */
static int check_long(void)
{
    static char code[MENTION_MOST + 100];
    char shown[2][1000] = {{0}};
    for (size_t k = 0; k < 2; k++) {
        size_t n = MENTION_MOST + k;
        code[0] = '\'';
        memset(code + 1, 'a', n);
        memcpy(code + 1 + n, "'", 2);
        if (find_mentions((const unsigned char *)code, n + 2, write_shown, shown[k]) != 0)
            return 1;
    }
    int right = strlen(shown[0]) == 999 && shown[1][0] == '\0';
    printf("%s words of up to %u bytes\n", right ? "PASS" : "FAIL", MENTION_MOST);
    return !right;
}

/* Checks that code of more than JAVASCRIPT_PROBE bytes is JavaScript wherever that cuts it. Returns how often that is wrong. */
static int check_cut(void)
{
    static const char *const texts[] = {
        "a\\u0041b = 1;", "a\\u{10FFF}b = 1;", "a\\u{000000000000000000000000041}b = 1;", "a = 1e+5;", "a = 0xffn;", "f(...a);", "a\n<!-- b\n", "a = 'b\\x41c';", "a = `b${c}d`;",
        "a = /[b/]\\/c/g;", "/* a */ b;", "a ?\?= b?.c;", "class A { #b = 1; static { } }", "a = b => ({c});", "if (a) { } else b();",
    };
    size_t room = JAVASCRIPT_PROBE + 100;
    char *code = malloc(room);
    int failed = code == NULL;
    for (size_t i = 0; code != NULL && i < COUNT(texts); i++) {
        size_t n = strlen(texts[i]), wrong = 0;
        for (size_t before = 0; before <= n; before++) {
            memset(code, ' ', room);
            memcpy(code + JAVASCRIPT_PROBE - before, texts[i], n);
            wrong += is_javascript((const unsigned char *)code, room) != 1;
        }
        printf("%s %s cut anywhere\n", wrong == 0 ? "PASS" : "FAIL", texts[i]);
        failed += wrong != 0;
    }
    free(code);
    return failed;
}

/* Checks find_mentions() and is_javascript() with every case. */
int main(void)
{
    int failed = check_long() + check_cut();
    for (size_t i = 0; i < COUNT(cases); i++) {
        char shown[1000] = "";
        int rc = find_mentions((const unsigned char *)cases[i].code, strlen(cases[i].code), write_shown, shown);
        int right = rc == 0 && strcmp(shown, cases[i].shown) == 0;
        printf("%s %s\n", right ? "PASS" : "FAIL", cases[i].what);
        if (!right)
            printf("  want %s\n  got  %s\n", cases[i].shown, shown);
        failed += !right;
    }
    for (size_t i = 0; i < COUNT(codes); i++) {
        int right = is_javascript((const unsigned char *)codes[i].text, strlen(codes[i].text)) == codes[i].is_code;
        printf("%s %s is%s JavaScript\n", right ? "PASS" : "FAIL", codes[i].what, codes[i].is_code ? "" : " not");
        failed += !right;
    }
    printf(failed == 0 ? "ALL PASS\n" : "%d FAILED\n", failed);
    return failed != 0;
}
