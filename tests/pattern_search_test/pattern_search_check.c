#include "../../src/pattern.h"
#include "../../src/platform.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LONG_TEXT ((size_t)1 << 20)

/* A pattern that must be refused, and where the problem is. */
typedef struct {
    const char *text;
    size_t at;
} wrong_case;

static int failures;

/* Counts and prints a failed check called name. */
static void expect(int ok, const char *name)
{
    printf("%s %s\n", ok ? "PASS" : "FAIL", name);
    failures += !ok;
}

/* Turns the hex digits at hex into bytes in out and returns how many. */
static size_t from_hex(const char *hex, unsigned char *out)
{
    size_t n = strlen(hex) / 2;
    for (size_t i = 0; i < n; i++) {
        char pair[3] = {hex[2 * i], hex[2 * i + 1], '\0'};
        out[i] = (unsigned char)strtoul(pair, NULL, 16);
    }
    return n;
}

/*
 * Reads cases from the file at path, one per line: 1 for both cases of letters
 * or 0, the pattern and the text, both in hex after an x. Prints for each 1 or 0
 * for a match or "wrong" for a pattern that is refused.
 */
static int run_cases(const char *path)
{
    static char line[1 << 16], pattern_hex[1 << 15], text_hex[1 << 15];
    static unsigned char pattern_text[1 << 14], text[1 << 14];
    static pattern p;
    FILE *in = fopen(path, "rb");
    if (in == NULL)
        return 1;
    while (fgets(line, sizeof line, in) != NULL) {
        int nocase;
        size_t at;
        if (sscanf(line, "%d x%32767s x%32767s", &nocase, pattern_hex, text_hex) < 2)
            continue;
        if (strstr(line, " x\n") != NULL || strstr(line, " x\r") != NULL)
            text_hex[0] = '\0';
        size_t n = from_hex(pattern_hex, pattern_text), m = from_hex(text_hex, text);
        const char *wrong = pattern_compile(&p, (const char *)pattern_text, n, nocase, &at);
        uint64_t work = UINT64_MAX;
        if (wrong != NULL)
            printf("wrong %zu %s\n", at, wrong);
        else
            printf("%d\n", pattern_search(&p, text, m, &work));
    }
    fclose(in);
    return 0;
}

/* Checks patterns that cannot be read, match nothing or are too long. */
static void check_wrong(void)
{
    static const wrong_case cases[] = {{"", 0}, {"a*", 0}, {"(a", 0}, {"a)", 1}, {"[a", 0}, {"a{3,2}", 1}, {"*a", 0},
                                       {"a**", 2}, {"\\q", 0}, {"\\x4", 0}, {"(|a)", 1}, {"a{300}", 1}, {"[z-a]", 1},
                                       {"()", 1}, {"a|", 2}, {"(a?){2}", 0}, {"\\", 0}, {"(a{200}){2}", 0}};
    pattern *p = malloc(sizeof *p);
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        size_t at = 999;
        const char *wrong = pattern_compile(p, cases[i].text, strlen(cases[i].text), 0, &at);
        printf("     '%s': %s at %zu\n", cases[i].text, wrong != NULL ? wrong : "accepted", at);
        if (wrong == NULL || at > strlen(cases[i].text))
            expect(0, cases[i].text);
    }
    expect(1, "wrong patterns are looked at");
    free(p);
}

/* Checks that patterns and texts that make other engines hang take a short time on 1 MiB. */
static void check_hostile(void)
{
    static const char *const patterns[] = {"(a+)+b", "(a|a)+b", "(a|aa)+b", "(.+.+)+x", "(a?){60}a{60}b", "(([a-z])+.)+[A-Z]([a-z])+$",
                                           "([a-c]+[b-d]+[c-e]+){9}f", ".{100}x{100}", "(ab|a|b){60}c"};
    pattern *p = malloc(sizeof *p);
    unsigned char *text = malloc(LONG_TEXT);
    double worst = 0.0;
    int all = 1;
    for (size_t i = 0; i < sizeof patterns / sizeof patterns[0]; i++) {
        size_t at;
        const char *wrong = pattern_compile(p, patterns[i], strlen(patterns[i]), 0, &at);
        if (wrong != NULL) {
            printf("     '%s': %s\n", patterns[i], wrong);
            all = 0;
            continue;
        }
        for (size_t k = 0; k < LONG_TEXT; k++)
            text[k] = i % 2 ? (unsigned char)"abc"[k % 3] : 'a';
        double start = now_seconds();
        uint64_t work = UINT64_MAX;
        int found = pattern_search(p, text, LONG_TEXT, &work);
        double took = now_seconds() - start;
        printf("     '%s': %d in %.3f s, %.1f steps per byte\n", patterns[i], found, took, (double)(UINT64_MAX - work) / LONG_TEXT);
        worst = took > worst ? took : worst;
    }
    expect(all && worst < 5.0, "hostile patterns take less than 5 seconds for 1 MiB, also under the sanitizers");
    free(text);
    free(p);
}

/* Checks that patterns which are short but stand for very much are refused at once. */
static void check_large(void)
{
    pattern *p = malloc(sizeof *p);
    char *bars = malloc(LONG_TEXT);
    size_t at, n = 0;
    n += (size_t)sprintf(bars, "((");
    memset(bars + n, '|', LONG_TEXT / 2);
    n += LONG_TEXT / 2;
    n += (size_t)sprintf(bars + n, "){255}){70}a");
    double start = now_seconds();
    expect(pattern_compile(p, bars, n, 0, &at) != NULL, "a repeated group of half a million choices is refused");
    n = (size_t)sprintf(bars, "(((((a?){200}){200}){200}){200}){200}b");
    expect(pattern_compile(p, bars, n, 0, &at) != NULL, "repeats inside each other are refused");
    n = (size_t)sprintf(bars, "([");
    for (int i = 0; i < 20000; i++)
        n += (size_t)sprintf(bars + n, "a-z");
    n += (size_t)sprintf(bars + n, "]){255}");
    expect(pattern_compile(p, bars, n, 0, &at) != NULL, "a repeated set of 20,000 ranges is refused");
    n = (size_t)sprintf(bars, "a{");
    memset(bars + n, '9', LONG_TEXT / 2);
    n += LONG_TEXT / 2;
    n += (size_t)sprintf(bars + n, "}");
    expect(pattern_compile(p, bars, n, 0, &at) != NULL, "a number of half a million digits is refused");
    expect(now_seconds() - start < 1.0, "all of that takes less than a second");
    free(bars);
    free(p);
}

/* Checks that a search stops when the work it may do is used up, and takes from it what it did. */
static void check_work(void)
{
    pattern *p = malloc(sizeof *p);
    unsigned char *text = malloc(LONG_TEXT);
    size_t at;
    uint64_t work = UINT64_MAX, little = 1000, none = 0;
    memset(text, 'a', LONG_TEXT);
    memcpy(text + LONG_TEXT - 3, "xyz", 3);
    int read = pattern_compile(p, "a[a-c]{20}xyz", 13, 0, &at) == NULL;
    expect(read && pattern_search(p, text, LONG_TEXT, &work) == 1, "with enough work a match at the end is found");
    expect(UINT64_MAX - work > LONG_TEXT, "the work grows with the text");
    expect(read && pattern_search(p, text, LONG_TEXT, &little) == 0 && little == 0, "with too little it is not, and none is left");
    expect(read && pattern_search(p, text, LONG_TEXT, &none) == 0 && none == 0, "without any nothing is found");
    free(text);
    free(p);
}

/* Without arguments checks wrong, hostile and large patterns and the work of a search; with a file runs the cases in it. */
int main(int argc, char **argv)
{
    if (argc > 1)
        return run_cases(argv[1]);
    check_wrong();
    check_hostile();
    check_large();
    check_work();
    printf("%s\n", failures ? "FAILED" : "ALL PASS");
    return failures != 0;
}
