#include "clean.h"
#include "jsparse.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define INPUT_CAP ((size_t)1 << 17)
#define WORK_CAP (INPUT_CAP * 2)
#define PATH_BYTES 8192
#define RANGE_MAX 512

/* One input file held in memory. */
typedef struct {
    unsigned char *data;
    size_t len;
} input_file;

/* The input files, in the order they were named. */
typedef struct {
    input_file *files;
    size_t count;
    size_t cap;
} input_list;

static const char *const fragments[] = {
    "(", ")", "[", "]", "{", "}", "'", "\"", "`", "${", "=>", "/", "\\", "\\x", "//", "/*", "*/", "?.", "??",
    "...", "**", "++", "--", "?", ":", ";", ",", ".", "=", "!", "+", "-", "\n", " if ", " else ", " return ",
    " function ", " var ", " const ", " for ", " in ", " new ", " this ", " typeof ", "\xc3\xa9", "\xc3",
    "\\u{110000}", "0x", "1e999", "-0x1", "0xffffffff", "9007199254740993",
    "_0x1ce4", "_0x1b38", "_0x1ce4(0x1a0)", "_0x1ce4('0x1','a1$B')", "_0x1ce4(-0x1)", "_0x1ce4(n)",
    "const _0x1ce4=_0x1ce4;", "var _0x1b38=['a','b'];", "_0x1b38=function(){return a;};", "return _0x1b38();",
    "i=i-0x1a0;", "i=i- -0x1;", "return _0x1ce4(a- -0x10,b);", "function _0x1ce4(a,b){return _0x1ce4(b,a);}",
    "while(!![]){", "while(--n){", "try{", "}catch(e){", "a['push'](a['shift']());", "parseInt(d(0x1a0))/0x0",
    "if(n===s)break;else ", "}(_0x1b38,0x1));", "!![]", "![]", "0xff&b>>(-0x2*c&0x6)",
    "'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789+/='", "decodeURIComponent(e)",
    "String['fromCharCode'](", "['charCodeAt'](", "%0x100", "const _0xo={'aaaaa':function(a,b){return a+b;}};",
    "_0xo['aaaaa']", "_0xo['aaaaa'](_0xo['aaaaa'],", "'aaaaa':_0xo['aaaaa'],", "_0xo['bbbbb']='x';",
    ".join('')", ".split('')", ".reverse()", ".concat('a')", "'a'+", "+'b'", "String.fromCharCode(104)",
    "[104,105].map(c=>String.fromCharCode(c^k))", "eval('", "Function(\"", "module._compile(",
    "'Y29uc29sZS5sb2coImhpIik7'",
};

/*
 * Returns the next value of the splitmix64 generator and advances its state.
 */
static uint64_t next_random(uint64_t *state)
{
    uint64_t z = (*state += UINT64_C(0x9E3779B97F4A7C15));
    z = (z ^ (z >> 30)) * UINT64_C(0xBF58476D1CE4E5B9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94D049BB133111EB);
    return z ^ (z >> 31);
}

/* Returns a number below n, or 0 when n is 0. */
static size_t below(uint64_t *state, size_t n)
{
    return n ? (size_t)(next_random(state) % n) : 0;
}

/*
 * Inserts n bytes of s at position at of buf, which holds *len bytes and has
 * room for WORK_CAP; what does not fit is left out.
 */
static void insert_bytes(unsigned char *buf, size_t *len, size_t at, const unsigned char *s, size_t n)
{
    if (n > WORK_CAP - *len)
        n = WORK_CAP - *len;
    memmove(buf + at + n, buf + at, *len - at);
    memcpy(buf + at, s, n);
    *len += n;
}

/*
 * Applies one random edit to the *len bytes of buf.
 */
static void mutate_once(unsigned char *buf, size_t *len, uint64_t *state)
{
    unsigned char copy[RANGE_MAX];
    size_t at = below(state, *len + 1);
    size_t span = 1 + below(state, below(state, 4) ? 16 : RANGE_MAX);
    if (span > *len - at)
        span = *len - at;
    switch (below(state, 8)) {
    case 0:
        memmove(buf + at, buf + at + span, *len - at - span);
        *len -= span;
        break;
    case 1:
        memcpy(copy, buf + at, span);
        insert_bytes(buf, len, below(state, *len + 1), copy, span);
        break;
    case 2: {
        size_t other = below(state, *len + 1);
        size_t n = span;
        if (n > *len - other)
            n = *len - other;
        size_t gap = at > other ? at - other : other - at;
        if (n > gap)
            n = gap;
        memcpy(copy, buf + at, n);
        memmove(buf + at, buf + other, n);
        memcpy(buf + other, copy, n);
        break;
    }
    case 3:
        if (at < *len)
            buf[at] ^= (unsigned char)(1u << below(state, 8));
        break;
    case 4: {
        size_t n = 1 + below(state, 4);
        for (size_t i = 0; i < n; i++)
            copy[i] = (unsigned char)next_random(state);
        insert_bytes(buf, len, at, copy, n);
        break;
    }
    case 5:
    case 6: {
        const char *f = fragments[below(state, sizeof fragments / sizeof fragments[0])];
        insert_bytes(buf, len, at, (const unsigned char *)f, strlen(f));
        break;
    }
    default:
        if (below(state, 3) == 0)
            *len = at;
        break;
    }
}

/* Returns 1 when c can be part of a name or number, otherwise 0. */
static int in_word(unsigned char c)
{
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || c == '_' || c == '$';
}

/* Returns the start of the name or number at or after position at of buf, and stores its length, 0 for none, in *n. */
static size_t word_at(const unsigned char *buf, size_t len, size_t at, size_t *n)
{
    while (at < len && !in_word(buf[at]))
        at++;
    while (at > 0 && at < len && in_word(buf[at - 1]))
        at--;
    size_t end = at;
    while (end < len && in_word(buf[end]))
        end++;
    *n = end - at;
    return at;
}

/*
 * Writes one name of buf in the place of another, or one number in the place
 * of another, which mostly leaves code that still parses.
 */
static void replace_word(unsigned char *buf, size_t *len, uint64_t *state)
{
    unsigned char copy[RANGE_MAX];
    for (int i = 0; i < 16; i++) {
        size_t n, m;
        size_t from = word_at(buf, *len, below(state, *len), &n);
        size_t to = word_at(buf, *len, below(state, *len), &m);
        if (n == 0 || m == 0 || n > RANGE_MAX || (buf[from] <= '9') != (buf[to] <= '9'))
            continue;
        memcpy(copy, buf + from, n);
        memmove(buf + to, buf + to + m, *len - to - m);
        *len -= m;
        insert_bytes(buf, len, to, copy, n);
        return;
    }
}

/* Returns the position after the next semicolon at or after position at of buf, or len. */
static size_t after_semicolon(const unsigned char *buf, size_t len, size_t at)
{
    while (at < len && buf[at] != ';')
        at++;
    return at < len ? at + 1 : len;
}

/* Drops what stands between two semicolons of buf, or copies it behind another one. */
static void move_statement(unsigned char *buf, size_t *len, uint64_t *state)
{
    unsigned char copy[RANGE_MAX];
    size_t from = after_semicolon(buf, *len, below(state, *len + 1));
    size_t end = after_semicolon(buf, *len, from);
    size_t n = end - from;
    if (n > RANGE_MAX)
        return;
    if (below(state, 3) == 0) {
        memmove(buf + from, buf + end, *len - end);
        *len -= n;
        return;
    }
    memcpy(copy, buf + from, n);
    insert_bytes(buf, len, after_semicolon(buf, *len, below(state, *len + 1)), copy, n);
}

/*
 * Writes into buf the mutated copy of one input chosen by seed and index, and
 * returns its length. Three copies in four are changed only in ways that
 * mostly leave code that parses, since the cleaner does nothing to the rest.
 */
static size_t make_case(const input_list *inputs, uint64_t seed, size_t index, unsigned char *buf)
{
    uint64_t state = seed ^ (UINT64_C(0xD1B54A32D192ED03) * (uint64_t)(index + 1));
    const input_file *in = &inputs->files[below(&state, inputs->count)];
    size_t len = in->len;
    size_t from = 0;
    if (len > INPUT_CAP) {
        from = below(&state, len - INPUT_CAP + 1);
        len = INPUT_CAP;
    }
    if (len)
        memcpy(buf, in->data + from, len);
    int gentle = below(&state, 4) != 0;
    size_t edits = 1 + below(&state, gentle ? 4 : 8);
    for (size_t i = 0; i < edits; i++) {
        if (!gentle)
            mutate_once(buf, &len, &state);
        else if (below(&state, 3) == 0)
            move_statement(buf, &len, &state);
        else
            replace_word(buf, &len, &state);
    }
    return len;
}

/* Returns 1 when len bytes of data parse without an error, otherwise 0. */
static int parses(const unsigned char *data, size_t len)
{
    js_tree tree;
    if (js_parse(data, len, &tree) != 0)
        return 0;
    int fine = 1;
    for (uint32_t n = 1; n < tree.count && fine; n++)
        fine = tree.nodes[n].type != JS_ERROR;
    js_tree_free(&tree);
    return fine;
}

/*
 * Cleans data, finds its payloads and cleans the result again, and checks the
 * size limit, the stats, that data which does not parse stays as it is and
 * that a changed result still parses. Sets *parsed when the data parses and
 * *changed when it was changed. Returns NULL when all holds, otherwise what
 * is wrong.
 */
static const char *run_case(const unsigned char *data, size_t len, int *parsed, int *changed)
{
    clean_stats stats, second;
    size_t out_len = 0, again_len = 0;
    unsigned char *out = clean_js(data, len, &stats, &out_len);
    if (out == NULL)
        return "clean_js() failed";
    const char *wrong = NULL;
    int same = out_len == len && (len == 0 || memcmp(out, data, len) == 0);
    *changed = !same;
    *parsed = parses(data, len);
    if (!same && !*parsed)
        wrong = "code that does not parse was changed";
    else if (!same && !parses(out, out_len))
        wrong = "the result does not parse";
    else if (out_len > 4 * len + 65536)
        wrong = "the result is over 4 * len + 64 KiB";
    else if (stats.changed == same)
        wrong = "changed does not say whether the result differs";
    else if ((int)stats.reason < 0 || stats.reason >= CLEAN_REASON_COUNT || stats.passes > CLEAN_MAX_PASSES)
        wrong = "the stats are out of range";
    if (wrong == NULL) {
        payload_list list = {0};
        find_clean_payloads(out, out_len, &list);
        if (list.count > PAYLOAD_MAX_COUNT)
            wrong = "too many payloads";
        free_payloads(&list);
    }
    if (wrong == NULL) {
        unsigned char *again = clean_js(out, out_len, &second, &again_len);
        if (again == NULL)
            wrong = "cleaning the result again failed";
        else if (again_len > 4 * out_len + 65536)
            wrong = "the second result is over 4 * len + 64 KiB";
        free(again);
    }
    free(out);
    return wrong;
}

/*
 * Reads one file into the list. Returns 0 on success, -1 on failure.
 */
static int add_input(input_list *list, const char *path)
{
    FILE *in = fopen(path, "rb");
    if (in == NULL) {
        fprintf(stderr, "cannot open %s\n", path);
        return -1;
    }
    unsigned char *data = NULL;
    size_t len = 0, cap = 0;
    for (;;) {
        if (len == cap) {
            cap = cap ? cap * 2 : 1 << 14;
            unsigned char *bigger = realloc(data, cap);
            if (bigger == NULL) {
                free(data);
                fclose(in);
                return -1;
            }
            data = bigger;
        }
        size_t got = fread(data + len, 1, cap - len, in);
        len += got;
        if (got == 0)
            break;
    }
    fclose(in);
    if (list->count == list->cap) {
        size_t bigger_cap = list->cap ? list->cap * 2 : 64;
        input_file *bigger = realloc(list->files, bigger_cap * sizeof *bigger);
        if (bigger == NULL) {
            free(data);
            return -1;
        }
        list->files = bigger;
        list->cap = bigger_cap;
    }
    list->files[list->count++] = (input_file){data, len};
    return 0;
}

/* Returns the wall-clock time in seconds. */
static double now(void)
{
    struct timespec t;
    timespec_get(&t, TIME_UTC);
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}

/*
 * Writes the input about to run to path, so that it is still there after a
 * crash.
 */
static void save_case(const char *path, const unsigned char *data, size_t len)
{
    FILE *out = fopen(path, "wb");
    if (out == NULL)
        return;
    fwrite(data, 1, len, out);
    fclose(out);
}

int main(int argc, char **argv)
{
    if (argc < 4) {
        fprintf(stderr, "usage: clean_mutate_check <seed> <count> <file>...|-\n");
        return 2;
    }
    uint64_t seed = strtoull(argv[1], NULL, 10);
    size_t count = (size_t)strtoull(argv[2], NULL, 10);
    input_list inputs = {0};
    if (argc == 4 && strcmp(argv[3], "-") == 0) {
        char path[PATH_BYTES];
        while (fgets(path, sizeof path, stdin) != NULL) {
            path[strcspn(path, "\r\n")] = '\0';
            if (path[0] != '\0' && add_input(&inputs, path) != 0)
                return 2;
        }
    } else {
        for (int i = 3; i < argc; i++)
            if (add_input(&inputs, argv[i]) != 0)
                return 2;
    }
    unsigned char *work = malloc(WORK_CAP);
    if (work == NULL || inputs.count == 0) {
        fprintf(stderr, "no input\n");
        return 2;
    }
    const char *save = getenv("MUTATE_SAVE");
    size_t parse_count = 0, changes = 0, slowest = 0, slowest_len = 0;
    double slowest_time = 0;
    int failed = 0;
    for (size_t i = 0; i < count && !failed; i++) {
        size_t len = make_case(&inputs, seed, i, work);
        unsigned char *exact = malloc(len ? len : 1);
        if (exact == NULL) {
            fprintf(stderr, "out of memory\n");
            failed = 1;
            break;
        }
        memcpy(exact, work, len);
        if (save != NULL)
            save_case(save, exact, len);
        int parsed = 0, changed = 0;
        double start = now();
        const char *wrong = run_case(exact, len, &parsed, &changed);
        double took = now() - start;
        free(exact);
        parse_count += (size_t)parsed;
        changes += (size_t)changed;
        if (took > slowest_time) {
            slowest_time = took;
            slowest = i;
            slowest_len = len;
        }
        if (wrong != NULL) {
            printf("FAIL seed %llu index %zu: %s\n", (unsigned long long)seed, i, wrong);
            failed = 1;
        }
    }
    if (!failed)
        printf("PASS %zu mutated copies of %zu files, %zu parse, %zu changed, slowest index %zu (%zu bytes, %.3f s)\n",
               count, inputs.count, parse_count, changes, slowest, slowest_len, slowest_time);
    for (size_t i = 0; i < inputs.count; i++)
        free(inputs.files[i].data);
    free(inputs.files);
    free(work);
    return failed;
}
