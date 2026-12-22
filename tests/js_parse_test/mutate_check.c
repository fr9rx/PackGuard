#include "ast_view.h"
#include "normalise.h"
#include "tree_walk.h"

#include <stdio.h>
#include <time.h>

#define INPUT_CAP ((size_t)1 << 16)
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
    "(", ")", "[", "]", "{", "}", "'", "\"", "`", "${", "=>", "/", "\\", "\\u", "\\u{", "\\x",
    "//", "/*", "*/", "<!--", "-->", "#!", "?.", "??", "...", "**", "++", "--", "<<=", "?", ":",
    ";", ",", ".", "=", "!", "#", "@", "<", ">", "\n", "\r\n", " if ", " else ", " return ",
    " function ", " class ", " extends ", " static ", " get ", " set ", " async ", " await ",
    " yield ", " new ", " import ", " export ", " from ", " as ", " with ", " var ", " let ",
    " const ", " for ", " of ", " in ", " do ", " while ", " switch ", " case ", " default ",
    " break ", " continue ", " try ", " catch ", " finally ", " throw ", " this ", " super ",
    " typeof ", " void ", " delete ", " instanceof ", "\xc3\xa9", "\xc3", "\xa9", "\xe2\x80\xa8",
    "\xe2\x80", "\xef\xbb\xbf", "\xf0\x9f\x98\x80", "\xf0\x9f", "\xc2\xa0", "0x", "1e", "1n", ".5",
    "a?b:c", "=>{}", "({})", "[a,,b]", "&&", "||",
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
    switch (below(state, 7)) {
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
    case 5: {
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

/*
 * Writes into buf the mutated copy of one input chosen by seed and index, and
 * returns its length.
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
    size_t edits = 1 + below(&state, 8);
    for (size_t i = 0; i < edits; i++)
        mutate_once(buf, &len, &state);
    return len;
}

/*
 * Returns 1 when the len bytes of a token stream are tokens separated by
 * single spaces with a space at the end, otherwise 0.
 */
static int stream_ok(const unsigned char *s, size_t len)
{
    if (len == 0)
        return 1;
    if (s[0] == ' ' || s[len - 1] != ' ')
        return 0;
    for (size_t i = 1; i < len; i++)
        if (s[i] == ' ' && s[i - 1] == ' ')
            return 0;
    return 1;
}

/*
 * Parses data, checks the tree, and writes the AST view with and without
 * decoding, collapsing each. Sets *had_error when the tree has an Error node.
 * Returns NULL when all holds, otherwise what is wrong.
 */
static const char *run_case(const unsigned char *data, size_t len, tree_walker *walker, int *had_error)
{
    js_tree tree;
    if (js_parse(data, len, &tree) != 0)
        return "js_parse() failed";
    const char *wrong = walk_tree(walker, &tree, len);
    *had_error = 0;
    for (uint32_t i = 1; wrong == NULL && i < tree.count; i++)
        if (tree.nodes[i].type == JS_ERROR && walker->seen[i])
            *had_error = 1;
    js_tree_free(&tree);
    for (int decode = 0; wrong == NULL && decode <= 1; decode++) {
        size_t out_len = 0;
        unsigned char *stream = ast_js(data, len, decode, &out_len);
        if (stream == NULL)
            wrong = "ast_js() failed";
        else if (!stream_ok(stream, out_len))
            wrong = "the stream is not well formed";
        else if (collapse_repeats(stream, out_len) > out_len)
            wrong = "collapse_repeats() grew the stream";
        free(stream);
    }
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
 * crash or for a later comparison with acorn.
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
        fprintf(stderr, "usage: mutate_check <seed> <count> <file>...|-\n");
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
    const char *keep = getenv("MUTATE_DIR");
    tree_walker walker = {0};
    size_t errors = 0, slowest = 0, slowest_len = 0;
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
        if (keep != NULL) {
            char path[PATH_BYTES];
            snprintf(path, sizeof path, "%s/%llu_%zu.js", keep, (unsigned long long)seed, i);
            save_case(path, exact, len);
        }
        int had_error = 0;
        double start = now();
        const char *wrong = run_case(exact, len, &walker, &had_error);
        double took = now() - start;
        free(exact);
        errors += (size_t)had_error;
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
        printf("PASS %zu mutated copies of %zu files, %zu with an Error node, slowest index %zu "
               "(%zu bytes, %.3f s)\n",
               count, inputs.count, errors, slowest, slowest_len, slowest_time);
    for (size_t i = 0; i < inputs.count; i++)
        free(inputs.files[i].data);
    free(inputs.files);
    free(work);
    walker_free(&walker);
    return failed;
}
