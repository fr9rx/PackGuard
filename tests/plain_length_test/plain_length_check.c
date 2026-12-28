#include "ast_view.h"
#include "chunker.h"
#include "normalise.h"
#include "platform_names.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;
static uint64_t state;

/* Returns the next number of a fixed sequence (xorshift), so that a failure can be repeated. */
static uint64_t next_number(void)
{
    state ^= state << 13;
    state ^= state >> 7;
    state ^= state << 17;
    return state;
}

/* Returns 1 for a byte that can be part of a name, otherwise 0. */
static int is_name_byte(unsigned char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '$';
}

/* Hides the platform names and labels of a stream with fixed names in place again and returns its new length. */
static size_t hide(unsigned char *s, size_t len)
{
    size_t out = 0;
    for (size_t i = 0; i < len;) {
        size_t first = i++;
        if (s[first] == '"') {
            while (i < len && s[i++] != '"')
                continue;
            s[out++] = 'S';
            continue;
        }
        while (is_name_byte(s[first]) && i < len && is_name_byte(s[i]))
            i++;
        size_t n = i - first;
        if (is_platform_name(s + first, n) && !is_kept_name(s + first, n)) {
            s[out++] = 'I';
        } else {
            memmove(s + out, s + first, n);
            out += n;
        }
    }
    return out;
}

/*
 * Checks both views of one text: the stream with fixed names must turn into
 * the old one when its names are hidden again, and plain_length() must know
 * the old length without doing so. In the normalised view a key written as a
 * string may be a name in one stream and S in the other, so only the lengths
 * are compared there. Returns 1 when all of it holds.
 */
static int check_text(const unsigned char *data, size_t len)
{
    int ok = 1;
    for (int decode = 0; decode < 2; decode++) {
        size_t old_len = 0, new_len = 0;
        unsigned char *old = ast_js(data, len, decode, &old_len);
        unsigned char *new = ast_js_ex(data, len, decode, 1, &new_len);
        ok = ok && old != NULL && new != NULL && plain_length(new, new_len) == old_len;
        ok = ok && hide(new, new_len) == old_len && memcmp(old, new, old_len) == 0;
        free(old);
        free(new);
        old = normalise_js(data, len, decode, &old_len);
        new = normalise_js_ex(data, len, decode, 1, &new_len);
        ok = ok && old != NULL && new != NULL && plain_length(new, new_len) == old_len && hide(new, new_len) == old_len;
        if (ok) {
            size_t kept = collapse_repeats_ex(new, new_len, 1);
            ok = kept <= new_len;
        }
        free(old);
        free(new);
    }
    return ok;
}

/* Checks plain_length() on one stream. */
static void check_length(const char *stream, size_t expected)
{
    size_t got = plain_length((const unsigned char *)stream, strlen(stream));
    printf("%s plain length of %s: %zu\n", got == expected ? "PASS" : "FAIL", stream, got);
    failures += got != expected;
}

/* Changes a few bytes of data: other bytes, pieces of telling text, or a cut; the length may only shrink. */
static size_t damage(unsigned char *data, size_t len)
{
    static const char *const pieces[] = {"'child_process'", "\"", "`", ".exec(", "['hostname']", "{exec,", "https://", "\\u00", "/*", "node:fs"};
    for (uint64_t times = next_number() % 8 + 1; times > 0 && len > 0; times--) {
        size_t at = next_number() % len;
        const char *piece = pieces[next_number() % (sizeof pieces / sizeof pieces[0])];
        if (next_number() % 3 == 0)
            data[at] = (unsigned char)next_number();
        else if (strlen(piece) <= len - at)
            memcpy(data + at, piece, strlen(piece));
        if (next_number() % 16 == 0)
            len = at;
    }
    return len;
}

/*
 * plain_length_check [seed rounds file...]: checks fixed cases, and with files
 * each of them as it is and after rounds random kinds of damage.
 */
int main(int argc, char **argv)
{
    check_length("", 0);
    check_length("I .I (S )", 9);
    check_length("I .hostname (\"child_process\" )", 9);
    check_length("function process hostname ", 19);
    check_length("ess\" )", 6);
    check_length("\" \" \"", 5);
    check_length("\"child_pro", 10);
    check_length("ostname (", 9);
    state = argc > 1 ? strtoull(argv[1], NULL, 10) | 1 : 1;
    size_t rounds = argc > 2 ? strtoull(argv[2], NULL, 10) : 0, runs = 0, bad = 0;
    for (int a = 3; a < argc; a++) {
        size_t len = 0;
        unsigned char *data = read_file(argv[a], &len);
        unsigned char *copy = malloc(len ? len : 1);
        if (data == NULL || copy == NULL) {
            printf("FAIL cannot read %s\n", argv[a]);
            return 1;
        }
        for (size_t round = 0; round <= rounds; round++, runs++) {
            memcpy(copy, data, len);
            size_t left = round == 0 ? len : damage(copy, len);
            if (!check_text(copy, left)) {
                bad++;
                printf("FAIL %s round %zu\n", argv[a], round);
            }
        }
        free(copy);
        free(data);
    }
    printf("%s %zu texts, whole and damaged, turn into the old stream when names are hidden again\n", bad ? "FAIL" : "PASS", runs);
    failures += bad > 0;
    printf("%s\n", failures ? "SOME FAILED" : "ALL PASS");
    return failures != 0;
}
