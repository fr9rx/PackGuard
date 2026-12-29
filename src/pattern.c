#include "pattern.h"

#include <string.h>

#define MOST_STEPS   8192u
#define MOST_REPEATS 255u
#define DEEPEST      32
#define NO_LIMIT     UINT32_MAX

/* A pattern being read: where it is, how many pieces, ranges and rows were read, how deep in groups, and what is wrong with it. */
typedef struct {
    pattern *out;
    const char *text;
    size_t len;
    size_t at;
    int nocase;
    unsigned steps;
    int depth;
    const char *problem;
} pattern_reader;

/* A piece of a pattern: the places it can begin and end with, and whether it can match nothing. */
typedef struct {
    place_set first;
    place_set last;
    int is_empty;
} piece;

/* A set of bytes. */
typedef struct {
    uint64_t bits[4];
} byte_set;

/* Adds place or byte i to the set of 64-bit words at bits. */
static void add_bit(uint64_t *bits, size_t i)
{
    bits[i / 64] |= UINT64_C(1) << (i % 64);
}

/* Returns 1 when i is in the set of 64-bit words at bits, otherwise 0. */
static int has_bit(const uint64_t *bits, size_t i)
{
    return (int)(bits[i / 64] >> (i % 64) & 1);
}

/* Adds the places of more to set. */
static void add_places(place_set *set, const place_set *more)
{
    for (size_t w = 0; w < PATTERN_WORDS; w++)
        set->bits[w] |= more->bits[w];
}

/* Returns the place of the lowest bit of x, which is not 0. */
static unsigned lowest_bit(uint64_t x)
{
    unsigned n = 0;
    for (unsigned step = 32; step > 0; step /= 2)
        if ((x & ((UINT64_C(1) << step) - 1)) == 0) {
            x >>= step;
            n += step;
        }
    return n;
}

/* Lets every place that ends a be followed by every place that begins b. */
static void join(pattern *out, const place_set *a, const place_set *b)
{
    for (size_t w = 0; w < PATTERN_WORDS; w++)
        for (uint64_t left = a->bits[w]; left != 0; left &= left - 1)
            add_places(&out->follow[w * 64 + lowest_bit(left)], b);
}

/* Notes what is wrong with the pattern, unless something was wrong before. */
static void fail(pattern_reader *r, const char *problem)
{
    if (r->problem == NULL)
        r->problem = problem;
}

/* Counts one step of reading. Returns 1, or 0 when there were too many and r has failed. */
static int may_step(pattern_reader *r)
{
    if (++r->steps > MOST_STEPS)
        fail(r, "too much to read with all its repeats");
    return r->problem == NULL;
}

/* Returns 1 when the next character is c, otherwise 0. */
static int is_next(const pattern_reader *r, char c)
{
    return r->at < r->len && r->text[r->at] == c;
}

/* Adds the bytes from a to b to set, in both cases when the pattern asks for that. */
static void add_range(const pattern_reader *r, byte_set *set, unsigned a, unsigned b)
{
    for (unsigned c = a; c <= b; c++) {
        add_bit(set->bits, c);
        if (r->nocase && ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')))
            add_bit(set->bits, c ^ 0x20u);
    }
}

/* Returns the value of the hex digit c, or -1. */
static int hex_value(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    c |= 0x20;
    return c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
}

/* Adds a kind of characters, d, w or s, to set, or with an upper-case letter all others. Returns 0 when c is none of these. */
static int add_kind(const pattern_reader *r, byte_set *set, char c)
{
    byte_set kind = {{0}};
    switch (c | 0x20) {
    case 'd':
        add_range(r, &kind, '0', '9');
        break;
    case 'w':
        add_range(r, &kind, '0', '9');
        add_range(r, &kind, 'a', 'z');
        add_range(r, &kind, 'A', 'Z');
        add_range(r, &kind, '_', '_');
        break;
    case 's':
        add_range(r, &kind, '\t', '\r');
        add_range(r, &kind, ' ', ' ');
        break;
    default:
        return 0;
    }
    for (int w = 0; w < 4; w++)
        set->bits[w] |= c >= 'a' ? kind.bits[w] : ~kind.bits[w];
    return 1;
}

/*
 * Reads what follows a backslash. Adds a kind of characters to set and returns
 * -1, or returns the one byte that it stands for.
 */
static int read_escape(pattern_reader *r, byte_set *set)
{
    if (r->at >= r->len) {
        fail(r, "a backslash at the end");
        return -1;
    }
    char c = r->text[r->at++];
    if (add_kind(r, set, c))
        return -1;
    if (c == 'n')
        return '\n';
    if (c == 'r')
        return '\r';
    if (c == 't')
        return '\t';
    if (c == 'x') {
        int high = r->at + 1 < r->len ? hex_value(r->text[r->at]) : -1;
        int low = high >= 0 ? hex_value(r->text[r->at + 1]) : -1;
        if (low < 0) {
            fail(r, "\\x needs two hex digits");
            return -1;
        }
        r->at += 2;
        return high * 16 + low;
    }
    if ((c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
        r->at--;
        fail(r, "this backslash means nothing here");
        return -1;
    }
    return (unsigned char)c;
}

/* Reads a set after its opening bracket into set. */
static void read_set(pattern_reader *r, byte_set *set)
{
    int is_not = is_next(r, '^'), is_begin = 1;
    r->at += (size_t)is_not;
    while ((is_begin || !is_next(r, ']')) && may_step(r)) {
        if (r->at >= r->len) {
            fail(r, "a set without its ]");
            return;
        }
        is_begin = 0;
        int from = (unsigned char)r->text[r->at++];
        if (from == '\\')
            from = read_escape(r, set);
        if (from < 0)
            continue;
        int to = from;
        if (is_next(r, '-') && r->at + 1 < r->len && r->text[r->at + 1] != ']') {
            r->at++;
            to = (unsigned char)r->text[r->at++];
            if (to == '\\')
                to = read_escape(r, set);
            if (to < from)
                fail(r, "a range in a set runs backwards");
        }
        if (r->problem == NULL)
            add_range(r, set, (unsigned)from, (unsigned)to);
    }
    r->at++;
    for (int w = 0; w < 4 && is_not; w++)
        set->bits[w] = ~set->bits[w];
}

/* Makes a new place that reads any byte of set and returns it as a piece. */
static piece new_place(pattern_reader *r, const byte_set *set)
{
    piece out = {.is_empty = 0};
    if (r->out->count + 1 >= PATTERN_PLACES) {
        fail(r, "too long with all its repeats");
        return out;
    }
    size_t place = ++r->out->count;
    for (unsigned c = 0; c < 256; c++)
        if (has_bit(set->bits, c))
            add_bit(r->out->reads[c].bits, place);
    add_bit(out.first.bits, place);
    out.last = out.first;
    return out;
}

static piece read_choice(pattern_reader *r);

/* Reads one letter, set or group. */
static piece read_atom(pattern_reader *r)
{
    byte_set set = {{0}};
    piece out = {.is_empty = 1};
    if (!may_step(r))
        return out;
    char c = r->text[r->at++];
    if (c == '(') {
        if (++r->depth > DEEPEST)
            fail(r, "too many groups inside each other");
        if (r->problem == NULL)
            out = read_choice(r);
        if (!is_next(r, ')'))
            fail(r, "a group without its )");
        r->at++;
        r->depth--;
        return out;
    }
    if (c == '*' || c == '+' || c == '?' || c == '{') {
        r->at--;
        fail(r, "a repeat of nothing");
        return out;
    }
    if (c == '^' || c == '$') {
        r->at--;
        fail(r, "^ is only allowed at the start and $ at the end");
        return out;
    }
    if (c == '.') {
        add_range(r, &set, 0, 255);
        set.bits[0] &= ~(UINT64_C(1) << '\n');
    } else if (c == '[') {
        read_set(r, &set);
    } else {
        int byte = c == '\\' ? read_escape(r, &set) : (unsigned char)c;
        if (byte >= 0)
            add_range(r, &set, (unsigned)byte, (unsigned)byte);
    }
    return r->problem == NULL ? new_place(r, &set) : out;
}

/* Returns the number that comes next, of which at most six digits are read, or NO_LIMIT when there is none. */
static uint32_t read_number(pattern_reader *r)
{
    uint32_t n = 0;
    size_t start = r->at;
    for (; r->at < r->len && r->at < start + 6 && r->text[r->at] >= '0' && r->text[r->at] <= '9'; r->at++)
        n = n * 10 + (uint32_t)(r->text[r->at] - '0');
    return r->at > start ? n : NO_LIMIT;
}

/* Reads a repeat, if one comes next, into the fewest and the most times. Returns 1 when there is one, otherwise 0. */
static int read_repeat(pattern_reader *r, uint32_t *fewest, uint32_t *most)
{
    if (r->at >= r->len)
        return 0;
    char c = r->text[r->at];
    *fewest = c == '+';
    *most = c == '?' ? 1 : NO_LIMIT;
    if (c != '*' && c != '+' && c != '?' && c != '{')
        return 0;
    r->at++;
    if (c != '{')
        return 1;
    *fewest = *most = read_number(r);
    if (*fewest != NO_LIMIT && is_next(r, ',')) {
        r->at++;
        *most = read_number(r);
    }
    if (*fewest == NO_LIMIT || !is_next(r, '}') || *most < *fewest || *fewest > MOST_REPEATS
        || (*most != NO_LIMIT && *most > MOST_REPEATS))
        fail(r, "a repeat has to look like {2}, {2,} or {2,9}, with numbers up to 255");
    r->at++;
    return 1;
}

/* Puts b behind a. */
static piece in_a_row(pattern *out, const piece *a, const piece *b)
{
    piece both = {.first = a->first, .last = b->last, .is_empty = a->is_empty && b->is_empty};
    join(out, &a->last, &b->first);
    if (a->is_empty)
        add_places(&both.first, &b->first);
    if (b->is_empty)
        add_places(&both.last, &a->last);
    return both;
}

/* Reads one atom with the repeats behind it. An atom that is wanted several times is read again for each of them. */
static piece read_repeated(pattern_reader *r)
{
    size_t start = r->at;
    piece one = read_atom(r), out = one;
    uint32_t fewest, most;
    if (r->problem != NULL || !read_repeat(r, &fewest, &most) || r->problem != NULL)
        return out;
    size_t end = r->at;
    int is_open = most == NO_LIMIT;
    uint32_t copies = is_open ? (fewest > 0 ? fewest : 1) : most;
    if (copies == 0) {
        fail(r, "a repeat of zero times");
        return out;
    }
    for (uint32_t i = 0; i < copies && r->problem == NULL; i++) {
        if (i > 0) {
            r->at = start;
            one = read_atom(r);
        }
        if (i + 1 == copies && is_open)
            join(r->out, &one.last, &one.first);
        one.is_empty |= i >= fewest;
        out = i > 0 ? in_a_row(r->out, &out, &one) : one;
    }
    if (r->problem == NULL)
        r->at = end;
    if (r->at < r->len && strchr("*+?{", r->text[r->at]) != NULL)
        fail(r, "a repeat of a repeat needs a group around it");
    return out;
}

/* Reads pieces one behind the other, up to | or ) or the end. */
static piece read_row(pattern_reader *r)
{
    piece out = {.is_empty = 1};
    while (r->problem == NULL && r->at < r->len && r->text[r->at] != '|' && r->text[r->at] != ')') {
        piece next = read_repeated(r);
        out = in_a_row(r->out, &out, &next);
    }
    return out;
}

/* Reads rows with | between them, up to ) or the end. */
static piece read_choice(pattern_reader *r)
{
    piece out = read_row(r);
    while (r->problem == NULL && is_next(r, '|') && may_step(r)) {
        r->at++;
        piece other = read_row(r);
        add_places(&out.first, &other.first);
        add_places(&out.last, &other.last);
        out.is_empty |= other.is_empty;
    }
    return out;
}

/* Returns 1 when two sets of places share one, otherwise 0. */
static int share_place(const place_set *a, const place_set *b)
{
    uint64_t shared = 0;
    for (size_t w = 0; w < PATTERN_WORDS; w++)
        shared |= a->bits[w] & b->bits[w];
    return shared != 0;
}

/* Notes which two bytes a match can begin with; when one byte is a match already, every second one will do. */
static void find_pairs(pattern *p)
{
    for (size_t a = 0; a < 256; a++) {
        place_set begin, next = {{0}};
        for (size_t w = 0; w < PATTERN_WORDS; w++)
            begin.bits[w] = p->first.bits[w] & p->reads[a].bits[w];
        for (size_t w = 0; w < PATTERN_WORDS; w++)
            for (uint64_t left = begin.bits[w]; left != 0; left &= left - 1)
                add_places(&next, &p->follow[w * 64 + lowest_bit(left)]);
        int is_match = share_place(&begin, &p->last);
        for (size_t b = 0; b < 256; b++)
            if (is_match || share_place(&next, &p->reads[b]))
                p->pairs[a * 32 + b / 8] |= (unsigned char)(1u << b % 8);
    }
}

const char *pattern_compile(pattern *out, const char *text, size_t len, int nocase, size_t *at)
{
    pattern_reader r = {.out = out, .text = text, .len = len, .nocase = nocase};
    size_t slashes = 0;
    *out = (pattern){.is_line_start = len > 0 && text[0] == '^'};
    r.at = (size_t)out->is_line_start;
    while (len > slashes + 1 && text[len - 2 - slashes] == '\\')
        slashes++;
    if (len > r.at && text[len - 1] == '$' && slashes % 2 == 0) {
        out->is_line_end = 1;
        r.len--;
    }
    piece whole = read_choice(&r);
    if (r.at < r.len)
        fail(&r, "a ) without its group");
    if (whole.is_empty)
        fail(&r, "it matches the empty text, so it would be found everywhere");
    out->first = whole.first;
    out->last = whole.last;
    *at = r.at < len ? r.at : len;
    if (r.problem == NULL)
        find_pairs(out);
    return r.problem;
}

int pattern_search(const pattern *p, const unsigned char *data, size_t len, uint64_t *work)
{
    place_set now = {{0}};
    uint64_t is_busy = 0, done = len / 4 + 1, most = *work;
    for (size_t i = 0; i < len && done < most; i++) {
        if (is_busy == 0 && i + 1 < len && !(p->pairs[data[i] * 32u + data[i + 1] / 8u] >> data[i + 1] % 8 & 1))
            continue;
        place_set next = {{0}};
        if (!p->is_line_start || i == 0 || data[i - 1] == '\n')
            next = p->first;
        done += 2;
        for (size_t w = 0; w < PATTERN_WORDS; w++)
            for (uint64_t left = now.bits[w]; left != 0; left &= left - 1) {
                add_places(&next, &p->follow[w * 64 + lowest_bit(left)]);
                done++;
            }
        uint64_t ends = 0;
        is_busy = 0;
        for (size_t w = 0; w < PATTERN_WORDS; w++) {
            now.bits[w] = next.bits[w] & p->reads[data[i]].bits[w];
            is_busy |= now.bits[w];
            ends |= now.bits[w] & p->last.bits[w];
        }
        if (ends != 0 && (!p->is_line_end || i + 1 == len || data[i + 1] == '\n' || data[i + 1] == '\r')) {
            *work -= done < most ? done : most;
            return 1;
        }
    }
    *work -= done < most ? done : most;
    return 0;
}
