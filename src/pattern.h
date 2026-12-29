#ifndef PACKGUARD_PATTERN_H
#define PACKGUARD_PATTERN_H

#include <stddef.h>
#include <stdint.h>

#define PATTERN_PLACES 256u
#define PATTERN_WORDS  (PATTERN_PLACES / 64u)

/* A set of places in a pattern. */
typedef struct {
    uint64_t bits[PATTERN_WORDS];
} place_set;

/* A pattern as an automaton without empty steps, where a place is a letter to be read (0 is unused), and the pairs it begins with. */
typedef struct {
    place_set reads[256];
    place_set follow[PATTERN_PLACES];
    place_set first;
    place_set last;
    unsigned char pairs[8192];
    size_t count;
    int is_line_start;
    int is_line_end;
} pattern;

/*
 * Compiles the len characters at text into out. A pattern has letters, any
 * letter but a line break (.), sets ([a-z], [^"]), groups with (a|b), and
 * repeats (*, +, ?, {2}, {2,}, {2,9}); \d \w \s and their opposites \D \W \S;
 * \n \r \t \xHH; and a backslash before any other sign for the sign itself. ^ at
 * the start and $ at the end ask for the start and end of a line. With nocase
 * set, letters stand for both cases.
 *
 * Returns NULL, or what is wrong with it, and stores in *at where. It is wrong
 * when it cannot be read, matches the empty text, has more than
 * PATTERN_PLACES - 1 letters with all its repeats written out, or takes more
 * than a few thousand steps to read. So the time has a limit of a few
 * milliseconds.
 */
const char *pattern_compile(pattern *out, const char *text, size_t len, int nocase, size_t *at);

/*
 * Returns 1 when p matches somewhere in the len bytes at data, otherwise 0. The
 * time is linear in len whatever the pattern and the data are.
 *
 * *work is how much may still be done, in units of a few nanoseconds: a quarter
 * for a byte that no match can begin with, and one for each place that is
 * followed otherwise. What was done is taken off it, and when it reaches 0 the
 * search ends and 0 is returned.
 */
int pattern_search(const pattern *p, const unsigned char *data, size_t len, uint64_t *work);

#endif
