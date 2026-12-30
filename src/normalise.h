#ifndef PACKGUARD_NORMALISE_H
#define PACKGUARD_NORMALISE_H

#include <stddef.h>

#define PAYLOAD_MAX_COUNT 64u
#define PAYLOAD_MAX_DEPTH 2
#define COLLAPSE_MIN_BYTES 16u
#define COLLAPSE_MIN_COUNT 3u

/* Decoded payloads found in one JavaScript file, each a malloc'd buffer; is_partial is set when a limit left some out. */
typedef struct {
    unsigned char *data[PAYLOAD_MAX_COUNT];
    size_t len[PAYLOAD_MAX_COUNT];
    size_t count;
    int is_partial;
} payload_list;

/*
 * Returns a malloc'd normalised token stream of len bytes of JavaScript:
 * comments and whitespace are removed, string literals become S, numbers
 * become N, and identifiers become I except for language keywords. When
 * decode is nonzero, long base64 or hex string literals and whole-file
 * base64 or hex payloads are decoded and their normalised text is appended,
 * which lets an encoded variant match the code it hides. The caller frees
 * the result. Returns NULL with errno set on failure; an empty input returns
 * an empty buffer, not NULL.
 */
unsigned char *normalise_js(const unsigned char *data, size_t len, int decode, size_t *out_len);

/*
 * Like normalise_js(), and with fixed_names nonzero the stream hides only what
 * the author of the code can choose. A string becomes what string_token() says
 * instead of S. A name for which is_platform_name() is 1 is written out where
 * the platform fixes it: after a dot, as a key of an object or pattern, as an
 * imported name and in a["name"], also when a key or a name in brackets is a
 * string. Standing alone, a name is written out only when is_platform_global()
 * is 1 for it, because anything else there is a variable that the author
 * named. Keys are told by the tokens next to them and the innermost open
 * bracket. The two kinds of stream must never be compared with each other.
 */
unsigned char *normalise_js_ex(const unsigned char *data, size_t len, int decode, int fixed_names, size_t *out_len);

/*
 * Returns 1 when s (n bytes) is a JavaScript keyword or a built-in name that
 * the token streams of normalise_js() and ast_js() keep, otherwise 0.
 */
int is_kept_name(const unsigned char *s, size_t n);

/*
 * Decodes s, the text of a string literal or a whole file, when it is one
 * base64 or hex payload of at least 16 characters whose decoded bytes are
 * mostly printable text. With trim nonzero, whitespace around it is ignored.
 * Returns 1 with a malloc'd *out on success, otherwise 0, also when memory
 * runs out.
 */
int decode_payload(const unsigned char *s, size_t n, int trim, unsigned char **out, size_t *out_len);

/*
 * Finds the encoded payloads of len bytes of JavaScript and decodes them
 * into out: the whole file when it is one base64 or hex payload, and every
 * string literal of at least 16 bytes that is one, as long as the decoded
 * bytes are mostly printable text. Decoded payloads are searched again for
 * nested payloads, up to PAYLOAD_MAX_DEPTH levels; at most PAYLOAD_MAX_COUNT
 * payloads are kept, in the order they are found. Comments are skipped,
 * and a payload whose buffer cannot be allocated is left out. Free out with
 * free_payloads().
 */
void find_payloads(const unsigned char *data, size_t len, payload_list *out);

/*
 * Appends to out, which the caller has set up, the payloads of data at one
 * level, without searching the decoded bytes again: the whole buffer when it
 * is one encoded payload, otherwise every encoded string literal in the order
 * found. Behind the last of PAYLOAD_MAX_COUNT payloads the search goes on
 * until one more is found, which only sets out->is_partial. Payloads are
 * recognised as find_payloads() describes.
 */
void find_direct_payloads(const unsigned char *data, size_t len, payload_list *out);

/*
 * Hands the malloc'd payload s of n bytes to list, which then owns it.
 * Returns 1 on success, or 0 after freeing s when list is full, which also sets
 * list->is_partial.
 */
int add_payload(payload_list *list, unsigned char *s, size_t n);

/* Returns 1 when list is full and is known to be partial, so that looking for more changes nothing, otherwise 0. */
int payloads_full(const payload_list *list);

/* Frees every payload in list and resets it to empty. */
void free_payloads(payload_list *list);

/*
 * Removes repeated blocks from a normalised token stream in place and
 * returns its new length. The stream is cut into blocks after every '}'
 * and before every function keyword;
 * every block of at least COLLAPSE_MIN_BYTES bytes that occurs
 * COLLAPSE_MIN_COUNT or more times in the stream is dropped at each
 * occurrence, since template-generated filler such as inserted dead code
 * carries nothing specific to a family. When nothing would remain, the
 * stream is left unchanged.
 */
size_t collapse_repeats(unsigned char *data, size_t len);

/*
 * Like collapse_repeats(), for a stream of normalise_js_ex() or ast_js_ex()
 * written with the same fixed_names. When it is nonzero, COLLAPSE_MIN_BYTES is
 * compared with the block's plain_length(), so visible names do not make
 * shorter code count as a block.
 */
size_t collapse_repeats_ex(unsigned char *data, size_t len, int fixed_names);

#endif
