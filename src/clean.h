#ifndef PACKGUARD_CLEAN_H
#define PACKGUARD_CLEAN_H

#include "normalise.h"

#include <stddef.h>

#define CLEAN_MAX_PASSES 3
#define CLEAN_MAX_BYTES ((size_t)32 << 20)

typedef enum {
    CLEAN_FINE,
    CLEAN_SYNTAX,
    CLEAN_NO_DECODER,
    CLEAN_NO_CHECKSUM,
    CLEAN_MISFIT,
    CLEAN_TABLE_USED,
    CLEAN_OTHER_CODE,
    CLEAN_LIMIT,
    CLEAN_BAD_RESULT,
    CLEAN_REASON_COUNT
} clean_reason;

/* What clean_js() did to one file: whether it changed, was solved or not and why, whether a limit was in the way, and counts. */
typedef struct {
    int changed;
    int solved;
    int unsolved;
    int is_partial;
    clean_reason reason;
    size_t passes;
    size_t tables;
    size_t strings;
    size_t calls_left;
    size_t lookups;
    size_t joins;
} clean_stats;

/*
 * Takes the work of a JavaScript obfuscator off len bytes of source and
 * returns the result as a malloc'd buffer of *out_len bytes, which the
 * caller frees. No code is run: known patterns are recognised in the syntax
 * tree and their arithmetic is done here. What is not recognised keeps its
 * bytes.
 *
 * In every file, constant strings that were cut into pieces, reversed or
 * hidden as numbers become one string literal. Where the output of
 * javascript-obfuscator is recognised, by its string table or its lookup
 * objects, the table is rotated until its checksum fits, every decoder call
 * with constant arguments becomes its string, operators and calls come out
 * of the lookup objects, a["b"] becomes a.b, !![] and ![] become true and
 * false, and the tool's own code goes once nothing refers to it. Code
 * obfuscated more than once takes up to CLEAN_MAX_PASSES passes.
 *
 * *stats says what happened. changed is set when the result differs from the
 * input. solved is set when a string table was read or a lookup object
 * undone, unsolved when the file shows the tool's rotated table but it could
 * not be read. reason says why that is, or why the file was not looked at:
 * it does not parse, no decoder was recognised, the checksum was not
 * understood or never fits, the table is used by other code, its own code
 * does something that the tool never writes, a limit was hit, or the result
 * did not parse any more, which would be a fault of this function. is_partial
 * is set when a limit, this fault or code nested deeper than the parser reads
 * is why the result is the input, so that whoever writes a file can bring it
 * about on purpose and hide code from what reads the result.
 * calls_left counts the calls to a recognised decoder that could not be
 * replaced.
 *
 * Code is dropped only when all of it is known to be the tool's, so nothing
 * can hide there: a payload among the functions of a string table leaves
 * that table unsolved. Longer texts of a table that nothing used are added
 * at the end of the file as a list, which does nothing.
 *
 * The time is linear in len apart from the rotation (table length times
 * terms of the checksum, itself bounded). It needs about 34 times len of memory
 * on the way, so files of more than BIG_WORK_BYTES take turns: this waits in
 * big_work_begin() and must not be called behind it. The result is at most
 * 4 * len + 64 KiB. When a limit is hit, when the result does not parse, or
 * when a file is larger than CLEAN_MAX_BYTES or has a syntax error, the
 * result is the input unchanged.
 *
 * Returns NULL only if memory runs out.
 */
unsigned char *clean_js(const unsigned char *data, size_t len, clean_stats *stats, size_t *out_len);

/*
 * Finds the hidden code in len bytes of cleaned JavaScript, as
 * find_payloads() does, and also every constant string of at least 16 bytes
 * that is passed directly to eval, Function, vm.runInThisContext,
 * vm.runInNewContext, vm.runInContext, vm.Script or module._compile. Every
 * payload is itself cleaned, then searched for more, up to
 * PAYLOAD_MAX_DEPTH levels and PAYLOAD_MAX_COUNT payloads in all. The
 * constant strings together stay below 4 * len + 64 KiB. out->is_partial is set
 * when one of these limits but the depth, or a payload that clean_js() reads
 * only in part, left something out. Free out with free_payloads().
 */
void find_clean_payloads(const unsigned char *data, size_t len, payload_list *out);

/* Returns a few words for a reason, such as "the checksum never fits". */
const char *clean_reason_text(clean_reason reason);

#endif
