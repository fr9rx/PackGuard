#ifndef PACKGUARD_SHAPE_TEXT_H
#define PACKGUARD_SHAPE_TEXT_H

#include <stddef.h>
#include <stdint.h>

/*
 * Returns the n tokens as text close to JavaScript, 0-terminated UTF-8 that
 * the caller frees, or NULL when memory runs out. tokens are places in words,
 * the word_count token words of ast_js(); a number that is none of them is
 * written as a question mark.
 *
 * The tokens may start and end anywhere in a stream of ast_js(), where an
 * operator stands before its operands: "( . I I S )" becomes "I.I(S)". An
 * ellipsis stands for every part that is missing because the tokens end: with
 * "_" for the ellipsis, "( . I" becomes "I._(_)". cut says that more tokens
 * would follow; the text then holds an ellipsis in any case. It is at most
 * 120 bytes, or 123 when it is cut there and closed with an ellipsis; it is
 * closed the same way at a tree nested more than 48 deep. Only words and
 * JavaScript punctuation are written, never text of a package.
 */
char *shape_text(const char *const *words, size_t word_count, const uint16_t *tokens, size_t n, int cut);

#endif
