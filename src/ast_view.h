#ifndef PACKGUARD_AST_VIEW_H
#define PACKGUARD_AST_VIEW_H

#include <stddef.h>

/*
 * Returns a malloc'd token stream of the syntax tree of len bytes of
 * JavaScript, written in one standard form, so that code a minifier or an
 * obfuscator rewrote gives nearly the same stream as the original. The
 * caller frees the result. An empty input returns an empty buffer. Returns
 * NULL with errno set when memory runs out; code that cannot be parsed is
 * not a failure (see js_parse()).
 *
 * When decode is nonzero, encoded payloads are read as normalise_js() reads
 * them (see decode_payload()): a file that is one payload is decoded and
 * parsed instead of the file, and the stream of an encoded string literal's
 * payload is written just before its S. Payloads are not searched again.
 *
 * The stream is a fingerprint, not a program. Some rules below swap two
 * operands (a > b becomes b < a) or treat a ||= b as a = a || b, which can
 * change what a program does, but never which parts it is made of. Apart
 * from swapped operands every rule keeps the order of evaluation.
 *
 * ENCODING (frozen for v13; changing it makes calibrated thresholds void)
 *
 * The tree in pre-order, operator before operands, every token followed by
 * one space. '{' and '}' appear only around function bodies and blocks, and
 * "function " only at the start of a function, so collapse_repeats() cuts
 * the stream as it cuts the normalised one.
 *
 *   name              I, or the name itself when is_kept_name() keeps it
 *   #name             #
 *   string, number    S  N (BigInt too)
 *   regex             R
 *   `a`  `a${b}c`     S  T S b S )
 *   null true false   the word; also undefined, this, super,
 *                     import.meta, new.target
 *   a + b  -a  !a     + a b   u- a   ! a (every binary, logical and unary
 *                     operator alike; unary + and - are u+ and u-)
 *   ++a  a++          ++ a  p++ a
 *   a = b  a.b += c   = a b  += . a b c   (a default value in a pattern is
 *                     written like a = b)
 *   a ? b : c         ?: a b c
 *   a, b              ,( a b )
 *   a.b  a?.b         . a b  ?. a b
 *   a[b]  a?.[b]      [. a b  ?[ a b
 *   f(a)  f?.(a)      ( f a )  ?( f a )
 *   new F(a)          new( F a )
 *   import(a)         ( import a )
 *   f`a`              ` f S
 *   [a, , ...b]       [ a , ... b ]
 *   {a: b, [c]: d}    o( : a b : [ c ] d )   get and set: get: key function
 *   function f(a) {}  function f ( a ) { }   marks before the name: async: *
 *   class A extends B class A extends B ( members )
 *     members         method key function, get: set:, field key,
 *                     field= key value, static { }; static before the first
 *                     word of a static one
 *   yield  yield a    yield;  yield a  yield* a      await a
 *   var a  var a = b  var a  var = a b
 *   if else           if a { } else { }
 *   for (a; b; c)     for a ; b ; c { }
 *   for in, of, await forin a b { }  forof a b { }  forawait a b { }
 *   do while          do { } while a
 *   switch            switch a ( case b ... default ... )
 *   return throw      return;  return a  throw a
 *   break continue    break  break: I  continue  continue: I
 *   a: statement      label I statement
 *   try               try { } catch a { } finally { }
 *   with, debugger    with a { }  debugger
 *   import            import ( default a * b : c d ) S   import S
 *   export            export declaration   export ( : a b ) S
 *                     export * a S   export default a
 *     attributes      with ( : key S )
 *   unreadable code   ?
 *
 * STANDARD FORM (the numbers are those of specs/stage1-ast-view.md)
 *
 *  1  Brackets, layout, comments, semicolons, trailing commas and empty
 *     statements leave no trace, and neither does an else with nothing else
 *     in it.
 *  2  a["b"] is a.b, and {"b": 1} is {b: 1}, in classes, patterns and import
 *     attributes too, when the string's value is an identifier name,
 *     whatever escapes spell it. A payload that is to be decoded stays a
 *     string.
 *  3  var, let and const are var, one declaration per variable, each with an
 *     export of its own when they are exported. In the head of a for loop
 *     all but the last declaration move before the loop.
 *  4  The body of if, else, a loop or with is a block; else if is an else
 *     with an if in its block.
 *  5  a, b; and return a, b and throw a, b and if (a, b) and for (a, b;;)
 *     put a; before the statement that uses b.
 *  6  The statements a && b, a || b and a ? b : c are if statements.
 *  7  return a ? b : c is an if with a return in both branches; the
 *     expression body of an arrow function is such a return.
 *  8  else after a branch that ends in return, throw, break or continue
 *     (JS_JUMPS) is dropped and its body follows the if.
 *  9  if (!a) b else c is if (a) c else b. Rule 8 goes first when only the
 *     first branch jumps, so that if (!a) return; else b is written as
 *     if (!a) return; b, and rule 9 goes first in every other case.
 * 10  !0, !1, void 0 and new F are true, false, undefined and new F().
 * 11  a > b is b < a and a >= b is b <= a; a constant on the left of an
 *     equality moves right when the other side is not one too; === and !==
 *     are == and !=. A constant is a literal, a template without
 *     expressions, undefined, or a number after one of - + ! void.
 * 12  An arrow function is a function, an object's method a property with a
 *     function, and {a} is {a: a}.
 * 13  a += b, and every other compound assignment, is a = a + b when a is a
 *     plain name.
 * 14  while (a) is for (; a; ).
 *
 * The rules are applied until none fits, so the result of one can feed the
 * next: a && (b, c) becomes if (a) {b; c}.
 */
unsigned char *ast_js(const unsigned char *data, size_t len, int decode, size_t *out_len);

/*
 * Like ast_js(), and with fixed_names nonzero the stream hides only what the
 * author of the code can choose. It differs from the encoding above in this:
 *
 *   a name            also written out when is_platform_global() is 1 for it
 *   a key             also written out when is_platform_name() is 1 for it: b in
 *                     a.b, a?.b and a["b"], the names of the members of
 *                     objects, patterns and classes, the name that an import
 *                     takes from a module, and both names of an export
 *   a string          what string_token() says, also for a template without
 *                     expressions and for each text part of one with them
 *
 * The two kinds of stream must never be compared with each other, and a count
 * model reads only the kind it was counted from.
 */
unsigned char *ast_js_ex(const unsigned char *data, size_t len, int decode, int fixed_names, size_t *out_len);

#endif
