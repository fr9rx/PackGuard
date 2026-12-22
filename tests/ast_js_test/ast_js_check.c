#include "ast_view.h"
#include "normalise.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* What a case expects: equal streams, different streams, or one exact stream. */
typedef enum { SAME, DIFF, STREAM } case_kind;

/* One case: two programs, or a program and its stream without the final space. */
typedef struct {
    case_kind kind;
    const char *group;
    const char *a;
    const char *b;
} view_case;

/* A stream and its length. */
typedef struct {
    unsigned char *data;
    size_t len;
} stream;

static const view_case cases[] = {
    { STREAM, "table: name", "a;", "I" },
    { STREAM, "table: kept names", "require; module; exports; process; console; Buffer;", "require module exports process console Buffer" },
    { STREAM, "table: kept member names", "module.exports = process;", "= . module exports process" },
    { STREAM, "table: private name", "class A { #b; c() { return this.#b } }", "class I ( field # method I function ( ) { return . this # } )" },
    { STREAM, "table: string and number", "\"x\"; 1; 10n;", "S N N" },
    { STREAM, "table: regex", "/re/g;", "R" },
    { STREAM, "table: plain template", "`a`;", "S" },
    { STREAM, "table: template", "`a${b}c`;", "T S I S )" },
    { STREAM, "table: words", "null; true; false; undefined; this;", "null true false undefined this" },
    { STREAM, "table: meta properties", "function f() { new.target; import.meta; }", "function I ( ) { new.target import.meta }" },
    { STREAM, "table: meta member", "x = import.meta.url;", "= I . import.meta I" },
    { STREAM, "table: super", "class A extends B { m() { super.m(); } }", "class I extends I ( method I function ( ) { ( . super I ) } )" },
    { STREAM, "table: binary", "a + b;", "+ I I" },
    { STREAM, "table: more binary", "x = a ** b; x = a in b; x = a instanceof b; x = a >>> b;", "= I ** I I = I in I I = I instanceof I I = I >>> I I" },
    { STREAM, "table: logical values", "x = a && b; x = a || b; x = a ?? b;", "= I && I I = I || I I = I ?? I I" },
    { STREAM, "table: unary minus and plus", "-a; +a;", "u- I u+ I" },
    { STREAM, "table: unary words", "!a; ~a; typeof a; void a; delete a.b;", "! I ~ I typeof I void I delete . I I" },
    { STREAM, "table: updates", "++a; a++; --a; a--;", "++ I p++ I -- I p-- I" },
    { STREAM, "table: assignments", "a = b; a.b += c;", "= I I += . I I I" },
    { STREAM, "table: conditional", "x = a ? b : c;", "= I ?: I I I" },
    { STREAM, "table: sequence", "x = (a, b);", "= I ,( I I )" },
    { STREAM, "table: members", "a.b; a?.b;", ". I I ?. I I" },
    { STREAM, "table: computed members", "a[b]; a?.[b];", "[. I I ?[ I I" },
    { STREAM, "table: calls", "f(a); f?.(a);", "( I I ) ?( I I )" },
    { STREAM, "table: new", "new F(a);", "new( I I )" },
    { STREAM, "table: import call", "import(a);", "( import I )" },
    { STREAM, "table: tagged template", "f`a`;", "` I S" },
    { STREAM, "table: array", "x = [a, , ...b];", "= I [ I , ... I ]" },
    { STREAM, "table: object", "x = {a: b, [c]: d};", "= I o( : I I : [ I ] I )" },
    { STREAM, "table: empty array and object", "x = []; y = {};", "= I [ ] = I o( )" },
    { STREAM, "table: accessors", "x = {get a() {}, set a(v) {}};", "= I o( get: I function ( ) { } set: I function ( I ) { } )" },
    { STREAM, "table: function", "function f(a) {}", "function I ( I ) { }" },
    { STREAM, "table: rest parameter", "function f(a, ...b) {}", "function I ( I ... I ) { }" },
    { STREAM, "table: async function", "async function f() {}", "function async: I ( ) { }" },
    { STREAM, "table: generator", "function* f() {}", "function * I ( ) { }" },
    { STREAM, "table: async generator", "async function* f() {}", "function async: * I ( ) { }" },
    { STREAM, "table: class", "class A extends B {}", "class I extends I ( )" },
    { STREAM, "table: class expression", "x = class {};", "= I class ( )" },
    { STREAM, "table: class members", "class A { m() {} get g() {} set s(v) {} f; h = 1; static {} }", "class I ( method I function ( ) { } get: I function ( ) { } set: I function ( I ) { } field I field= I N static { } )" },
    { STREAM, "table: static members", "class A { static t() {} static u = 2; static v; static get w() {} }", "class I ( static method I function ( ) { } static field= I N static field I static get: I function ( ) { } )" },
    { STREAM, "table: yield", "function* g() { yield; yield a; yield* a; }", "function * I ( ) { yield; yield I yield* I }" },
    { STREAM, "table: await", "async function f() { await a; }", "function async: I ( ) { await I }" },
    { STREAM, "table: var", "var a; var b = c;", "var I var = I I" },
    { STREAM, "table: if else", "if (a) { b } else { 1 }", "if I { I } else { N }" },
    { STREAM, "table: empty first branch", "if (a) {} else { 1 }", "if I { } else { N }" },
    { STREAM, "table: default value", "function f(a = 1) {}", "function I ( = I N ) { }" },
    { STREAM, "table: for", "for (a; b; c) {}", "for I ; I ; I { }" },
    { STREAM, "table: empty for", "for (;;) {}", "for ; ; { }" },
    { STREAM, "table: for in", "for (var k in b) {}", "forin var I I { }" },
    { STREAM, "table: for of", "for (x of b) {}", "forof I I { }" },
    { STREAM, "table: for await", "async function f() { for await (const x of b) {} }", "function async: I ( ) { forawait var I I { } }" },
    { STREAM, "table: do while", "do {} while (a);", "do { } while I" },
    { STREAM, "table: switch", "switch (a) { case b: c; default: d; }", "switch I ( case I I default I )" },
    { STREAM, "table: bare return", "function f() { return; }", "function I ( ) { return; }" },
    { STREAM, "table: return value", "function f() { return a; }", "function I ( ) { return I }" },
    { STREAM, "table: throw", "throw a;", "throw I" },
    { STREAM, "table: break and continue", "for (;;) { break; continue; }", "for ; ; { break continue }" },
    { STREAM, "table: labels", "l: for (;;) { break l; continue l; }", "label I for ; ; { break: I continue: I }" },
    { STREAM, "table: try", "try {} catch (e) {} finally {}", "try { } catch I { } finally { }" },
    { STREAM, "table: catch without name", "try {} catch {}", "try { } catch { }" },
    { STREAM, "table: with and debugger", "with (a) {} debugger;", "with I { } debugger" },
    { STREAM, "table: import default and namespace", "import a, * as b from 'm';", "import ( default I * I ) S" },
    { STREAM, "table: import named", "import { c as d } from 'm';", "import ( : I I ) S" },
    { STREAM, "table: bare import", "import 'm';", "import S" },
    { STREAM, "table: export declaration", "export var a;", "export var I" },
    { STREAM, "table: export function", "export function f() {}", "export function I ( ) { }" },
    { STREAM, "table: export list", "export { a as b } from 'm';", "export ( : I I ) S" },
    { STREAM, "table: export all as", "export * as a from 'm';", "export * I S" },
    { STREAM, "table: export all", "export * from 'm';", "export * S" },
    { STREAM, "table: export default", "export default a;", "export default I" },
    { STREAM, "table: attributes", "import a from 'm' with { type: 'json' };", "import ( default I ) S with ( : I S )" },
    { STREAM, "table: unreadable", "@", "?" },
    { STREAM, "table: empty", "", "" },
    { STREAM, "table: only comments", "// a\n/* b */\n<!-- c\n", "" },
    { STREAM, "table: only semicolons", ";;;", "" },

    { SAME, "1 brackets", "(a) + ((b));", "a+b" },
    { SAME, "1 semicolons", "a();;;b()", "a()\nb()" },
    { SAME, "1 trailing comma in array", "x = [1, 2,];", "x = [1, 2];" },
    { SAME, "1 trailing commas", "x = {a: 1,}; f(a,);", "x = {a: 1}; f(a);" },
    { SAME, "1 comments and layout", "a /* c */ + // d\n b", "a+b" },
    { SAME, "1 empty statement as body", "if (a) ;", "if (a) {}" },
    { SAME, "1 bracketed callee", "new (a.b)()", "new a.b()" },
    { SAME, "1 no automatic semicolon before a bracket", "x = a\n(b)", "x = a(b)" },
    { SAME, "1 empty else", "if (a) b(); else ;", "if (a) b();" },
    { SAME, "1 empty else block", "if (!a) b(); else {;}", "if (!a) b();" },
    { SAME, "1 empty first branch of a negation", "if (!a) {} else b();", "if (a) b();" },
    { STREAM, "1 empty first branch of two negations", "if (!!a) {;} else b();", "if ! I { ( I ) }" },
    { STREAM, "1 empty first branch of three negations", "if (!!!a) {;;} else b();", "if ! ! I { ( I ) }" },
    { STREAM, "9 three negations over full branches", "if (!!!a) {; b()} else {;; 1}", "if I { N } else { ( I ) }" },
    { STREAM, "1 empty else keeps the negations", "if (!!a) b(); else {;}", "if ! ! I { ( I ) }" },
    { STREAM, "1 both branches empty", "if (!a) {;} else {;}", "if ! I { }" },
    { DIFF, "1 empty first branch","if (a) {} else b();", "if (a) {}" },
    { DIFF, "1 brackets that group", "(a + b) * c", "a + b * c" },
    { DIFF, "1 brackets on the right", "a - (b - c)", "a - b - c" },
    { DIFF, "1 hole in an array", "x = [1, , ];", "x = [1, ];" },
    { DIFF, "1 newline after return", "function f() { return\na }", "function f() { return a }" },
    { DIFF, "1 newline before ++", "a\n++b", "a++\nb" },
    { DIFF, "1 new of a call", "new (a.b())", "new a.b()" },
    { DIFF, "1 a block stays", "{ a(); }", "a();" },

    { SAME, "2 string member", "a[\"b\"]", "a.b" },
    { SAME, "2 reserved word member", "a['if']", "a.if" },
    { SAME, "2 optional string member", "a?.['b']", "a?.b" },
    { SAME, "2 hex escape", "a['\\x62']", "a.b" },
    { SAME, "2 unicode escape", "a['\\u0062']", "a.b" },
    { SAME, "2 escape in a longer name", "a['l\\x65ngth']", "a.length" },
    { SAME, "2 kept name", "a['require']('x')", "a.require('x')" },
    { SAME, "2 chain of strings", "a['b']['c']", "a.b.c" },
    { SAME, "2 non-ASCII name", "a['\xc3\xa9']", "a.\xc3\xa9" },
    { SAME, "2 dollar and underscore", "_0['$_x1']", "_0.$_x1" },
    { SAME, "2 object key", "x = {\"b\": 1}", "x = {b: 1}" },
    { SAME, "2 kept object key", "x = {'require': 1}", "x = {require: 1}" },
    { SAME, "2 class method key", "class A { \"b\"() {} }", "class A { b() {} }" },
    { SAME, "2 class field key", "class A { static \"b\" = 1 }", "class A { static b = 1 }" },
    { SAME, "2 pattern key", "var {\"b\": c} = d", "var {b: c} = d" },
    { SAME, "2 import attribute key", "import a from 'm' with {\"type\": 'json'}", "import a from 'm' with {type: 'json'}" },
    { DIFF, "2 space in the string", "a['b c']", "a.b" },
    { DIFF, "2 variable index", "a[b]", "a.b" },
    { DIFF, "2 number index", "a[1]", "a.b" },
    { DIFF, "2 digit first", "a['1b']", "a.b" },
    { DIFF, "2 hyphen", "a['b-c']", "a.b" },
    { DIFF, "2 empty string", "a['']", "a.b" },
    { DIFF, "2 escaped space", "a['\\x20']", "a.b" },
    { DIFF, "2 joined string", "a['b' + c]", "a.b" },
    { DIFF, "2 kept against plain", "a['require']", "a.b" },
    { DIFF, "2 call against member", "a('b')", "a.b" },
    { DIFF, "2 key with a space", "x = {'b c': 1}", "x = {b: 1}" },

    { SAME, "3 let", "var a = 1", "let a = 1" },
    { SAME, "3 const", "var a = 1", "const a = 1" },
    { SAME, "3 split list", "var a, b", "var a; var b" },
    { SAME, "3 mixed kinds", "let a = 1, b = 2;", "const a = 1; var b = 2;" },
    { SAME, "3 for head", "for (var i = 0, n = x.length; i < n; i++) {}", "var i = 0; for (var n = x.length; i < n; i++) {}" },
    { SAME, "3 for head of three", "for (let a = 1, b = 'x', c = /r/;;) {}", "var a = 1; var b = 'x'; for (var c = /r/;;) {}" },
    { SAME, "3 patterns", "let {a} = b, [c] = d;", "var {a} = b; var [c] = d;" },
    { SAME, "3 exported list", "export const a = 1, b = 's';", "export const a = 1; export const b = 's';" },
    { DIFF, "3 one of two exported", "export var a = 1, b = 's';", "export var a = 1; var b = 's';" },
    { STREAM, "3 for head stream", "for (var i = 0, n = 5;;) {}", "var = I N for var = I N ; ; { }" },
    { DIFF, "3 declaration against assignment", "var a = 1", "a = 1" },
    { DIFF, "3 list against sequence", "var a = 1, b", "var a = (1, b)" },
    { DIFF, "3 all moved out of the head", "for (var a = 1, b = 2;;) {}", "var a = 1; var b = 2; for (;;) {}" },
    { DIFF, "3 one variable less", "var a, b", "var a" },

    { SAME, "4 if", "if (a) b();", "if (a) { b(); }" },
    { SAME, "4 else", "if (a) b(); else c();", "if (a) { b() } else { c() }" },
    { SAME, "4 for", "for (;;) a()", "for (;;) { a() }" },
    { SAME, "4 for in and of", "for (x in y) a(1); for (x of y) b('s');", "for (x in y) { a(1) } for (x of y) { b('s') }" },
    { SAME, "4 while", "while (a) b()", "while (a) { b() }" },
    { SAME, "4 do", "do a(); while (b)", "do { a() } while (b)" },
    { SAME, "4 with", "with (a) b()", "with (a) { b() }" },
    { SAME, "4 var body", "if (a) var x = 1", "if (a) { var x = 1 }" },
    { SAME, "4 dangling else", "if (a) if (b) c(1); else d('x');", "if (a) { if (b) { c(1) } else { d('x') } }" },
    { DIFF, "4 second statement outside", "if (a) b(); c();", "if (a) { b(); c() }" },
    { DIFF, "4 else of the outer if", "if (a) { if (b) c(1) } else d('x')", "if (a) if (b) c(1); else d('x');" },
    { DIFF, "4 empty loop", "for (;;); a()", "for (;;) a()" },

    { SAME, "5 comma statement", "a(1), b('x'), c(/r/);", "a(1); b('x'); c(/r/);" },
    { SAME, "5 nested commas", "(a(1), (b('x'), c(/r/)));", "a(1); b('x'); c(/r/);" },
    { SAME, "5 return", "function f() { return a(1), b }", "function f() { a(1); return b }" },
    { SAME, "5 throw", "throw a(1), b;", "a(1); throw b;" },
    { SAME, "5 if head", "if (a(1), b) c();", "a(1); if (b) c();" },
    { SAME, "5 for head", "for (a(1), b('x'); c;) {}", "a(1); for (b('x'); c;) {}" },
    { SAME, "5 comma body", "if (x) a(1), b('x');", "if (x) { a(1); b('x') }" },
    { SAME, "5 arrow body", "y = () => (a(1), b);", "y = function () { a(1); return b };" },
    { SAME, "5 nested commas in a return", "function f() { return a(1), (b('x'), c) }", "function f() { return a(1), b('x'), c }" },
    { SAME, "5 commas nested three deep in a return", "function f() { return a(1), (b('x'), (d(/r/), c)) }", "function f() { a(1); b('x'); d(/r/); return c }" },
    { SAME, "5 nested commas in a throw", "throw a(1), (b('x'), c);", "a(1); b('x'); throw c;" },
    { SAME, "5 nested commas before a ternary", "y = () => (a(), (b(1), c ? 1 : 's'));", "y = function () { a(); b(1); if (c) return 1; return 's' };" },
    { SAME, "5 nested commas in a for head", "for (a(1), (b('x'), c);;) {}", "for (a(1), b('x'), c;;) {}" },
    { SAME, "5 commas nested first in a for head", "for ((a(1), b('x')), c;;) {}", "a(1); b('x'); for (c;;) {}" },
    { SAME, "5 nested commas in an if head", "if (a(1), (b('x'), c)) d();", "a(1); b('x'); if (c) d();" },
    { DIFF, "5 nested commas in a loop test", "for (; a(1), (b('x'), c);) {}", "a(1); for (; b('x'), c;) {}" },
    { SAME, "5 comma then and","(a && b(1), c('x'));", "if (a) b(1); c('x');" },
    { DIFF, "5 comma in a value", "x = (a(), b)", "a(); x = b" },
    { DIFF, "5 one argument or two", "f((a, b))", "f(a, b)" },
    { DIFF, "5 for update stays", "for (;; a(1), b()) {}", "a(1); for (;; b()) {}" },
    { DIFF, "5 while head stays", "while (a(1), b) {}", "a(1); while (b) {}" },
    { DIFF, "5 order", "return a(1), b('x'), c", "return b('x'), a(1), c" },

    { SAME, "6 and", "a && b();", "if (a) b();" },
    { SAME, "6 or", "a || b();", "if (!a) b();" },
    { SAME, "6 ternary", "a ? b(1) : c('x');", "if (a) b(1); else c('x');" },
    { SAME, "6 and of a comma", "a && (b(1), c('x'));", "if (a) { b(1); c('x'); }" },
    { SAME, "6 or of a comma", "a || (b(1), c('x'));", "if (!a) { b(1); c('x') }" },
    { SAME, "6 chain of and", "a && b && c();", "if (a && b) c();" },
    { SAME, "6 ternary chain", "a ? b(1) : c ? d('x') : e(/r/);", "if (a) b(1); else if (c) d('x'); else e(/r/);" },
    { SAME, "6 and inside a ternary", "a ? (b && c(1)) : d('x')", "if (a) { if (b) c(1) } else d('x')" },
    { SAME, "6 and or comma", "a && (b || (c(1), d('x')));", "if (a) { if (!b) { c(1); d('x') } }" },
    { SAME, "6 comma of ternary branches", "x ? (y(1), z('x')) : w()", "if (x) { y(1); z('x') } else { w() }" },
    { STREAM, "6 and stream", "a && (b, c);", "if I { I I }" },
    { STREAM, "6 and of and stream", "a && b && c;", "if && I I { I }" },
    { DIFF, "6 and against or", "a && b();", "a || b();" },
    { DIFF, "6 value of and", "x = a && b();", "if (a) x = b();" },
    { DIFF, "6 nullish is not or", "a ?? b();", "a || b();" },
    { DIFF, "6 argument of and", "f(a && b())", "if (a) f(b())" },
    { DIFF, "6 grouping of and", "a && b && c();", "a && (b && c());" },
    { DIFF, "6 returned and", "function f() { return a && b }", "function f() { if (a) return b }" },

    { SAME, "7 return ternary", "function f() { return a ? 1 : 'x' }", "function f() { if (a) { return 1 } else { return 'x' } }" },
    { SAME, "7 return ternary without else", "function f() { return a ? 1 : 'x' }", "function f() { if (a) return 1; return 'x' }" },
    { SAME, "7 arrow ternary", "y = x => x ? 1 : 's';", "y = function (x) { if (x) return 1; return 's'; };" },
    { SAME, "7 nested ternaries", "function f() { return a ? 1 : b ? 'x' : /r/ }", "function f() { if (a) return 1; if (b) return 'x'; return /r/ }" },
    { SAME, "7 ternary in the first branch", "function f() { return a ? b ? 1 : 'x' : /r/ }", "function f() { if (a) { if (b) return 1; return 'x' } return /r/ }" },
    { SAME, "7 comma in a branch", "function f() { return a ? (b(), 1) : 's' }", "function f() { if (a) { b(); return 1 } return 's' }" },
    { SAME, "7 comma before the test", "function f() { return (x(), a) ? 1 : 's' }", "function f() { x(); if (a) return 1; return 's' }" },
    { STREAM, "7 return stream", "function f() { return a ? b : c }", "function I ( ) { if I { return I } return I }" },
    { DIFF, "7 branches swapped", "function f() { return a ? 1 : 'x' }", "function f() { return a ? 'x' : 1 }" },
    { DIFF, "7 returned assignment", "function f() { return x = a ? 1 : 2 }", "function f() { if (a) return x = 1; return x = 2 }" },
    { DIFF, "7 ternary argument", "function f() { return g(a ? 1 : 'x') }", "function f() { if (a) return g(1); return g('x') }" },
    { DIFF, "7 throw is not split", "throw a ? 1 : 'x'", "if (a) throw 1; throw 'x'" },

    { SAME, "8 after return", "function f() { if (a) { return 1 } else { b() } }", "function f() { if (a) { return 1 } b() }" },
    { SAME, "8 after throw", "if (a) { throw 1 } else { b() }", "if (a) { throw 1 } b()" },
    { SAME, "8 after break", "for (;;) { if (a) break; else b() }", "for (;;) { if (a) break; b() }" },
    { SAME, "8 after continue", "for (;;) { if (a) continue; else b() }", "for (;;) { if (a) continue; b() }" },
    { SAME, "8 else-if with returns", "function f() { if (a) { return 1 } else if (b) { return 'x' } else { return /r/ } }", "function f() { if (a) { return 1 } if (b) { return 'x' } return /r/ }" },
    { SAME, "8 both inner branches jump", "function f() { if (a) { if (b) { return 1 } else { return 's' } } else { c() } }", "function f() { if (a) { if (b) { return 1 } return 's' } c() }" },
    { SAME, "8 block that ends in a return", "function f() { if (a) {{ return }} else { b() } }", "function f() { if (a) {{ return }} b() }" },
    { STREAM, "8 stream", "function f() { if (a) return; else b(); }", "function I ( ) { if I { return; } ( I ) }" },
    { DIFF, "8 no jump", "if (a) { b() } else { c(1) }", "if (a) { b() } c(1)" },
    { DIFF, "8 one inner branch jumps", "function f() { if (a) { if (b) return } else { c() } }", "function f() { if (a) { if (b) return } c() }" },
    { DIFF, "8 only the else jumps", "function f() { if (a) { b() } else { return } }", "function f() { if (a) { b() } return }" },
    { DIFF, "8 bare block after the if", "function f() { if (a) return; { b() } }", "function f() { if (a) return; b() }" },

    { SAME, "else-if against else block", "if (a) { b(1) } else if (c) { d('x') } else { e() }", "if (a) { b(1) } else { if (c) { d('x') } else { e() } }" },

    { SAME, "9 negated if else", "if (!a) { b(1) } else { c('x') }", "if (a) { c('x') } else { b(1) }" },
    { SAME, "9 negated statement ternary", "!a ? b(1) : c('x');", "a ? c('x') : b(1);" },
    { SAME, "9 negated twice", "if (!!a) b(1); else c('x')", "if (a) b(1); else c('x')" },
    { SAME, "9 only the first branch jumps", "function f() { if (!a) { return } else { b() } }", "function f() { if (!a) { return } b() }" },
    { SAME, "9 only the second branch jumps", "function f() { if (!a) { b() } else { return } }", "function f() { if (a) { return } b() }" },
    { SAME, "9 both branches jump", "function f() { if (!a) { return 1 } else { return 's' } }", "function f() { if (a) { return 's' } return 1 }" },
    { SAME, "9 negated return ternary", "function f() { return !a ? 1 : 's' }", "function f() { if (a) return 's'; return 1 }" },
    { SAME, "9 after a comma", "if ((b(), !a)) c(1); else d('x');", "b(); if (a) d('x'); else c(1);" },
    { STREAM, "9 first jumps stream", "function f() { if (!a) return; else b(); }", "function I ( ) { if ! I { return; } ( I ) }" },
    { STREAM, "9 both jump stream", "function f() { return !a ? 1 : 'x' }", "function I ( ) { if I { return S } return N }" },
    { DIFF, "9 which branch jumps", "function f() { if (!a) { return } else { b() } }", "function f() { if (a) { b() } else { return } }" },
    { DIFF, "9 negation without else", "if (!a) b()", "if (a) b()" },
    { DIFF, "9 value ternary", "x = !a ? 1 : 's'", "x = a ? 's' : 1" },
    { DIFF, "9 negation kept apart", "if (!a) b(1); else c('x')", "if (a) b(1); else c('x')" },
    { DIFF, "9 minus is not not", "if (-a) b(1); else c('x')", "if (a) c('x'); else b(1)" },

    { SAME, "10 true", "x = !0", "x = true" },
    { SAME, "10 false", "x = !1", "x = false" },
    { SAME, "10 undefined", "x = void 0", "x = undefined" },
    { SAME, "10 new without brackets", "x = new F", "x = new F()" },
    { SAME, "10 new member without brackets", "x = new a.b", "x = new a.b()" },
    { STREAM, "10 stream", "x = !0; y = !1; z = void 0; new F;", "= I true = I false = I undefined new( I )" },
    { DIFF, "10 not two", "x = !2", "x = false" },
    { DIFF, "10 true against false", "x = !1", "x = true" },
    { DIFF, "10 void one", "x = void 1", "x = undefined" },
    { DIFF, "10 void of a name", "x = void a", "x = undefined" },
    { DIFF, "10 call without new", "new F", "F()" },
    { DIFF, "10 not of a string", "x = !'0'", "x = true" },
    { DIFF, "10 not not zero", "x = !!0", "x = false" },

    { SAME, "11 greater", "x = f(1) > g('s')", "x = g('s') < f(1)" },
    { SAME, "11 greater or equal", "x = a.b >= 1", "x = 1 <= a.b" },
    { SAME, "11 number on the left", "x = 1 === a", "x = a == 1" },
    { SAME, "11 string on the left", "x = 's' != a", "x = a !== 's'" },
    { SAME, "11 null on the left", "x = null == a", "x = a == null" },
    { SAME, "11 template on the left", "x = `t` === a", "x = a == 't'" },
    { SAME, "11 indexOf", "x = -1 !== a.indexOf(b)", "x = a.indexOf(b) != -1" },
    { SAME, "11 typeof", "x = 'u' == typeof y", "x = typeof y === 'u'" },
    { SAME, "11 void 0", "x = void 0 === y", "x = y === undefined" },
    { SAME, "11 undefined", "x = undefined == y", "x = y == undefined" },
    { SAME, "11 not zero", "x = !0 === y", "x = y == true" },
    { SAME, "11 unary plus", "x = +1 == y", "x = y == +1" },
    { STREAM, "11 greater stream", "x = a > 1;", "= I < N I" },
    { STREAM, "11 equality stream", "x = 1 === a; y = 'b' !== a;", "= I == I N = I != I S" },
    { DIFF, "11 direction", "x = a > 1", "x = a < 1" },
    { DIFF, "11 less is not turned", "x = 1 < a", "x = a < 1" },
    { DIFF, "11 strictness of the order", "x = a >= 1", "x = a > 1" },
    { DIFF, "11 subtraction", "x = 1 - a", "x = a - 1" },
    { DIFF, "11 addition", "x = 1 + a", "x = a + 1" },
    { DIFF, "11 two non-constants", "x = a == b.c", "x = b.c == a" },
    { DIFF, "11 two constants", "x = 1 == 's'", "x = 's' == 1" },
    { DIFF, "11 minus name is no constant", "x = -a == y", "x = y == -a" },
    { DIFF, "11 this is no constant", "x = this == y", "x = y == this" },
    { DIFF, "11 equal against not equal", "x = y == 1", "x = y != 1" },

    { SAME, "12 arrow", "x = (a) => { return a };", "x = function (a) { return a };" },
    { SAME, "12 expression body", "x = a => a;", "x = function (a) { return a };" },
    { SAME, "12 async arrow", "x = async a => a;", "x = async function (a) { return a };" },
    { SAME, "12 callback", "f(() => {});", "f(function () {});" },
    { SAME, "12 method", "x = {m() { return 1 }};", "x = {m: function () { return 1 }};" },
    { SAME, "12 method and arrow", "x = {m() { return 1 }};", "x = {m: () => 1};" },
    { SAME, "12 async generator method", "x = {async *m() {}};", "x = {m: async function* () {}};" },
    { SAME, "12 computed method", "x = {[k]() {}};", "x = {[k]: function () {}};" },
    { SAME, "12 shorthand", "x = {a};", "x = {a: a};" },
    { SAME, "12 kept shorthand", "x = {require, process};", "x = {require: require, process: process};" },
    { SAME, "12 shorthand pattern", "var {a} = b;", "var {a: a} = b;" },
    { SAME, "12 shorthand with default", "var {a = 1} = b;", "var {a: a = 1} = b;" },
    { STREAM, "12 shorthand stream", "module.exports = {process};", "= . module exports o( : process process )" },
    { STREAM, "12 arrow stream", "x = async a => a;", "= I function async: ( I ) { return I }" },
    { STREAM, "12 method stream", "x = {m() {}};", "= I o( : I function ( ) { } )" },
    { DIFF, "12 getter against method", "x = {get a() {}};", "x = {a() {}};" },
    { DIFF, "12 named function", "x = {a: function a() {}};", "x = {a() {}};" },
    { DIFF, "12 shorthand against value", "x = {a: 1};", "x = {a};" },
    { DIFF, "12 generator", "x = () => {};", "x = function* () {};" },
    { DIFF, "12 async", "x = async () => {};", "x = () => {};" },
    { DIFF, "12 object body", "x = () => ({});", "x = () => {};" },
    { DIFF, "12 class method against field", "class A { m() {} }", "class A { m = function () {} }" },
    { DIFF, "12 method against object", "x = {a() {}};", "x = {a: {}};" },

    { SAME, "13 plus", "a += 1", "a = a + 1" },
    { SAME, "13 minus times divide", "a -= 1; a *= 2; a /= b;", "a = a - 1; a = a * 2; a = a / b;" },
    { SAME, "13 modulo and power", "a %= 1; a **= 2;", "a = a % 1; a = a ** 2;" },
    { SAME, "13 shifts", "a <<= 1; a >>= 2; a >>>= 3;", "a = a << 1; a = a >> 2; a = a >>> 3;" },
    { SAME, "13 bits", "a &= 1; a |= 2; a ^= 3;", "a = a & 1; a = a | 2; a = a ^ 3;" },
    { SAME, "13 logical", "a &&= b; a ||= 'x'; a \?\?= 1;", "a = a && b; a = a || 'x'; a = a ?? 1;" },
    { STREAM, "13 stream", "a += b;", "= I + I I" },
    { STREAM, "13 logical stream", "a ||= b;", "= I || I I" },
    { DIFF, "13 member target", "a.b += c", "a.b = a.b + c" },
    { DIFF, "13 index target", "a[0] += 1", "a[0] = a[0] + 1" },
    { DIFF, "13 this member", "this.x += 1", "this.x = this.x + 1" },
    { DIFF, "13 increment", "a += 1", "a++" },
    { DIFF, "13 operand order", "a += b.c", "a = b.c + a" },
    { DIFF, "13 operator", "a -= 1", "a += 1" },

    { SAME, "14 while", "while (a) b()", "for (; a;) b()" },
    { SAME, "14 while not zero", "while (!0) {}", "for (; !0;) {}" },
    { SAME, "14 labelled while", "l: while (a) continue l;", "l: for (; a;) continue l;" },
    { STREAM, "14 stream", "while (a) {}", "for ; I ; { }" },
    { DIFF, "14 do while", "while (a) { b() }", "do { b() } while (a)" },
    { DIFF, "14 no test", "while (1) {}", "for (;;) {}" },
    { DIFF, "14 if", "while (a) {}", "if (a) {}" },
    { DIFF, "14 update", "for (; a; b()) {}", "while (a) { b() }" },

    { SAME, "name escape", "\\u0061bc(1)", "abc(1)" },
    { SAME, "name escape of a kept name", "\\u0072equire('m')", "require('m')" },
    { SAME, "name escape with braces", "var \\u{61} = 1", "var a = 1" },
    { SAME, "escape in a string", "x = '\\u0041'", "x = 'A'" },
    { STREAM, "kept property names", "a.require.module.process;", ". . . I require module process" },
    { DIFF, "kept property against plain", "a.require(1)", "a.b(1)" },

    { SAME, "tool: terser and chain", "function f(a) { if (a) { g(1); h('x'); } }", "function f(a){a&&(g(1),h(\"x\"))}" },
    { SAME, "tool: terser or chain", "function f(a) { if (!a) { g(); } }", "function f(a){a||g()}" },
    { SAME, "tool: terser conditional return", "function f(a, b) { if (a) { return b; } return null; }", "function f(n,r){return n?r:null}" },
    { SAME, "tool: terser literals", "var x = true; var y = false; var z = undefined;", "var x=!0,y=!1,z=void 0;" },
    { SAME, "tool: esbuild for body", "function f(n) {\n  for (var i = 0; i < n; i++) {\n    g(i);\n  }\n}", "function f(n){for(var i=0;i<n;i++)g(i)}" },
    { SAME, "tool: esbuild arrow", "const add = (a, b) => {\n  return a + b;\n};", "const add=(d,e)=>d+e;" },
    { SAME, "tool: terser while", "while (x > 0) { x -= 1; }", "for(;x>0;)x-=1;" },
    { SAME, "tool: terser if else calls", "if (a) { b(); } else { c(1); }", "a?b():c(1);" },
    { SAME, "tool: terser guard clause", "function f(x) {\n  if (x === undefined) {\n    throw new Error('no');\n  }\n  return x;\n}", "function f(n){if(void 0===n)throw new Error(\"no\");return n}" },
    { SAME, "tool: terser comma return", "function f(a) {\n  var r;\n  r = g(a);\n  log(r);\n  return r;\n}", "function f(n){var t;return t=g(n),log(t),t}" },
    { SAME, "tool: esbuild exports", "module.exports = { a: a, b: function () { return this.a; } };", "module.exports={a,b(){return this.a}};" },
    { SAME, "tool: terser indexOf", "function f(s) { return s.indexOf('a') !== -1; }", "function f(n){return-1!==n.indexOf(\"a\")}" },
    { SAME, "tool: terser typeof", "var w = typeof window !== 'undefined';", "var w=\"undefined\"!=typeof window;" },
    { SAME, "tool: terser merged declarations", "const fs = require('fs');\nconst data = fs.readFileSync(p);\nsend(data);", "const r=require(\"fs\"),e=r.readFileSync(p);send(e);" },
    { SAME, "tool: minifier brackets and quotes", "process[\"env\"][\"HOME\"];", "process.env.HOME" },
    { SAME, "tool: esbuild class", "class A {\n  constructor(x) {\n    this.x = x;\n  }\n  get y() {\n    return this.x;\n  }\n}", "class A{constructor(c){this.x=c}get y(){return this.x}}" },
    { DIFF, "tool: and against or output", "function f(a){a&&g()}", "function f(a){a||g()}" },
    { DIFF, "tool: branch order", "function f(a,b){return a?b:null}", "function f(a,b){return a?null:b}" },
};

static int failures;

/*
 * Prints one PASS or FAIL line and counts a failure.
 */
static void check(const char *name, int ok)
{
    printf("%s %s\n", ok ? "PASS" : "FAIL", name);
    if (!ok)
        failures++;
}

/*
 * Returns 1 when the tokens of s are separated by single spaces, s ends with
 * a space and '{' and '}' stand only as tokens of their own, otherwise 0.
 */
static int well_formed(const stream *s)
{
    if (s->len == 0)
        return 1;
    if (s->data[0] == ' ' || s->data[s->len - 1] != ' ')
        return 0;
    for (size_t i = 0; i < s->len; i++) {
        unsigned char c = s->data[i];
        if (c < ' ' || (c == ' ' && i > 0 && s->data[i - 1] == ' '))
            return 0;
        if ((c == '{' || c == '}') && ((i > 0 && s->data[i - 1] != ' ') || s->data[i + 1] != ' '))
            return 0;
    }
    return 1;
}

/*
 * Returns the stream of len bytes of text and reports one that cannot be made
 * or is not well formed.
 */
static stream view_bytes(const char *text, size_t len, int decode)
{
    stream s = {NULL, 0};
    s.data = ast_js((const unsigned char *)text, len, decode, &s.len);
    if (s.data == NULL) {
        s.len = 0;
        check("ast_js() returns a stream", 0);
    } else if (!well_formed(&s)) {
        check("the stream is well formed", 0);
        printf("  source: %s\n  stream: [%.*s]\n", text, (int)s.len, (const char *)s.data);
    }
    return s;
}

/* Returns the stream of a string. */
static stream view(const char *text, int decode)
{
    return view_bytes(text, strlen(text), decode);
}

/* Returns 1 when two streams hold the same bytes, otherwise 0. */
static int equal(const stream *a, const stream *b)
{
    return a->data != NULL && b->data != NULL && a->len == b->len
           && memcmp(a->data, b->data, a->len) == 0;
}

/* Prints a stream under label. */
static void show(const char *label, const stream *s)
{
    printf("  %s [%.*s]\n", label, (int)s->len, s->data ? (const char *)s->data : "");
}

/*
 * Returns 1 when s is the text of expected followed by one space, or empty
 * for an empty expected, otherwise 0.
 */
static int matches(const stream *s, const char *expected)
{
    size_t n = strlen(expected);
    if (n == 0)
        return s->data != NULL && s->len == 0;
    return s->data != NULL && s->len == n + 1 && memcmp(s->data, expected, n) == 0
           && s->data[n] == ' ';
}

/* Runs every case of the table. */
static void check_table(void)
{
    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        const view_case *c = &cases[i];
        stream a = view(c->a, 0);
        stream b = {NULL, 0};
        int ok;
        if (c->kind == STREAM) {
            ok = matches(&a, c->b);
        } else {
            b = view(c->b, 0);
            ok = c->kind == SAME ? equal(&a, &b) : a.data && b.data && !equal(&a, &b);
        }
        check(c->group, ok);
        if (!ok) {
            printf("  a: %s\n", c->a);
            show("stream a:", &a);
            if (c->kind == STREAM) {
                printf("  expected: [%s%s]\n", c->b, c->b[0] ? " " : "");
            } else {
                printf("  b: %s\n", c->b);
                show("stream b:", &b);
            }
        }
        free(a.data);
        free(b.data);
    }
}

/* Writes the base64 or hex form of text to out, which must have room for it. */
static void encode(const char *text, int hex, char *out)
{
    static const char digits[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t n = strlen(text);
    size_t o = 0;
    if (hex) {
        for (size_t i = 0; i < n; i++)
            o += (size_t)snprintf(out + o, 3, "%02x", (unsigned char)text[i]);
        out[o] = '\0';
        return;
    }
    for (size_t i = 0; i < n; i += 3) {
        size_t left = n - i;
        unsigned v = (unsigned)(unsigned char)text[i] << 16;
        if (left > 1)
            v |= (unsigned)(unsigned char)text[i + 1] << 8;
        if (left > 2)
            v |= (unsigned char)text[i + 2];
        out[o++] = digits[v >> 18];
        out[o++] = digits[(v >> 12) & 63];
        out[o++] = left > 1 ? digits[(v >> 6) & 63] : '=';
        out[o++] = left > 2 ? digits[v & 63] : '=';
    }
    out[o] = '\0';
}

/*
 * Checks one comparison of payload streams and prints both on a failure.
 */
static void check_streams(const char *name, const stream *got, const stream *want, int same)
{
    int ok = got->data && want->data && equal(got, want) == same;
    check(name, ok);
    if (!ok) {
        show("got: ", got);
        show(same ? "want:" : "not: ", want);
    }
}

/*
 * Checks a payload as a whole file and inside a string literal, with and
 * without decoding.
 */
static void check_payload(const char *code, int hex)
{
    char encoded[1024], whole[1100], call[1100];
    encode(code, hex, encoded);
    snprintf(whole, sizeof whole, "%s\n", encoded);
    snprintf(call, sizeof call, "run(\"%s\");", encoded);
    const char *kind = hex ? "hex" : "base64";
    char name[96];

    stream plain = view(code, 0);
    stream off = view(whole, 0);
    stream on = view(whole, 1);
    snprintf(name, sizeof name, "payload: whole %s file, decode 1", kind);
    check_streams(name, &on, &plain, 1);
    snprintf(name, sizeof name, "payload: whole %s file, decode 0", kind);
    check_streams(name, &off, &plain, 0);
    free(off.data);
    free(on.data);

    char expected[2048];
    snprintf(expected, sizeof expected, "( I %.*sS )", (int)plain.len,
             plain.data ? (const char *)plain.data : "");
    stream string_on = view(call, 1);
    stream string_off = view(call, 0);
    snprintf(name, sizeof name, "payload: %s string literal, decode 1", kind);
    check(name, matches(&string_on, expected));
    if (!matches(&string_on, expected)) {
        show("got: ", &string_on);
        printf("  want: [%s ]\n", expected);
    }
    snprintf(name, sizeof name, "payload: %s string literal, decode 0", kind);
    check(name, matches(&string_off, "( I S )"));
    if (!matches(&string_off, "( I S )"))
        show("got: ", &string_off);
    free(string_on.data);
    free(string_off.data);
    free(plain.data);
}

/*
 * Checks that a payload found inside a payload stays encoded.
 */
static void check_nested_payload(void)
{
    const char *innermost = "console.log(require('os').hostname());";
    char inner[256], middle[400], outer[600], twice[800];
    encode(innermost, 0, inner);
    snprintf(middle, sizeof middle, "run(\"%s\");", inner);
    encode(middle, 0, outer);

    stream want = view(middle, 0);
    stream got = view(outer, 1);
    check_streams("payload: a string inside a whole-file payload is not decoded", &got, &want, 1);
    free(got.data);

    char call[700], expected[1024];
    snprintf(call, sizeof call, "go(\"%s\");", outer);
    got = view(call, 1);
    snprintf(expected, sizeof expected, "( I %.*sS )", (int)want.len,
             want.data ? (const char *)want.data : "");
    check("payload: a payload inside a string payload is not decoded", matches(&got, expected));
    if (!matches(&got, expected)) {
        show("got: ", &got);
        printf("  want: [%s ]\n", expected);
    }
    free(got.data);
    free(want.data);

    encode(outer, 0, twice);
    want = view(outer, 0);
    got = view(twice, 1);
    check_streams("payload: a file encoded twice is decoded once", &got, &want, 1);
    free(got.data);
    free(want.data);
}

/*
 * Checks that a payload whose text is an identifier name is decoded where a
 * plain string would become a property name.
 */
static void check_payload_name(void)
{
    const char *member = "b['Y29uc29sZS5sb2coImhpIikx'];";
    const char *key = "x = {'Y29uc29sZS5sb2coImhpIikx': 1};";
    stream s = view(member, 1);
    check("payload: as a member name, decode 1", matches(&s, "[. I ( . console I S ) ? S"));
    free(s.data);
    s = view(member, 0);
    check("payload: as a member name, decode 0", matches(&s, ". I I"));
    free(s.data);
    s = view(key, 1);
    check("payload: as a key, decode 1", matches(&s, "= I o( : ( . console I S ) ? S N )"));
    free(s.data);
    s = view("b['length'];", 1);
    check("payload: a short name stays a name, decode 1", matches(&s, ". I I"));
    free(s.data);
}

/* Checks the empty inputs. */
static void check_empty(void)
{
    size_t len = 1;
    unsigned char *out = ast_js(NULL, 0, 0, &len);
    check("NULL input of length 0 gives an empty buffer", out != NULL && len == 0);
    free(out);
    len = 1;
    out = ast_js((const unsigned char *)"", 0, 1, &len);
    check("empty input with decoding gives an empty buffer", out != NULL && len == 0);
    free(out);
}

/*
 * Returns how many times text occurs in the stream.
 */
static size_t count_of(const stream *s, const char *text)
{
    size_t n = strlen(text), found = 0;
    for (size_t i = 0; i + n <= s->len; i++)
        if (memcmp(s->data + i, text, n) == 0)
            found++;
    return found;
}

/*
 * Checks that collapse_repeats() cuts a stream at its functions: three equal
 * ones are dropped, two stay.
 */
static void check_collapse(void)
{
    const char *two = "function a(x) { return x + 1 } function b(y) { return y + 2 } x('s');";
    const char *three = "function a(x) { return x + 1 } function b(y) { return y + 2 }\n"
                        "function c(z) { return z + 3 } x('s');";
    const char *four = "function a(x) { return x + 1 } x('s'); function b(x) { return x + 1 }\n"
                       "function c(x) { return x + 1 } function d(x) { return x + 1 }";
    const char *body = "{ return + I N }";

    stream s = view(two, 0);
    size_t before = s.len;
    if (s.data != NULL)
        s.len = collapse_repeats(s.data, s.len);
    check("collapse_repeats() keeps two equal functions", s.len == before && count_of(&s, body) == 2);
    free(s.data);

    s = view(three, 0);
    before = s.len;
    if (s.data != NULL)
        s.len = collapse_repeats(s.data, s.len);
    check("collapse_repeats() drops three equal functions",
          s.len < before && count_of(&s, body) == 0 && count_of(&s, "( I S )") == 1);
    if (count_of(&s, body) != 0)
        show("stream:", &s);
    free(s.data);

    s = view(four, 0);
    if (s.data != NULL)
        s.len = collapse_repeats(s.data, s.len);
    check("collapse_repeats() drops repeated functions around other code",
          count_of(&s, body) == 0 && count_of(&s, "( I S )") == 1);
    if (count_of(&s, body) != 0)
        show("stream:", &s);
    free(s.data);
}

int main(void)
{
    check_table();
    check_empty();
    check_payload("const h = require('os').hostname();\nif (h) { send(h); }", 0);
    check_payload("function go(a) { return a ? process.env : null }", 0);
    check_payload("console.log(require('os').platform());", 1);
    check_nested_payload();
    check_payload_name();
    check_collapse();
    printf("%s (%d failed)\n", failures ? "SOME FAILED" : "ALL PASS", failures);
    return failures != 0;
}
