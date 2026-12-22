#ifdef _WIN32
#include <windows.h>
#endif

#include "ast_view.h"
#include "jsparse.h"
#include "normalise.h"
#include "tree_walk.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define HOSTILE_BYTES ((size_t)1 << 20)
#define TIME_LIMIT 1.0
#define AFTER_CODE "\nfunction after() { debugger; }\n"
#define AFTER_TYPES "FunctionDeclaration Identifier BlockStatement DebuggerStatement"

/* One language feature: the name of its case file and the source in it. */
typedef struct {
    const char *name;
    const char *src;
} feature_case;

/* One piece of broken code: its bytes, the types that must survive, and whether a later function must. */
typedef struct {
    const char *name;
    const char *src;
    size_t len;
    const char *kept;
    int after;
} broken_case;

/* One hostile input: a unit repeated to fill it or its first half, another for the second half, and a start. */
typedef struct {
    const char *name;
    const char *head;
    const char *tail;
    const char *prefix;
} hostile_case;

#define BROKEN(name, src, kept, after) { name, src, sizeof src - 1, kept, after }
#define REPEAT(name, unit) { name, unit, NULL, NULL }
#define HALVES(name, head, tail) { name, head, tail, NULL }
#define AFTER_START(name, prefix, unit) { name, unit, NULL, prefix }

static const feature_case features[] = {
    { "class_empty", "class A {}" },
    { "class_extends", "class A extends B.c {}" },
    { "class_extends_call", "class A extends mix(B, C) { constructor() { super(); super.x = super.y(); } }" },
    { "class_fields", "class A { a; b = 1; \"c\" = 2; 3 = 4; [d] = e; static f; static g = () => this; }" },
    { "class_fields_asi", "class A {\n  a\n  b = 1\n  [c]\n  static d\n  e() {}\n}" },
    { "class_private", "class A { #x; #y = 1; #m() { return this.#x + this?.#y; } static #s; has(o) { return #x in o; } }" },
    { "class_static_block", "class A { static { var a = 1; this.b = a; } static {} }" },
    { "class_accessors", "class A { get a() { return 1 } set a(v) {} static get b() { return 2 } static set b(v) {} get [c]() {} get #d() { return 1 } }" },
    { "class_methods", "class A { m() {} static n(a, b) {} *g() {} async h() {} async *i() {} static async *j() {} [k]() {} \"l\"() {} 5() {} }" },
    { "class_plain_names", "class A { static() {} get() {} set() {} async() {} await() {} static = 1; get; set; static async; }" },
    { "class_expression", "const a = class {}; const b = class C extends D { m() {} };" },
    { "class_computed_await", "async function f() { class A { [await x]() {} static [await y] = 1; get [await z]() {} } }" },
    { "class_computed_yield", "function* f() { x = class { [yield]() {} [yield 1] = 2; static async *[yield* a]() {} }; }" },
    { "class_computed_top_await", "class A { [await x]() {} [await y] = 1; }" },
    { "class_semicolons","class A { ;; m() {};; a = 1; }" },
    { "function_forms", "function a(b, c) { return b } async function d() {} function* e() {} async function* f() {} (function () {}); (function g() {});" },
    { "generator_yield", "function* a() { yield; yield 1; yield* b(); const c = yield d; yield\ne }" },
    { "async_await", "async function a() { await b; await (await c)(); for await (const d of e) {} }" },
    { "object_methods", "x = { a() {}, async b() {}, *c() {}, async *d() {}, get e() { return 1 }, set e(v) {}, [f]() {}, \"g\"() {}, 1() {} };" },
    { "object_forms", "x = { a, b: 1, \"c\": 2, 3: 4, [d]: 5, ...e, __proto__: null, if: 1, class: 2 };" },
    { "object_plain_names", "x = { get: 1, set: 2, async: 3, static: 4, await: 5, of: 6, let: 7, yield: 8 }; y = { get, set, async, of };" },
    { "arrow_params", "a => 1; () => 2; (b) => 3; (c, d) => 4; (e, ...f) => 5; ({ g }) => 6; ([h]) => 7; (i = 1, { j } = {}, [k] = []) => 8; (l,) => 9;" },
    { "arrow_async", "async a => 1; async () => 2; async (b, c) => { await b }; x = async (d) => await d;" },
    { "arrow_bodies", "x = () => {}; x = () => ({}); x = () => (1, 2); x = a => b => c => a; x = () => a ? b : c; x = () => { return 1 };" },
    { "arrow_newline_bracket", "x = () => {}\n(a)\ny = () => {}\n[b]" },
    { "async_not_arrow", "async(a, b); async\n(c); x = async; async ++; async\nfunction d() {}" },
    { "paren_not_arrow", "(a); (a, b); x = (a) ? b : c; (a = 1, b);" },
    { "destructure_decl", "var [a, , b = 1, ...c] = d; let { e, f: g, h = 2, i: { j }, [k]: l, ...m } = n; const [[o], { p }] = q;" },
    { "destructure_params", "function f([a, b], { c, d: e = 1 }, ...[g, h]) {} function i({ j } = {}, k = 1) {}" },
    { "destructure_assign", "[a, b] = [b, a]; ({ c, d: e.f, ...g } = h); [i.j, k[l], ...m] = n; [o = 1, [p] = q] = r; ({ s = 1 } = t);" },
    { "destructure_for", "for (const [a, b] of c) {} for (var { d } in e) {} for ([f, g] of h) {} for ({ i } of j) {} for (k.l in m) {}" },
    { "destructure_catch", "try {} catch ({ a, b: [c] }) {}" },
    { "rest_in_object_arrow", "x = ({ a, ...b }) => b; y = ([...c]) => c;" },
    { "spread", "f(...a, b, ...c); x = [...d, ...e]; y = { ...f, g: 1, ...h }; new I(...j);" },
    { "array_holes", "x = [, a, , b, ,]; y = [,]; z = [1,];" },
    { "optional_chain", "a?.b; a?.[c]; a?.(); a?.b.c; a.b?.c; a?.b(); a.b?.(); a?.b?.c?.(); x = a?.b ?? c;" },
    { "optional_chain_paren", "(a?.b).c; (a?.b)(); a?.[b?.c]; f(a?.b, c?.d); delete a?.b; !a?.b.c;" },
    { "optional_not_chain", "x = a?.5:1;" },
    { "nullish", "x = a ?? b ?? c; y = (a || b) ?? c; z = a ?? (b && c);" },
    { "logical_assign", "a &&= b; a ||= c; a \?\?= d; e.f &&= g; h[i] \?\?= j;" },
    { "compound_assign", "a += 1; a -= 1; a *= 1; a /= 1; a %= 1; a **= 1; a <<= 1; a >>= 1; a >>>= 1; a &= 1; a |= 1; a ^= 1;" },
    { "operators", "x = a + b * c ** d - e / f % g << h >> i >>> j & k | l ^ m && n || o; y = a == b != c === d !== e < f > g <= h >= i instanceof j in k;" },
    { "exponent_assoc", "x = a ** b ** c; y = (-a) ** b;" },
    { "unary_update", "x = !a + ~b - -c + +d; typeof e; void f; delete g.h; ++i; j++; --k; l--; m = n++ + ++o; p - -q; r + ++s; t++ + u;" },
    { "conditional_sequence", "x = a ? b : c ? d : e; y = (a, b, c); for (;; i++, j--) {}" },
    { "new_forms", "new A; new B(); new C.d(); new (e())(); new f.g[h](i); new new J()(); new K().l; new (M.n())();" },
    { "new_target", "function a() { new.target; return new.target.b }" },
    { "import_meta", "x = import.meta; y = import.meta.url;" },
    { "import_call", "import(\"a\"); import(\"b\", { with: { type: \"json\" } }); x = await import(c);" },
    { "template_plain", "x = `a`; y = ``; z = `\\` \\${ $ {`;" },
    { "template_expr", "x = `a${b}c${d}`; y = `${e}${f}`; z = `${ {g: 1}.g }`;" },
    { "template_nested", "x = `a${`b${`c${d}`}`}e`; y = `${ \"}\" }${ '`' }${ /}`/ }${ a /* } */ }`;" },
    { "template_tagged", "f`a`; f`a${b}c`; g.h`i`; j()`k`; l`m``n`; String.raw`\\u{`; new F`x`;" },
    { "template_multiline", "x = `a\nb ${\nc\n} d`;" },
    { "import_forms", "import a from \"m\"; import * as b from \"m\"; import { c, d as e, default as f } from \"m\"; import g, { h } from \"m\"; import i, * as j from \"m\"; import \"m\"; import {} from \"m\";" },
    { "import_string_name", "import { \"a b\" as c } from \"m\"; export { d as \"e f\" }; var d;" },
    { "import_attributes", "import a from \"m\" with { type: \"json\" }; import \"n\" with { \"type\": \"css\" }; export * from \"o\" with { type: \"json\" }; export { b } from \"p\" with {};" },
    { "export_declarations", "export var a = 1; export let b, c; export const d = 2; export function e() {} export async function f() {} export class G {}" },
    { "export_specifiers", "var a, b; export { a, b as c, a as default, a as if }; export { d, e as f, default as g } from \"m\"; export {};" },
    { "export_all", "export * from \"m\"; export * as a from \"m\"; export * as default from \"n\";" },
    { "export_default_expr", "export default a + 1;" },
    { "export_default_function", "export default function () {}" },
    { "export_default_async", "export default async function a() {}" },
    { "export_default_class", "export default class {}" },
    { "export_default_object", "export default { a: 1 };" },
    { "export_default_arrow", "export default async () => 1" },
    { "bigint", "x = 1n + 0x1Fn + 0o7n + 0b1n + 123456789012345678901234567890n;" },
    { "numeric_separators","x = 1_000_000 + 0xFF_FF + 0b1_0 + 0o7_7 + 1.0_1 + 1e1_0 + .5_5 + 10_0n;" },
    { "number_forms", "x = [0, 1, 1.5, .5, 5., 0., 1e5, 1E-5, 1.5e+5, .5e1, 5.e1, 0x1f, 0X1F, 0o17, 0O17, 0b11, 0B11, 017, 089, 09.5, 00];" },
    { "number_old_octal", "x = 05.a; y = [017.e1, 010];07.toString(); z = 08.5 + 019.e1 + 010 * 0.5;" },
    { "number_member", "1..toString(); 1.5.toFixed(); 1 .valueOf(); 1.0.toString(); 0x1.toString(); 5..a;" },
    { "regex_start", "/a/.test(b); x = /c/g; y = [/d/, /e/]; f(/g/); z = !/h/; w = a ? /i/ : /j/; v = { k: /l/ };" },
    { "division", "x = a / b / c; y = a /= 2; z = (a) / b; w = a[0] / 2; v = a.b / c; u = this / 2; t = 1 / 2; s = \"a\" / 1; r = `a` / 1;" },
    { "regex_after_paren", "if (a) /b/.test(c); while (d) /e/.test(f); for (;;) /g/; with (h) /i/;" },
    { "division_after_paren", "x = (a + b) / 2 / c; y = f() / g; z = h(i) /j/ k;" },
    { "regex_after_brace", "{ } /a/.test(b); function c() {} /d/.test(e); if (f) {} /g/; class H {} /i/;" },
    { "division_after_brace", "x = {} / 1; y = function () {} / 2; z = class {} / 3; w = `${ {} / 4 }`; v = { a: 1 } /b/ c;" },
    { "regex_after_bracket", "x = a[0]\n/b/g" },
    { "regex_after_name", "x = a\n/b/g.exec(c)" },
    { "regex_after_keyword", "return /a/; typeof /b/; x = c in /d/; y = e instanceof /f/; delete /g/.h; void /i/; new /j/.constructor(); if (k) throw /l/; do /m/; while (n)" },
    { "regex_after_case", "switch (a) { case /b/: break; default: /c/ }" },
    { "regex_after_yield_await", "function* a() { yield /b/g } async function c() { await /d/g }" },
    { "regex_class_slash", "x = /[/]+/; y = /[\\]/]/; z = /\\/[^/\\\\]*\\//g;" },
    { "regex_v_flag", "x = /[\\p{L}--[a-z]]/v; y = /[[a-z]&&[^aeiou\\/]]/v; z = /(?<name>a)\\k<name>/dgimsuy;" },
    { "regex_equals", "x = /=/g; y = a.split(/=/);" },
    { "regex_after_postfix", "a++ / 2; b-- /c/ d;" },
    { "asi_basic", "a = 1\nb = 2\n\nc()\n{ d } e" },
    { "asi_return", "function f() { return\na }" },
    { "asi_return_object", "function f() { return\n{ a: 1 } }" },
    { "asi_break_continue", "a: for (;;) { if (b) break\na\nif (c) continue\na }" },
    { "asi_yield", "function* f() { yield\n1 }" },
    { "asi_increment", "a\n++\nb\nc\n--\nd" },
    { "asi_postfix_newline", "x = a\n++b" },
    { "asi_async_function", "async\nfunction f() {}" },
    { "asi_async_method", "x = class { async\nm() {} }" },
    { "asi_async_arrow", "async\na => 1" },
    { "asi_do_while", "do x++; while (x < 1) y()" },
    { "asi_do_while_same_line", "do ; while (a) b" },
    { "asi_paren_line", "a = b\n(c).d()" },
    { "asi_bracket_line", "a = b\n[c].d()" },
    { "asi_template_line", "a = b\n`c`" },
    { "asi_slash_line", "a = b\n/c/g" },
    { "asi_plus_line", "a = b\n+c" },
    { "asi_minus_line", "a = b\n-c" },
    { "asi_comment_newline", "function f() { return /*\n*/ a }" },
    { "asi_let_newline", "let\na = 1" },
    { "asi_brace_end", "function f() { a() } x = function () { return 1 }" },
    { "asi_arrow_block_then_semicolonless", "const a = () => {}\nconst b = 2" },
    { "hashbang", "#!/usr/bin/env node\nconsole.log(1);" },
    { "html_comments", "<!-- open\nvar a = 1; <!-- tail\n--> close\n  /* c */ --> also\nvar b = 2;" },
    { "html_open_first_line", "<!--\nfoo()\n-->" },
    { "arrow_after_minus", "x = a-- > 0;" },
    { "top_await", "await a(); const b = await c; for await (const d of e) {}" },
    { "top_return", "if (a) return; return b;" },
    { "return_and_await", "const a = await b; if (!a) return;" },
    { "name_let", "var let = 1; let = 2; let(3); x = let + 1;" },
    { "name_let_member", "let.a = 1;" },
    { "name_async", "var async = 1; async = 2; x = async + 1; y = { async }; async.b();" },
    { "name_of", "var of = 1; for (of of of) {} for (const of in a) {}" },
    { "name_get_set_static", "var get = 1, set = 2, static = 3; get = set + static; get(set, static);" },
    { "name_await", "var await = 1; x = await;" },
    { "name_await_divided", "var await = 1; await / 1; keep.me(); x = await /2/ 3;" },
    { "name_await_function_divided", "function await() {} await / 1; keep.me();" },
    { "name_await_function","function f(await) { return await }" },
    { "name_yield", "var yield = 1; x = yield + 1;" },
    { "name_keyword_property", "a.if; a.class; a.default; a.new; a.return; a.null; a.true; a.this; a.super; a.import; a.let; a.await; x = { if: 1, new: 2 };" },
    { "labels", "a: b: for (;;) { continue a; } c: { break c; } d: e(); yield_: ;" },
    { "statements", "; debugger; {;} if (a) ; else ; while (b) ; with (c) d; throw e" },
    { "switch_statement", "switch (a) {} switch (b) { case 1: case 2: c(); break; default: d(); case 3: { e } }" },
    { "try_forms", "try {} catch {} try {} catch (a) {} finally {} try {} finally {}" },
    { "for_forms", "for (;;) {} for (var a = 0; a < 1; a++) {} for (let b = 0, c = 1; ; ) {} for (d = 0; d; d--) e(); for (var f in g); for (h of i); for (const j of k) {}" },
    { "for_in_expressions", "for (var a = (\"b\" in c); ; ) {} for ((d in e); ; ) {} for (var f = g ? h in i : j; ; ) {}" },
    { "line_separator", "a = 1\xe2\x80\xa8" "b = 2\xe2\x80\xa9" "c()" },
    { "line_separator_in_string", "x = \"a\xe2\x80\xa8" "b\"; // c\xe2\x80\xa8" "d()" },
    { "byte_order_mark", "\xef\xbb\xbf" "var a = 1;" },
    { "unicode_space", "var\xc2\xa0" "a\xe2\x80\x83" "=\xe3\x80\x80" "1;" },
    { "non_ascii_names", "var \xc3\xa9 = 1, \xcf\x80 = 2, \xe5\x90\x8d = 3, a\xe2\x80\x8c" "b = 4; \xc3\xa9.\xcf\x80(\xe5\x90\x8d);" },
    { "escaped_names", "var \\u0061 = 1, \\u{62}c = 2, d\\u0065 = 3; \\u0061.\\u0062(); x = { \\u0063: 1 }; class A { #\\u0064; }" },
    { "string_escapes", "x = 'a\\'b'; y = \"c\\\"d\"; z = 'e\\\nf'; w = '\\x41\\u0042\\u{43}\\0';" },
    { "comments", "/* a */ // b\nx /* c */ = // d\n/* e\n */ 1 /**/;" },
    { "crlf", "a = 1\r\nb = 2\rc()\r\n" },
    { "empty", "" },
    { "only_comments", "// a\n/* b */\n" },
    { "let_bracket", "let [a] = b; let {c} = d;" },
    { "getter_chain", "a.b.c.d(e)(f)[g][h].i`j`?.k;" },
    { "keywords_as_methods", "x = { delete() {}, new() {}, in: 1 }; class A { delete() {} new() {} static in() {} }" },
};

static const broken_case broken[] = {
    BROKEN("missing_paren", "foo(1, 2;", "CallExpression Identifier Literal Literal", 1),
    BROKEN("missing_bracket", "x = [1, 2;", "AssignmentExpression Identifier ArrayExpression Literal Literal", 1),
    BROKEN("missing_operand", "var a = 1;\nx = (1 + );", "VariableDeclaration VariableDeclarator Identifier Literal", 1),
    BROKEN("missing_value", "var = ;", "", 1),
    BROKEN("two_names", "var a = 1;\nb c d;", "VariableDeclaration VariableDeclarator Identifier Literal", 1),
    BROKEN("stray_brace", "a();\n}\n", "CallExpression Identifier", 1),
    BROKEN("stray_paren", "a();\n);\n", "CallExpression Identifier", 1),
    BROKEN("stray_bracket", "a();\n];\n", "CallExpression Identifier", 1),
    BROKEN("stray_punctuation", "@@@;\n", "", 1),
    BROKEN("cut_string", "a();\nx = 'never ends;\n", "CallExpression Identifier", 1),
    BROKEN("cut_string_end", "a();\nx = \"never ends", "CallExpression Identifier", 0),
    BROKEN("cut_template", "a();\nx = `never ${ends} `.concat(`", "CallExpression Identifier", 0),
    BROKEN("cut_template_hole", "a();\nx = `one ${two", "CallExpression Identifier", 0),
    BROKEN("cut_comment", "var a = 1;\n/* never ends", "VariableDeclaration VariableDeclarator Identifier Literal", 0),
    BROKEN("cut_function", "function f(a) {\n  if (a) {\n    g(1);", "FunctionDeclaration Identifier Identifier BlockStatement IfStatement Identifier BlockStatement ExpressionStatement CallExpression Identifier Literal", 0),
    BROKEN("cut_class", "class A { m() { return 1; }", "ClassDeclaration Identifier ClassBody MethodDefinition", 0),
    BROKEN("cut_object", "x = { a: 1, b: [2, 3", "Property Identifier Literal Property Identifier ArrayExpression Literal Literal", 0),
    BROKEN("cut_call", "f(g(h(1), 2", "CallExpression Identifier CallExpression Identifier CallExpression Identifier Literal Literal", 0),
    BROKEN("cut_regex", "a();\nx = /never ends", "CallExpression Identifier", 0),
    BROKEN("typescript_annotation", "let x: number = 1;", "", 1),
    BROKEN("typescript_interface", "interface A { b: string; }\n;", "", 1),
    BROKEN("typescript_function", "function g(a: string): void {}\n;", "", 1),
    BROKEN("typescript_as", "const a = b as string;", "", 1),
    BROKEN("jsx", "const e = <div>hi</div>;", "", 1),
    BROKEN("jsx_self_closing", "render(<App name=\"x\" />);", "", 1),
    BROKEN("html_page", "<!DOCTYPE html>\n<html>\n<head><title>x</title></head>\n<body><p>hello</p></body>\n</html>\n", "", 0),
    BROKEN("binary_bytes", "\x01\x02\x03\xff\xfe\x80;\n", "", 1),
    BROKEN("binary_header", "MZ\x90\x00\x03\x00\x00\x00\x04\x00\x00\x00\xff\xff", "", 0),
    BROKEN("nul_byte", "a\0b;\n", "", 1),
    BROKEN("nul_bytes_only", "\0\0\0\0;\n", "", 1),
    BROKEN("lone_backslash", "x = \\;", "", 1),
    BROKEN("division_after_increment", "x y a++ / 2; keep.me();", "CallExpression MemberExpression Identifier Identifier", 1),
    BROKEN("division_after_decrement", "x y a-- /2; keep.me();", "CallExpression MemberExpression Identifier Identifier", 1),
    BROKEN("bad_escape_name","var \\u00zz = 1;", "", 1),
};

static const hostile_case hostile[] = {
    REPEAT("open parentheses", "("),
    REPEAT("open brackets", "["),
    REPEAT("open braces", "{"),
    REPEAT("backticks", "`"),
    REPEAT("arrows", "a=>"),
    REPEAT("slashes", "/"),
    REPEAT("exclamation marks", "!"),
    REPEAT("open conditionals", "a?"),
    REPEAT("nested templates", "`${"),
    REPEAT("open regex classes", "/["),
    REPEAT("object arrows", "({a:"),
    REPEAT("method calls", "a.b("),
    REPEAT("sum chain", "a+"),
    REPEAT("string chain", "\"a+\"+"),
    REPEAT("comma chain", "a,"),
    REPEAT("string commas", "\"a,\""),
    REPEAT("if heads", "if(a)"),
    REPEAT("else-if chain", "if(a);else "),
    REPEAT("assignment chain", "x="),
    HALVES("template holes then braces", "`${", "}"),
    REPEAT("html comment lines", "<!--\n"),
    REPEAT("open functions", "function f(){"),
    REPEAT("open classes", "class A{m(){"),
    REPEAT("conditional chain", "a?b:"),
    REPEAT("member chain", "a."),
    REPEAT("call chain", "a()"),
    REPEAT("logical chain", "a&&"),
    REPEAT("new chain", "new "),
    REPEAT("labels", "a:"),
    REPEAT("comment openers", "/*"),
    REPEAT("quotes", "'"),
    REPEAT("escapes", "\\u"),
    REPEAT("statement lines", "a\n"),
    HALVES("destructuring", "[{a:", "}]"),
    AFTER_START("returned ternary chain", "return ", "a?1:"),
    AFTER_START("arrow ternary chain", "x=>", "a?1:"),
    AFTER_START("returned comma chain", "return ", "a(),"),
    AFTER_START("comma chain in an if head", "if(", "a,"),
    AFTER_START("comma chain in a for head", "for(", "a,"),
    AFTER_START("declarations in a for head", "for(var ", "a=1,"),
    REPEAT("returning else-if chain", "if(a)return;else "),
    REPEAT("negated else-if chain", "if(!a)b();else "),
    REPEAT("negated returning else-if chain", "if(!a)return;else "),
    AFTER_START("negations in an if head", "if(", "!"),
    REPEAT("comma then and", "a(),b&&c(),"),
    REPEAT("returns after a jumping if", "if(a)return;else{b()}"),
};

/* A text and how often it is repeated. */
typedef struct {
    const char *text;
    size_t count;
} piece;

/* An input in which a part that one rule strips or swaps is large, so that looking at it again and again is slow. */
typedef struct {
    const char *name;
    piece pieces[8];
} rescan_case;

static const rescan_case rescans[] = {
    { "negations over long empty starts",
      { { "if(", 1 }, { "!", 200000 }, { "a){", 1 }, { ";", 100000 }, { "b}else{", 1 }, { ";", 100000 }, { "c}", 1 } } },
    { "negations over empty branches",
      { { "if(", 1 }, { "!", 200000 }, { "a){", 1 }, { ";", 100000 }, { "}else{", 1 }, { ";", 100000 }, { "}", 1 } } },
    { "negations over one empty branch",
      { { "if(", 1 }, { "!", 200001 }, { "a){", 1 }, { ";", 100000 }, { "}else{", 1 }, { ";", 100000 }, { "c}", 1 } } },
    { "negations over jumping branches",
      { { "if(", 1 }, { "!", 200000 }, { "a){", 1 }, { ";", 100000 }, { "return}else{", 1 }, { ";", 100000 },
        { "return}", 1 } } },
    { "commas and negations in turn",
      { { "if(", 1 }, { "a,!(", 200 }, { "a", 1 }, { ")", 200 }, { "){", 1 }, { ";", 200000 }, { "b}else{;", 1 },
        { "c}", 1 } } },
    { "negations over long ternary branches",
      { { "!", 200000 }, { "a?(", 1 }, { "b,", 100000 }, { "b):(", 1 }, { "c,", 100000 }, { "c)", 1 } } },
    { "negations over a returned ternary",
      { { "return ", 1 }, { "!", 200000 }, { "a?(", 1 }, { "b,", 100000 }, { "b):(", 1 }, { "c,", 100000 }, { "c)", 1 } } },
    { "many small ifs with empty branches", { { "if(!!!a){;;;;}else{;;;b}", 40000 } } },
    { "else-if chain with long empty branches", { { "if(!a){;;;;;;;;}else ", 40000 }, { ";", 100000 } } },
    { "nested commas in a return", { { "return ", 1 }, { "(a,a,", 200 }, { "b", 1 }, { ")", 200 } } },
    { "long nested commas in a return",
      { { "return ", 1 }, { "a,", 200000 }, { "(", 1 }, { "b,", 200000 }, { "(", 1 }, { "c,", 200000 }, { "d))", 1 } } },
    { "long nested commas in a for head",
      { { "for(", 1 }, { "a,", 200000 }, { "(", 1 }, { "b,", 200000 }, { "(", 1 }, { "c,", 200000 }, { "d));;);", 1 } } },
    { "long payload as a member name", { { "x[\"", 1 }, { "YWFh", 250000 }, { "\"]", 1 } } },
    { "long payload as a key", { { "x={\"", 1 }, { "YWFh", 250000 }, { "\":1}", 1 } } },
    { "many await using", { { "await using   \t   ", 60000 } } },
    { "names after await", { { "var await;", 1 }, { "await/1;", 100000 } } },
    { "computed class keys", { { "async()=>{", 1 }, { "class A{[await a]=1}", 40000 }, { "}", 1 } } },
    { "divisions while recovering", { { "x y ", 1 }, { "a++/2 ", 100000 } } },
};

static int failures;
static tree_walker walker;

/*
 * Prints one PASS or FAIL line and counts a failure.
 */
static void check(const char *group, const char *name, int ok)
{
    printf("%s %s: %s\n", ok ? "PASS" : "FAIL", group, name);
    if (!ok)
        failures++;
}

/*
 * Parses len bytes and leaves the line of type names in walker. Returns 1
 * when the parse succeeds and the tree is well formed, otherwise 0 after
 * saying why.
 */
static int type_line(const char *src, size_t len)
{
    js_tree tree;
    if (js_parse((const unsigned char *)src, len, &tree) != 0) {
        printf("  js_parse() did not return 0\n");
        walker.line.len = 0;
        return 0;
    }
    const char *wrong = walk_tree(&walker, &tree, len);
    js_tree_free(&tree);
    if (wrong != NULL)
        printf("  %s\n", wrong);
    return wrong == NULL;
}

/*
 * Returns 1 when the space-separated names of needle appear in a row in the
 * last line of type names, otherwise 0.
 */
static int line_has(const char *needle)
{
    size_t n = strlen(needle);
    const unsigned char *line = walker.line.data;
    size_t len = walker.line.len;
    for (size_t i = 0; i + n <= len; i++)
        if ((i == 0 || line[i - 1] == ' ') && (i + n == len || line[i + n] == ' ')
            && memcmp(line + i, needle, n) == 0)
            return 1;
    return n == 0;
}

/* Prints the last line of type names under label. */
static void show_line(const char *label)
{
    printf("  %s: %.*s\n", label, (int)walker.line.len, (const char *)walker.line.data);
}

/*
 * Writes every feature case to <dir>/<name>.js, so that acorn can give the
 * expected lines. Returns 0 on success, 1 on failure.
 */
static int dump_cases(const char *dir)
{
    for (size_t i = 0; i < sizeof features / sizeof features[0]; i++) {
        char path[4096];
        snprintf(path, sizeof path, "%s/%s.js", dir, features[i].name);
        FILE *out = fopen(path, "wb");
        if (out == NULL) {
            fprintf(stderr, "cannot write %s\n", path);
            return 1;
        }
        size_t len = strlen(features[i].src);
        size_t wrote = fwrite(features[i].src, 1, len, out);
        if (fclose(out) != 0 || wrote != len) {
            fprintf(stderr, "cannot write %s\n", path);
            return 1;
        }
    }
    printf("%zu cases written to %s\n", sizeof features / sizeof features[0], dir);
    return 0;
}

/*
 * Returns the whole file at path as a malloc'd string, or NULL.
 */
static char *read_text(const char *path)
{
    FILE *in = fopen(path, "rb");
    if (in == NULL)
        return NULL;
    size_t len = 0, cap = 1 << 16;
    char *text = malloc(cap);
    while (text != NULL) {
        size_t got = fread(text + len, 1, cap - len - 1, in);
        len += got;
        if (got == 0)
            break;
        if (len + 1 == cap) {
            cap *= 2;
            char *bigger = realloc(text, cap);
            if (bigger == NULL)
                free(text);
            text = bigger;
        }
    }
    fclose(in);
    if (text != NULL)
        text[len] = '\0';
    return text;
}

/*
 * Finds the line acorn gave for the case name in the text of the expected
 * file, whose lines are <path>/<name>.js, a tab and the type names. Returns
 * the start of the names and stores their length in *len, or returns NULL.
 */
static const char *expected_line(const char *text, const char *name, size_t *len)
{
    char key[256];
    int n = snprintf(key, sizeof key, "%s.js\t", name);
    for (const char *at = strstr(text, key); at != NULL; at = strstr(at + 1, key)) {
        if (at != text && at[-1] != '/' && at[-1] != '\n')
            continue;
        const char *types = at + n;
        *len = strcspn(types, "\r\n\t");
        return types;
    }
    return NULL;
}

/* Compares the tree of every feature case with the line acorn gave for it. */
static void check_features(const char *expected_path)
{
    char *text = read_text(expected_path);
    if (text == NULL) {
        check("features", "the expected file can be read", 0);
        return;
    }
    for (size_t i = 0; i < sizeof features / sizeof features[0]; i++) {
        size_t want_len = 0;
        const char *want = expected_line(text, features[i].name, &want_len);
        int parsed = type_line(features[i].src, strlen(features[i].src));
        int ok = parsed && want != NULL && walker.line.len == want_len
                 && memcmp(walker.line.data, want, want_len) == 0;
        check("features", features[i].name, ok);
        if (!ok) {
            printf("  source: %s\n", features[i].src);
            if (want != NULL)
                printf("  acorn: %.*s\n", (int)want_len, want);
            else
                printf("  acorn: no line in the expected file\n");
            show_line("ours ");
        }
    }
    free(text);
}

/*
 * Parses every piece of broken code, alone or followed by a function, and
 * checks that there is an Error node and that the rest is still there.
 */
static void check_broken(void)
{
    for (size_t i = 0; i < sizeof broken / sizeof broken[0]; i++) {
        const broken_case *c = &broken[i];
        size_t extra = c->after ? sizeof AFTER_CODE - 1 : 0;
        size_t len = c->len + extra;
        char *src = malloc(len ? len : 1);
        if (src == NULL) {
            check("broken", c->name, 0);
            continue;
        }
        memcpy(src, c->src, c->len);
        memcpy(src + c->len, AFTER_CODE, extra);
        int parsed = type_line(src, len);
        int has_error = parsed && line_has("Error");
        int kept = parsed && line_has(c->kept);
        int after = parsed && (!c->after || line_has(AFTER_TYPES));
        check("broken", c->name, has_error && kept && after);
        if (!(has_error && kept && after)) {
            printf("  error node %d, kept code %d, later function %d\n", has_error, kept, after);
            show_line("ours");
        }
        free(src);
    }
}

/*
 * Fills len bytes of out with the prefix of c, if it has one, then its head
 * repeated, or its head in the first half and its tail in the second.
 */
static void fill(unsigned char *out, size_t len, const hostile_case *c)
{
    size_t start = c->prefix ? strlen(c->prefix) : 0;
    if (start)
        memcpy(out, c->prefix, start);
    size_t split = c->tail ? len / 2 : len;
    size_t n = strlen(c->head);
    for (size_t i = start; i < split; i++)
        out[i] = (unsigned char)c->head[(i - start) % n];
    if (c->tail == NULL)
        return;
    n = strlen(c->tail);
    for (size_t i = split; i < len; i++)
        out[i] = (unsigned char)c->tail[(i - split) % n];
}

/* Returns the wall-clock time in seconds. */
static double now(void)
{
    struct timespec t;
    timespec_get(&t, TIME_UTC);
    return (double)t.tv_sec + (double)t.tv_nsec / 1e9;
}

/*
 * Runs one input through js_parse(), a walk of the tree, ast_js() with
 * decoding and collapse_repeats(), printing and limiting the times.
 */
static void run_timed(const char *group, const char *name, const unsigned char *src, size_t size)
{
    printf("run  %s\n", name);
    fflush(stdout);
    js_tree tree;
    double start = now();
    int status = js_parse(src, size, &tree);
    double parse_time = now() - start;
    const char *wrong = status == 0 ? walk_tree(&walker, &tree, size) : "js_parse failed";
    js_tree_free(&tree);
    start = now();
    size_t len = 0;
    unsigned char *stream = ast_js(src, size, 1, &len);
    double view_time = now() - start;
    if (stream != NULL)
        collapse_repeats(stream, len);
    printf("  js_parse %.3f s, ast_js %.3f s, stream %zu bytes\n", parse_time, view_time, len);
    if (wrong != NULL)
        printf("  %s\n", wrong);
    check(group, name, wrong == NULL && stream != NULL && parse_time < TIME_LIMIT && view_time < TIME_LIMIT);
    free(stream);
    fflush(stdout);
}

/* Runs every hostile input. */
static void check_hostile(void)
{
    unsigned char *src = malloc(HOSTILE_BYTES);
    if (src == NULL) {
        check("hostile", "memory for the input", 0);
        return;
    }
    for (size_t i = 0; i < sizeof hostile / sizeof hostile[0]; i++) {
        fill(src, HOSTILE_BYTES, &hostile[i]);
        run_timed("hostile", hostile[i].name, src, HOSTILE_BYTES);
    }
    free(src);
}

/* Runs every input in which a large part is stripped or swapped again and again. */
static void check_rescans(void)
{
    for (size_t i = 0; i < sizeof rescans / sizeof rescans[0]; i++) {
        const rescan_case *c = &rescans[i];
        size_t size = 0;
        for (size_t p = 0; p < 8 && c->pieces[p].text != NULL; p++)
            size += strlen(c->pieces[p].text) * c->pieces[p].count;
        unsigned char *src = malloc(size);
        if (src == NULL) {
            check("rescan", c->name, 0);
            continue;
        }
        size_t at = 0;
        for (size_t p = 0; p < 8 && c->pieces[p].text != NULL; p++) {
            size_t n = strlen(c->pieces[p].text);
            for (size_t k = 0; k < c->pieces[p].count; k++, at += n)
                memcpy(src + at, c->pieces[p].text, n);
        }
        run_timed("rescan", c->name, src, size);
        free(src);
    }
}

/* Prints the size of the main thread's stack, which must be 1 MiB on Windows for the hostile inputs to prove anything. */
static void check_stack_size(void)
{
#ifdef _WIN32
    ULONG_PTR low = 0, high = 0;
    GetCurrentThreadStackLimits(&low, &high);
    size_t size = (size_t)(high - low);
    printf("main thread stack: %zu bytes\n", size);
    check("hostile", "the main stack is at most 1 MiB (link with -Wl,--stack,1048576)", size <= (1u << 20));
#endif
}

int main(int argc, char **argv)
{
    if (argc == 3 && strcmp(argv[1], "--dump") == 0)
        return dump_cases(argv[2]);
    check_features(argc > 1 ? argv[1] : "tests/js_parse_test/expected.txt");
    check_broken();
    check_stack_size();
    check_hostile();
    check_rescans();
    walker_free(&walker);
    printf("%s (%d failed)\n", failures ? "SOME FAILED" : "ALL PASS", failures);
    return failures != 0;
}
