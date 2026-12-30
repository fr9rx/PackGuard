#include "../../experiments/v21/tables/tables.h"
#include "../../src/count_model.h"
#include "../../src/shape_text.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define E     "\xE2\x80\xA6"
#define LONG  20000u
#define TOKEN 32u

static int failures;

/* One piece of a token stream, whether it is cut, and the text it must give. */
typedef struct {
    const char *tokens;
    int cut;
    const char *text;
} piece;

/* Prints one PASS or FAIL line and counts a failure. */
static void check(const char *name, int ok)
{
    printf("%s %s\n", ok ? "PASS" : "FAIL", name);
    if (!ok)
        failures++;
}

/* Returns the place of word in the shipped word list, or -1. */
static int find(const char *word)
{
    for (size_t i = 0; i < js_count_model.word_count; i++)
        if (strcmp(js_count_model.words[i], word) == 0)
            return (int)i;
    return -1;
}

/* Returns 1 when the piece gives its text; prints what it gave when not. */
static int gives(const piece *p)
{
    uint16_t tokens[256];
    size_t n = 0;
    for (const char *s = p->tokens; *s != '\0';) {
        char word[TOKEN];
        size_t len = strcspn(s, " ");
        memcpy(word, s, len);
        word[len] = '\0';
        int at = find(word);
        if (at < 0) {
            printf("no word %s\n", word);
            return 0;
        }
        tokens[n++] = (uint16_t)at;
        s += len + (s[len] == ' ');
    }
    char *text = shape_text(js_count_model.words, js_count_model.word_count, tokens, n, p->cut);
    int ok = text != NULL && strcmp(text, p->text) == 0;
    if (!ok)
        printf("  got:  %s\n  want: %s\n", text ? text : "NULL", p->text);
    free(text);
    return ok;
}

/* Returns 1 when text is ASCII with whole ellipses, never two in a row, and no longer than the limit, otherwise 0. */
static int is_sound(const char *text)
{
    if (text == NULL || strlen(text) > 123 || strstr(text, E E) != NULL)
        return 0;
    for (const unsigned char *s = (const unsigned char *)text; *s != '\0'; s++) {
        if (*s < 0x80)
            continue;
        if (s[0] != 0xE2 || s[1] != 0x80 || s[2] != 0xA6)
            return 0;
        s += 2;
    }
    return 1;
}

/* Returns 1 when the n tokens give a sound text, one with an ellipsis when they are cut, otherwise 0. */
static int runs_soundly(const uint16_t *tokens, size_t n, int cut)
{
    char *text = shape_text(js_count_model.words, js_count_model.word_count, tokens, n, cut);
    int ok = is_sound(text) && (!cut || strstr(text, E) != NULL);
    free(text);
    return ok;
}

/* Checks chosen pieces, every word alone, random sequences and deep nesting. */
int main(void)
{
    static const piece pieces[] = {
        {"( . I I S )", 0, "I.I(S)"},
        {"( . I I", 0, "I.I(" E ")"},
        {". I", 0, "I." E},
        {"( .", 0, E "." E "(" E ")"},
        {"=", 0, E " = " E},
        {"[. I", 0, "I[" E "]"},
        {"= I (", 0, "I = " E "(" E ")"},
        {"o( : I", 0, "{I: " E "}"},
        {"[ I ,", 0, "[I, " E "]"},
        {"T S", 0, "`S" E "`"},
        {"?:", 0, E " ? " E " : " E},
        {"( function ( ) {", 0, "(function() { " E " })(" E ")"},
        {"function I ( I", 0, "function I(I" E ") " E},
        {"function", 0, "function " E},
        {"class I (", 0, "class I { " E " }"},
        {"if", 0, "if (" E ") " E},
        {"for var = I N ;", 0, "for (var I = N; " E ") " E},
        {"switch", 0, "switch (" E ") " E},
        {"case", 0, "case " E ":"},
        {"do", 0, "do " E},
        {"import ( I", 0, "import {I" E "} from " E},
        {"{ I ; I", 0, "{ I; I " E " }"},
        {"= I + I N", 0, "I = I + N"},
        {"if ! I { return; }", 0, "if (!I) { return; }"},
        {"[. I ( I - I N )", 0, "I[I(I - N)]"},
        {"o( : I S : I N )", 0, "{I: S, I: N}"},
        {"function I ( I I ) { return I }", 0, "function I(I, I) { return I }"},
        {"* + I I I", 0, "(I + I) * I"},
        {"+ I * I I", 0, "I + I * I"},
        {"- I - I I", 0, "I - (I - I)"},
        {"- - I I I", 0, "I - I - I"},
        {"** u- I ** I I", 0, "(-I) ** I ** I"},
        {"?? || I I I", 0, "(I || I) ?? I"},
        {"u- u- I", 0, "-(-I)"},
        {"! == I S", 0, "!(I == S)"},
        {"p++ I p-- I ++ I -- I", 0, "I++; I--; ++I; --I"},
        {"typeof I void N delete . I I", 0, "typeof I; void N; delete I.I"},
        {"?: < I N S == I null", 0, "I < N ? S : I == null"},
        {",( = I N I )", 0, "(I = N, I)"},
        {"?. process I ?[ I S ?( I )", 0, "process?.I; I?.[S]; I?.()"},
        {"new( Buffer S ) new( . I I )", 0, "new Buffer(S); new I.I()"},
        {"( require S ) ( import S )", 0, "require(S); import(S)"},
        {"( function ( ) { } )", 0, "(function() { })()"},
        {"` I S ` I T S I S )", 0, "I`S`; I`S${I}S`"},
        {"T S I S )", 0, "`S${I}S`"},
        {"[ I , ... I ]", 0, "[I, , ...I]"},
        {"o( : [ I ] N get: I function ( ) { } ... I )", 0, "{[I]: N, get I() { }, ...I}"},
        {". this # = . module exports R", 0, "this.#I; module.exports = R"},
        {". I default . super catch", 0, "I.default; super.catch"},
        {"function async: * I ( = I N ... I ) { yield I yield; yield* I }", 0,
         "async function* I(I = N, ...I) { yield I; yield; yield* I }"},
        {"function async: ( ) { await I }", 0, "async function() { await I }"},
        {"class I extends I ( method I function ( ) { } static field= I N field I )", 0,
         "class I extends I { I() { } static I = N; I }"},
        {"class ( set: I function ( I ) { } static { } method # function async: ( ) { } )", 0,
         "class { set I(I) { } static { } async #I() { } }"},
        {"var I var = I N var = o( : I I ) I", 0, "var I; var I = N; var {I: I} = I"},
        {"if I { } else { if I { throw I } }", 0, "if (I) { } else { if (I) { throw I } }"},
        {"for var = I N ; < I . I I ; p++ I { continue }", 0, "for (var I = N; I < I.I; I++) { continue }"},
        {"for ; ; { break }", 0, "for (;;) { break }"},
        {"forin var I I { } forof var I I { } forawait var I I { }", 0,
         "for (var I in I) { } for (var I of I) { } for await (var I of I) { }"},
        {"do { I } while I", 0, "do { I } while (I)"},
        {"switch I ( case N break default return I )", 0, "switch (I) { case N: break; default: return I }"},
        {"label I for ; ; { break: I continue: I }", 0, "I: for (;;) { break I; continue I }"},
        {"try { } catch I { } finally { debugger }", 0, "try { } catch (I) { } finally { debugger }"},
        {"try { } catch { }", 0, "try { } catch { }"},
        {"with I { ? } in I I instanceof I I", 0, "with (I) { ? } I in I; I instanceof I"},
        {"import ( default I * I : I I ) S", 0, "import {default as I, * as I, I as I} from S"},
        {"import S with ( : I S )", 0, "import S with {I: S}"},
        {"export var = I N export ( : I I ) S", 0, "export var I = N; export {I as I} from S"},
        {"export * I S export * S export default I", 0, "export * as I from S; export * from S; export default I"},
        {"this undefined true false null import.meta new.target", 0,
         "this; undefined; true; false; null; import.meta; new.target"},
        {"I S ) }", 0, "I; S) }"},
        {") ; < I N ; p++ I {", 0, "); I < N; I++ { " E " }"},
        {"I }function I ( ) { }", 0, "I } function I() { }"},
        {"else { I } catch I { }", 0, "else { I } catch (I) { }"},
        {"( . I I S", 0, "I.I(S" E ")"},
        {"( . I I S )", 1, "I.I(S) " E},
        {"( . I I", 1, "I.I(" E ")"},
        {"+ I", 0, "I + " E},
        {"if I", 0, "if (I) " E},
        {"return", 0, "return " E},
        {"do { }", 0, "do { } " E},
        {"try { }", 0, "try { } " E},
        {"?: I I", 0, "I ? I : " E},
        {"", 0, ""},
        {"", 1, E},
    };
    int ok = 1;
    for (size_t i = 0; i < sizeof pieces / sizeof pieces[0]; i++)
        ok &= gives(&pieces[i]);
    check("chosen pieces", ok);

    ok = 1;
    for (size_t i = 0; i < js_count_model.word_count + 2; i++) {
        uint16_t token = i == js_count_model.word_count + 1 ? UINT16_MAX : (uint16_t)i;
        ok &= runs_soundly(&token, 1, 0) && runs_soundly(&token, 1, 1);
    }
    check("every word alone", ok);

    static uint16_t tokens[LONG];
    ok = 1;
    srand(1);
    for (int round = 0; round < 200000; round++) {
        size_t n = (size_t)rand() % 301;
        for (size_t i = 0; i < n; i++)
            tokens[i] = rand() % 50 == 0 ? UINT16_MAX : (uint16_t)((size_t)rand() % (js_count_model.word_count + 3));
        ok &= runs_soundly(n ? tokens : NULL, n, rand() % 2);
    }
    check("200000 random sequences", ok);

    ok = 1;
    for (size_t w = 0; w < js_count_model.word_count; w++) {
        for (size_t i = 0; i < LONG; i++)
            tokens[i] = (uint16_t)w;
        ok &= runs_soundly(tokens, LONG, 0);
    }
    check("20000 times each word, as deep as they nest", ok);

    printf("%d failure(s)\n", failures);
    return failures != 0;
}
