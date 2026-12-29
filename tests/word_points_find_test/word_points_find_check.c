#include "../../experiments/v21/tables/tables.h"
#include "ast_view.h"
#include "platform_names.h"
#include "word_points.h"

#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures;

/* Prints one PASS or FAIL line and counts a failure. */
static void check(const char *name, int ok)
{
    printf("%s %s\n", ok ? "PASS" : "FAIL", name);
    failures += !ok;
}

/* Returns the sum of the points of data that the JavaScript code has, marking the words in found. */
static double points_of(const word_points_data *data, const char *code, unsigned char *found)
{
    size_t len = 0;
    unsigned char *stream = ast_js_ex((const unsigned char *)code, strlen(code), 1, 1, &len);
    if (stream == NULL)
        return NAN;
    word_points_find(data, stream, len, found);
    free(stream);
    return word_points_sum(data, found);
}

/* Checks is_point_word() on one word. */
static void check_word(const char *word, int expected)
{
    char text[100];
    snprintf(text, sizeof text, "%s %s", word, expected ? "can have points" : "has none");
    check(text, is_point_word((const unsigned char *)word, strlen(word)) == expected);
}

/* Checks what is found in code against a small list with round points. */
static void check_find(void)
{
    static const char *const words[] = {"\"CMD\"", "\"WEB\"", "\"child_process\"", "exec", "execSync", "process"};
    static const double points[] = {4, 2, 8, 0.5, 16, 0.25};
    const word_points_data data = {words, points, 6, 10, 0};
    unsigned char found[6] = {0};
    check("no code has no points", points_of(&data, "", found) == 0);
    check("a name counts once, however often it occurs",
          points_of(&data, "a.execSync(1); b.execSync(2); c.execSync(3);", found) == 16);
    check("a word of a second file is added", points_of(&data, "require('child_process')", found) == 24);
    check("a word found again adds nothing", points_of(&data, "x.execSync()", found) == 24);
    memset(found, 0, sizeof found);
    check("a longer word does not count as the shorter one at its start",
          points_of(&data, "a.execSync(1)", found) == 16 && found[3] == 0);
    memset(found, 0, sizeof found);
    check("a variable of that name is not the name of the platform", points_of(&data, "var execSync = 1; execSync(2);", found) == 0);
    memset(found, 0, sizeof found);
    check("a string counts as its kind",
          points_of(&data, "f('curl -s https://example.invalid/x'); g('https://example.invalid')", found) == 6);
    memset(found, 0, sizeof found);
    check("blocks that repeat still count", points_of(&data, "function a(){x.execSync(1,2,3)} function a(){x.execSync(1,2,3)} "
                                                             "function a(){x.execSync(1,2,3)}", found) == 16);
    word_points_find(&data, (const unsigned char *)"execSync", 8, found);
    check("a stream may end without a space", found[4] == 1);

    unsigned char all[6] = {1, 1, 1, 1, 0, 1};
    telling_word list[6];
    size_t count = word_points_list(&data, all, list);
    check("the list has the marked words, the most points first",
          count == 5 && list[0].points == 8 && list[1].points == 4 && list[2].points == 2 && list[3].points == 0.5
          && list[4].points == 0.25);
    check("a module, a string and a name are told apart",
          strcmp(list[0].text, "child_process") == 0 && strcmp(list[0].kind, "module") == 0
          && strcmp(list[1].text, "shell command") == 0 && strcmp(list[1].kind, "string") == 0
          && strcmp(list[2].text, "web address") == 0 && strcmp(list[3].text, "exec") == 0
          && strcmp(list[3].kind, "name") == 0);
    check("no marks give an empty list", word_points_list(&data, (unsigned char[6]){0}, list) == 0);
    const word_points_data none = {words, points, 0, 1, 0};
    word_points_find(&none, (const unsigned char *)"exec ", 5, found);
    check("an empty list of words finds nothing", word_points_sum(&none, found) == 0);
}

/* Checks the shipped words: in order, with points above 0, each one a word that can have points and that fits in a report. */
static void check_shipped(void)
{
    int sorted = 1, positive = 1, known = 1, fits = 1;
    const word_points_data *d = &js_word_points;
    for (size_t i = 0; i < d->count; i++) {
        sorted &= i == 0 || strcmp(d->words[i - 1], d->words[i]) < 0;
        positive &= d->points[i] > 0;
        known &= is_point_word((const unsigned char *)d->words[i], strlen(d->words[i]));
        fits &= strlen(d->words[i]) < TELLING_WORD_MAX;
    }
    check("the shipped words are in order", sorted && d->count > 0);
    check("all of them have points above 0", positive);
    check("all of them are words that can have points", known);
    check("all of them fit in a report", fits);
}

/* Checks the words that can have points, how they are found, and the shipped list. */
int main(void)
{
    static const char *const with[] = {"execSync", "hostname", "\"child_process\"", "\"WEB\"", "\"CMD\"", "\"IP\"", "\"SECRET\"",
                                       "require", "process", "Buffer", "fetch", "eval"};
    static const char *const without[] = {"function", "return", "I", "S", "N", "{", ".", "map", "\"", "\"\"", ""};
    for (size_t i = 0; i < sizeof with / sizeof with[0]; i++)
        check_word(with[i], 1);
    for (size_t i = 0; i < sizeof without / sizeof without[0]; i++)
        check_word(without[i], 0);
    check_find();
    check_shipped();
    printf("%s\n", failures ? "SOME FAILED" : "ALL PASS");
    return failures != 0;
}
