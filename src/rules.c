#include "rules.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define WORD_MOST    64u
#define SAID_MOST    400u
#define TEXT_LEAST   3u
#define TEXT_MOST    1024u
#define DEEPEST      32
#define STEPS_MOST   256u
#define WORK_LEAST    ((uint64_t)1 << 29)
#define WORK_PER_BYTE 1000u
#define WORK_MOST     ((uint64_t)1 << 34)
#define BYTES_PER_STEP 4u
#define DEFAULT_ABOUT ""
#define DEFAULT_GROUP "other"

typedef enum {
    T_END,
    T_WORD,
    T_TEXT_NAME,
    T_STRING,
    T_REGEX,
    T_NUMBER,
    T_ARROW,
    T_SIGN
} token_kind;

/* The token that comes next in a source: its kind, its first character for a sign, and where it starts and ends. */
typedef struct {
    token_kind kind;
    char sign;
    size_t start;
    size_t end;
} rule_token;

/* A source being read: what was made of it so far, the token that comes next, lines up to an offset, and what is wrong. */
typedef struct {
    rule_set *out;
    const char *s;
    size_t len;
    size_t at;
    size_t lines;
    size_t lines_to;
    size_t pattern_count;
    rule_token now;
    rule_problem *problem;
    int failed;
    size_t text_cap;
    size_t step_cap;
    int depth;
} rule_reader;

static const char *const place_names[RULE_PLACES] = {"code", "commands", "names", "manifest", "original"};

/* Notes what is wrong at offset at of the source, unless something was wrong before. what may quote the word there. */
static void fail_at(rule_reader *r, size_t at, const char *what)
{
    if (r->failed)
        return;
    r->failed = 1;
    size_t line = 1, start = 0;
    for (size_t i = 0; i < at && i < r->len; i++)
        if (r->s[i] == '\n') {
            line++;
            start = i + 1;
        }
    *r->problem = (rule_problem){.line = line, .column = at - start + 1};
    snprintf(r->problem->what, sizeof r->problem->what, "%s", what);
}

/* Notes what is wrong with the token that comes next. */
static void fail(rule_reader *r, const char *what)
{
    fail_at(r, r->now.start, what);
}

/* Notes that memory ran out. */
static void fail_memory(rule_reader *r)
{
    fail_at(r, r->now.start, "out of memory");
}

/* Returns 1 when c can be part of a word: a letter, a digit, _ or a dot between the parts of an action. */
static int is_word_char(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_' || c == '.';
}

/* Moves r past blanks and comments. */
static void skip_blanks(rule_reader *r)
{
    while (r->at < r->len && !r->failed) {
        const char *s = r->s + r->at;
        size_t left = r->len - r->at;
        if (*s == ' ' || *s == '\t' || *s == '\n' || *s == '\r') {
            r->at++;
        } else if (left > 1 && s[0] == '/' && s[1] == '/') {
            while (r->at < r->len && r->s[r->at] != '\n')
                r->at++;
        } else if (left > 1 && s[0] == '/' && s[1] == '*') {
            size_t end = r->at + 2;
            while (end + 1 < r->len && !(r->s[end] == '*' && r->s[end + 1] == '/'))
                end++;
            if (end + 1 >= r->len)
                fail_at(r, r->at, "a comment without its */");
            r->at = end + 2;
        } else {
            return;
        }
    }
}

/* Moves r past a text or pattern that ends with quote, and stores where it starts and ends without its quotes. */
static void take_quoted(rule_reader *r, char quote)
{
    size_t start = r->at++;
    int in_set = 0;
    while (r->at < r->len && r->s[r->at] != '\n' && (r->s[r->at] != quote || in_set)) {
        if (quote == '/' && r->s[r->at] == '[')
            in_set = 1;
        if (quote == '/' && r->s[r->at] == ']')
            in_set = 0;
        r->at += r->s[r->at] == '\\' ? 2 : 1;
    }
    if (r->at >= r->len || r->s[r->at] != quote) {
        fail_at(r, start, quote == '"' ? "a text without its second \"" : "a pattern without its second /");
        return;
    }
    r->now = (rule_token){.kind = quote == '"' ? T_STRING : T_REGEX, .start = start, .end = ++r->at};
}

/* Moves r to its next token. After something went wrong there are none left. */
static void next(rule_reader *r)
{
    skip_blanks(r);
    r->now = (rule_token){.kind = T_END, .start = r->at, .end = r->at};
    if (r->failed || r->at >= r->len)
        return;
    char c = r->s[r->at];
    if (c == '"' || c == '/') {
        take_quoted(r, c);
        return;
    }
    if (c == '$' || is_word_char(c)) {
        size_t start = r->at++;
        while (r->at < r->len && is_word_char(r->s[r->at]))
            r->at++;
        int is_number = c >= '0' && c <= '9';
        r->now = (rule_token){.kind = c == '$' ? T_TEXT_NAME : is_number ? T_NUMBER : T_WORD, .start = start, .end = r->at};
        if (r->at - start > WORD_MOST)
            fail(r, "a word with more than 64 characters");
        return;
    }
    int is_arrow = c == '-' && r->at + 1 < r->len && r->s[r->at + 1] == '>';
    r->now = (rule_token){.kind = is_arrow ? T_ARROW : T_SIGN, .sign = is_arrow ? 0 : c, .start = r->at, .end = r->at + 1u + (size_t)is_arrow};
    r->at = r->now.end;
}

/* Returns 1 when the token that comes next is this word, otherwise 0. */
static int is_word(const rule_reader *r, const char *word)
{
    size_t n = strlen(word);
    return r->now.kind == T_WORD && r->now.end - r->now.start == n && memcmp(r->s + r->now.start, word, n) == 0;
}

/* Returns 1 when the token that comes next is this sign, otherwise 0. */
static int is_sign(const rule_reader *r, char sign)
{
    return r->now.kind == T_SIGN && r->now.sign == sign;
}

/* Moves past the word that must come next, or notes what is missing. */
static void take_word(rule_reader *r, const char *word, const char *missing)
{
    if (is_word(r, word))
        next(r);
    else
        fail(r, missing);
}

/* Moves past the sign that must come next, or notes what is missing. */
static void take_sign(rule_reader *r, char sign, const char *missing)
{
    if (is_sign(r, sign))
        next(r);
    else
        fail(r, missing);
}

/* Returns a copy of n characters at s, or NULL, and r has failed. */
static char *copy_text(rule_reader *r, const char *s, size_t n)
{
    char *copy = malloc(n + 1);
    if (copy == NULL) {
        fail_memory(r);
        return NULL;
    }
    memcpy(copy, s, n);
    copy[n] = '\0';
    return copy;
}

/* Returns the value of the hex digit c, or -1. */
static int hex_value(char c)
{
    if (c >= '0' && c <= '9')
        return c - '0';
    c |= 0x20;
    return c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
}

/* Returns the text in quotes that must come next with its escapes taken out, malloc'd, and its length, or NULL. */
static char *take_string(rule_reader *r, size_t *len)
{
    if (r->now.kind != T_STRING) {
        fail(r, "a text in quotes is missing here");
        return NULL;
    }
    const char *s = r->s + r->now.start + 1;
    size_t n = r->now.end - r->now.start - 2, out = 0;
    char *text = copy_text(r, s, n);
    for (size_t i = 0; text != NULL && i < n; i++) {
        char c = s[i];
        if (c == '\\') {
            char e = i + 1 < n ? s[++i] : '\0';
            int high = e == 'x' && i + 2 < n ? hex_value(s[i + 1]) : -1, low = high >= 0 ? hex_value(s[i + 2]) : -1;
            if (e == 'x' && low >= 0) {
                c = (char)(high * 16 + low);
                i += 2;
            } else if (e == 'n' || e == 'r' || e == 't') {
                c = e == 'n' ? '\n' : e == 'r' ? '\r' : '\t';
            } else if (e == '"' || e == '\\') {
                c = e;
            } else {
                fail_at(r, r->now.start + 1 + i, "only \\\" \\\\ \\n \\r \\t and \\xHH mean something in a text");
            }
        }
        text[out++] = c;
    }
    if (r->failed) {
        free(text);
        return NULL;
    }
    text[out] = '\0';
    *len = out;
    next(r);
    return text;
}

/* Returns a text that is shown to people: without control characters and not too long. NULL, and r has failed, if not. */
static char *take_said(rule_reader *r)
{
    size_t start = r->now.start, len = 0;
    char *text = take_string(r, &len);
    for (size_t i = 0; text != NULL && i < len; i++)
        if ((unsigned char)text[i] < ' ' || text[i] == 127)
            fail_at(r, start, "no line breaks or control characters here");
    if (text != NULL && (len == 0 || len > SAID_MOST))
        fail_at(r, start, "this has to have 1 to 400 characters");
    if (r->failed) {
        free(text);
        return NULL;
    }
    return text;
}

/* Puts text in the place of *old and frees that. */
static void replace_text(char **old, char *text)
{
    free(*old);
    *old = text;
}

/* Reads the lines behind "meta:" into item. */
static void read_meta(rule_reader *r, rule *item)
{
    while (!r->failed && r->now.kind == T_WORD && !is_word(r, "strings") && !is_word(r, "condition")) {
        int is_group = is_word(r, "group"), is_about = is_word(r, "about"), is_strength = is_word(r, "strength");
        if (!is_group && !is_about && !is_strength && !is_word(r, "points"))
            fail(r, "meta has only group, about, strength and points");
        next(r);
        take_sign(r, '=', "a = is missing here");
        size_t start = r->now.start;
        if (is_group || is_about) {
            replace_text(is_group ? &item->group : &item->about, take_said(r));
        } else if (is_strength) {
            char *text = take_said(r);
            if (text != NULL && strcmp(text, "strong") != 0)
                fail_at(r, start, "strength can only be \"strong\"; a weak rule has points instead");
            free(text);
            item->points = 0;
        } else {
            if (r->now.kind != T_NUMBER || r->now.end - start != 1 || r->s[start] == '0')
                fail(r, "points go from 1 to 9");
            else
                item->points = r->s[start] - '0';
            next(r);
        }
    }
}

/* Returns the number of the text of item called by the n characters at name, or SIZE_MAX. */
static size_t find_text(const rule_reader *r, const rule *item, const char *name, size_t n)
{
    for (size_t i = item->first_text; i < item->first_text + item->text_count; i++)
        if (strlen(r->out->texts[i].name) == n && memcmp(r->out->texts[i].name, name, n) == 0)
            return i;
    return SIZE_MAX;
}

/* Reads the pattern that comes next into text. */
static void read_pattern(rule_reader *r, rule_text *text)
{
    size_t start = r->now.start + 1, len = r->now.end - r->now.start - 2, at = 0;
    text->nocase = r->at < r->len && r->s[r->at] == 'i' && !(r->at + 1 < r->len && is_word_char(r->s[r->at + 1]));
    r->at += (size_t)text->nocase;
    next(r);
    if (is_word(r, "nocase")) {
        text->nocase = 1;
        next(r);
    }
    if (++r->pattern_count > RULE_PATTERNS_MOST)
        fail_at(r, start, "too many patterns in all rules together, 2,048 at most; a text in quotes has more room");
    text->regex = r->failed ? NULL : malloc(sizeof *text->regex);
    if (text->regex == NULL) {
        fail_memory(r);
        return;
    }
    const char *wrong = pattern_compile(text->regex, r->s + start, len, text->nocase, &at);
    if (wrong != NULL)
        fail_at(r, start + at, wrong);
}

/* Reads one text of item, from its name to where it is looked for. */
static void read_text(rule_reader *r, rule *item)
{
    rule_set *out = r->out;
    size_t name_len = r->now.end - r->now.start, start = r->now.start;
    if (name_len < 2)
        fail(r, "a name such as $a is missing here");
    if (find_text(r, item, r->s + start, name_len) != SIZE_MAX)
        fail(r, "this rule has a text of this name already");
    if (out->text_count >= RULE_TEXTS_MOST)
        fail(r, "too many texts in all rules together");
    if (out->text_count == r->text_cap && !r->failed) {
        size_t cap = r->text_cap ? r->text_cap * 2 : 64;
        rule_text *more = realloc(out->texts, cap * sizeof *more);
        if (more == NULL) {
            fail_memory(r);
        } else {
            out->texts = more;
            r->text_cap = cap;
        }
    }
    if (r->failed)
        return;
    rule_text *text = &out->texts[out->text_count++];
    *text = (rule_text){.name = copy_text(r, r->s + start, name_len), .trail = -1};
    item->text_count++;
    next(r);
    take_sign(r, '=', "a = is missing here");
    start = r->now.start;
    text->start = start + 1;
    text->end = r->now.end - 1;
    if (r->now.kind == T_REGEX) {
        read_pattern(r, text);
    } else {
        text->bytes = (unsigned char *)take_string(r, &text->len);
        if (text->bytes != NULL && (text->len < TEXT_LEAST || text->len > TEXT_MOST))
            fail_at(r, start, "a text to look for has 3 to 1,024 characters");
        if (is_word(r, "nocase")) {
            text->nocase = 1;
            next(r);
        }
    }
    if (is_word(r, "in")) {
        next(r);
        int place = 0;
        while (place < RULE_PLACES && !is_word(r, place_names[place]))
            place++;
        if (place == RULE_PLACES)
            fail(r, "a text is looked for in code, original, commands, names or manifest");
        else
            text->place = (rule_place)place;
        next(r);
    }
    out->has_place[text->place] = 1;
}

/* Adds a step to the condition of item. */
static void add_step(rule_reader *r, rule *item, rule_step step)
{
    rule_set *out = r->out;
    if (item->step_count >= STEPS_MOST)
        fail(r, "this condition is too long");
    if (out->step_count == r->step_cap && !r->failed) {
        size_t cap = r->step_cap ? r->step_cap * 2 : 256;
        rule_step *more = realloc(out->steps, cap * sizeof *more);
        if (more == NULL) {
            fail_memory(r);
        } else {
            out->steps = more;
            r->step_cap = cap;
        }
    }
    if (r->failed)
        return;
    out->steps[out->step_count++] = step;
    item->step_count++;
}

/* Returns the number of the action that must come next and moves past it. */
static uint32_t take_action(rule_reader *r)
{
    size_t n = r->now.end - r->now.start;
    for (int i = 0; r->now.kind == T_WORD && i < BEHAVIOUR_ACTIONS; i++)
        if (strlen(behaviour_name(i)) == n && memcmp(behaviour_name(i), r->s + r->now.start, n) == 0) {
            next(r);
            return (uint32_t)i;
        }
    fail(r, r->now.kind == T_WORD ? "there is no action of this name" : "the name of an action is missing here");
    return 0;
}

/* Reads "$text" or "$text -> action". */
static void read_text_use(rule_reader *r, rule *item)
{
    size_t start = r->now.start, i = find_text(r, item, r->s + start, r->now.end - start);
    if (i == SIZE_MAX) {
        fail(r, "this rule has no text of this name");
        return;
    }
    next(r);
    if (r->now.kind != T_ARROW) {
        add_step(r, item, (rule_step){STEP_TEXT, (uint32_t)i, 0});
        return;
    }
    next(r);
    rule_text *text = &r->out->texts[i];
    if (text->place != IN_CODE)
        fail_at(r, start, "only a text in the code can go into an action");
    if (text->trail < 0 && r->out->trail_count >= TRAILS_MOST)
        fail_at(r, start, "only 64 different texts can be followed into actions");
    if (r->failed)
        return;
    if (text->trail < 0)
        text->trail = (int)r->out->trail_count++;
    uint32_t action = take_action(r);
    add_step(r, item, (rule_step){STEP_TEXT_FLOW, (uint32_t)i, action});
}

/* Adds a step for every text of item whose name is the n characters at name, or begins with them. Returns how many. */
static uint32_t add_texts(rule_reader *r, rule *item, const char *name, size_t n, int is_start)
{
    uint32_t count = 0;
    for (size_t i = item->first_text; i < item->first_text + item->text_count && !r->failed; i++) {
        const char *own = r->out->texts[i].name;
        if (strncmp(own, name, n) != 0 || (!is_start && own[n] != '\0'))
            continue;
        add_step(r, item, (rule_step){STEP_TEXT, (uint32_t)i, 0});
        count++;
    }
    return count;
}

/* Reads "any of them" and the like, from the number on. */
static void read_count(rule_reader *r, rule *item)
{
    size_t start = r->now.start;
    int is_any = is_word(r, "any"), is_all = is_word(r, "all");
    uint32_t wanted = 1, count = 0;
    if (!is_any && !is_all) {
        wanted = 0;
        for (size_t i = start; i < r->now.end; i++) {
            if (r->s[i] < '0' || r->s[i] > '9' || wanted > RULE_TEXTS_MOST) {
                fail(r, "this is no number");
                return;
            }
            wanted = wanted * 10 + (uint32_t)(r->s[i] - '0');
        }
    }
    next(r);
    take_word(r, "of", "\"of\" is missing here");
    if (is_word(r, "them")) {
        count = add_texts(r, item, "$", 1, 1);
        next(r);
    } else {
        take_sign(r, '(', "\"them\" or names of texts in brackets are missing here");
        for (int is_more = 1; is_more && !r->failed;) {
            size_t name = r->now.start, n = r->now.end - name;
            if (r->now.kind != T_TEXT_NAME) {
                fail(r, "the name of a text is missing here");
                return;
            }
            int is_start = r->at < r->len && r->s[r->at] == '*';
            r->at += (size_t)is_start;
            uint32_t found = add_texts(r, item, r->s + name, n, is_start);
            if (found == 0)
                fail(r, "this rule has no text of this name");
            count += found;
            next(r);
            is_more = is_sign(r, ',');
            if (is_more)
                next(r);
        }
        take_sign(r, ')', "a ) is missing here");
    }
    if (count == 0 || wanted == 0 || wanted > count)
        fail_at(r, start, "there are not that many texts");
    add_step(r, item, (rule_step){STEP_COUNT, is_all ? count : wanted, count});
}

static void read_condition(rule_reader *r, rule *item);

/* Reads what "and" and "or" stand between. */
static void read_part(rule_reader *r, rule *item)
{
    if (++r->depth > DEEPEST) {
        fail(r, "too many brackets inside each other");
    } else if (is_word(r, "not")) {
        next(r);
        read_part(r, item);
        add_step(r, item, (rule_step){STEP_NOT, 0, 0});
    } else if (is_sign(r, '(')) {
        next(r);
        read_condition(r, item);
        take_sign(r, ')', "a ) is missing here");
    } else if (r->now.kind == T_TEXT_NAME) {
        read_text_use(r, item);
    } else if (r->now.kind == T_NUMBER || is_word(r, "any") || is_word(r, "all")) {
        read_count(r, item);
    } else if (is_word(r, "actions")) {
        next(r);
        take_sign(r, '<', "a < is missing here");
        size_t n = r->now.end - r->now.start;
        uint32_t most = 0;
        for (size_t i = 0; r->now.kind == T_NUMBER && n <= 2 && i < n; i++)
            most = most * 10 + (uint32_t)(r->s[r->now.start + i] - '0');
        if (most < 1 || most > BEHAVIOUR_ACTIONS)
            fail(r, "a number from 1 to 64 is missing here");
        next(r);
        add_step(r, item, (rule_step){STEP_FEWER, most, 0});
    } else {
        uint32_t action = take_action(r);
        if (r->now.kind == T_ARROW) {
            next(r);
            uint32_t into = take_action(r);
            add_step(r, item, (rule_step){STEP_FLOW, action, into});
        } else if (is_word(r, "at")) {
            next(r);
            take_word(r, "load", "\"load\" is missing here");
            add_step(r, item, (rule_step){STEP_AT_LOAD, action, 0});
        } else {
            add_step(r, item, (rule_step){STEP_ACTION, action, 0});
        }
    }
    r->depth--;
}

/* Reads parts with "and" between them. */
static void read_both(rule_reader *r, rule *item)
{
    read_part(r, item);
    while (!r->failed && is_word(r, "and")) {
        next(r);
        read_part(r, item);
        add_step(r, item, (rule_step){STEP_AND, 0, 0});
    }
}

/* Reads a condition: parts with "or" between them, where "and" binds more closely. */
static void read_condition(rule_reader *r, rule *item)
{
    read_both(r, item);
    while (!r->failed && is_word(r, "or")) {
        next(r);
        read_both(r, item);
        add_step(r, item, (rule_step){STEP_OR, 0, 0});
    }
}

/* Returns 1 when a rule before the last one has the same name as that, otherwise 0. */
static int is_name_taken(const rule_set *out)
{
    const char *name = out->items[out->count - 1].name;
    for (size_t i = 0; i + 1 < out->count; i++)
        if (strcmp(out->items[i].name, name) == 0)
            return 1;
    return 0;
}

/* Reads one rule into a new item of the set. */
static void read_rule(rule_reader *r)
{
    rule_set *out = r->out;
    rule *item = &out->items[out->count++];
    *item = (rule){.first_text = out->text_count, .first_step = out->step_count, .is_off = is_word(r, "off"), .start = r->now.start};
    if (item->is_off)
        next(r);
    take_word(r, "rule", "a rule has to start with \"rule\" or \"off rule\"");
    size_t start = r->now.start;
    if (r->now.kind != T_WORD || memchr(r->s + start, '.', r->now.end - start) != NULL)
        fail(r, "the name of the rule is missing: letters, digits and _, not beginning with a digit");
    for (; r->lines_to < start && r->lines_to < r->len; r->lines_to++)
        r->lines += r->s[r->lines_to] == '\n';
    item->line = r->lines + 1;
    if (r->failed)
        return;
    item->name = copy_text(r, r->s + start, r->now.end - start);
    if (item->name != NULL && is_name_taken(out))
        fail(r, "there is a rule of this name already");
    next(r);
    take_sign(r, '{', "a { is missing here");
    if (is_word(r, "meta")) {
        next(r);
        take_sign(r, ':', "a : is missing here");
        read_meta(r, item);
    }
    if (is_word(r, "strings")) {
        next(r);
        take_sign(r, ':', "a : is missing here");
        while (!r->failed && r->now.kind == T_TEXT_NAME)
            read_text(r, item);
    }
    take_word(r, "condition", "\"condition:\" is missing here");
    take_sign(r, ':', "a : is missing here");
    item->condition_start = r->now.start;
    read_condition(r, item);
    item->condition_end = r->now.start;
    while (item->condition_end > item->condition_start && strchr(" \t\r\n", r->s[item->condition_end - 1]) != NULL)
        item->condition_end--;
    if (!is_sign(r, '}'))
        fail(r, "\"and\", \"or\" or the } at the end of the rule is missing here");
    item->end = r->now.end;
    next(r);
    item->is_strong = item->points == 0;
    if (item->group == NULL && !r->failed)
        item->group = copy_text(r, DEFAULT_GROUP, strlen(DEFAULT_GROUP));
    if (item->about == NULL && !r->failed)
        item->about = copy_text(r, DEFAULT_ABOUT, strlen(DEFAULT_ABOUT));
}

/* Returns c in lower case when it is a letter of ASCII, otherwise c. */
static unsigned char lower(unsigned char c)
{
    return c >= 'A' && c <= 'Z' ? (unsigned char)(c | 0x20) : c;
}

/* Returns the place of the bit for two bytes that follow each other in pairs. */
static size_t pair_bit(unsigned char a, unsigned char b)
{
    return (size_t)lower(a) << 8 | lower(b);
}

/* Returns 1 when a and b, texts of rules, are the same pattern, looked for in the same place, otherwise 0. */
static int is_same_pattern(const rule_set *rules, const rule_text *a, const rule_text *b)
{
    size_t len = a->end - a->start;
    return a->regex != NULL && b->regex != NULL && a->nocase == b->nocase && a->place == b->place && len == b->end - b->start
           && memcmp(rules->source + a->start, rules->source + b->start, len) == 0;
}

/* Finds the patterns that several rules have, so that each is looked for once, and gives those that are followed one trail. */
static void find_twins(rule_set *out)
{
    for (size_t i = 0; i < out->text_count; i++) {
        rule_text *text = &out->texts[i];
        text->twin = i;
        for (size_t k = 0; text->regex != NULL && k < i; k++) {
            const rule_text *other = &out->texts[k];
            if (!is_same_pattern(out, text, other))
                continue;
            text->twin = other->twin;
            if (text->trail >= 0 && other->trail < 0)
                continue;
            if (text->trail >= 0)
                text->trail = other->trail;
            break;
        }
    }
}

/* Lists the texts by their first letter, so that data is looked through once for all of them. Returns 0 or -1. */
static int index_texts(rule_set *out)
{
    find_twins(out);
    out->next = calloc(out->text_count + 1, sizeof *out->next);
    if (out->next == NULL)
        return -1;
    for (size_t i = out->text_count; i-- > 0;) {
        const rule_text *text = &out->texts[i];
        if (text->regex != NULL)
            continue;
        size_t bit = pair_bit(text->bytes[0], text->bytes[1]);
        out->pairs[bit / 8] |= (unsigned char)(1u << bit % 8);
        out->next[i] = out->starts[lower(text->bytes[0])];
        out->starts[lower(text->bytes[0])] = (uint32_t)i + 1;
    }
    return 0;
}

int rules_parse(rule_set *out, const char *source, size_t len, rule_problem *problem)
{
    rule_reader r = {.out = out, .s = source, .len = len, .problem = problem};
    size_t cap = 0;
    *out = (rule_set){0};
    *problem = (rule_problem){0};
    if (len > RULE_BYTES_MOST || memchr(source, '\0', len) != NULL)
        fail_at(&r, 0, "the rules are too long, or no text");
    next(&r);
    while (!r.failed && r.now.kind != T_END) {
        if (out->count >= RULES_MOST)
            fail(&r, "too many rules");
        if (out->count == cap && !r.failed) {
            cap = cap ? cap * 2 : 32;
            rule *more = realloc(out->items, cap * sizeof *more);
            if (more == NULL)
                fail_memory(&r);
            else
                out->items = more;
        }
        if (!r.failed)
            read_rule(&r);
    }
    if (!r.failed) {
        out->source = copy_text(&r, source, len);
        out->source_len = len;
    }
    if (!r.failed && index_texts(out) != 0)
        fail_memory(&r);
    if (r.failed)
        rules_free(out);
    return r.failed ? -1 : 0;
}

void rules_free(rule_set *rules)
{
    for (size_t i = 0; i < rules->count; i++) {
        free(rules->items[i].name);
        free(rules->items[i].group);
        free(rules->items[i].about);
    }
    for (size_t i = 0; i < rules->text_count; i++) {
        free(rules->texts[i].name);
        free(rules->texts[i].bytes);
        free(rules->texts[i].regex);
    }
    free(rules->source);
    free(rules->items);
    free(rules->texts);
    free(rules->steps);
    free(rules->next);
    *rules = (rule_set){0};
}

const char *rule_place_name(rule_place place)
{
    return place_names[place];
}

/* Returns 1 when text stands at the start of the left bytes at s, otherwise 0. Adds the work of comparing them to *steps. */
static int starts_with(const rule_text *text, const unsigned char *s, size_t left, uint64_t *steps)
{
    size_t i = 0;
    if (left < text->len)
        return 0;
    if (text->nocase)
        while (i < text->len && lower(s[i]) == lower(text->bytes[i]))
            i++;
    else
        while (i < text->len && s[i] == text->bytes[i])
            i++;
    *steps += i / BYTES_PER_STEP;
    return i == text->len;
}

/* Allows finds the work for len more bytes, as long as a package has not been given all it can get. */
static void give_work(rule_finds *finds, size_t len)
{
    uint64_t more = (uint64_t)len * WORK_PER_BYTE, room = WORK_MOST - finds->given;
    more = more < room ? more : room;
    finds->given += more;
    finds->work += more;
}

/* Takes steps off the work that may still be done for finds. Returns 1, or 0 when it is used up. */
static int spend(rule_finds *finds, uint64_t steps)
{
    finds->work -= steps < finds->work ? steps : finds->work;
    return finds->work > 0;
}

/* Returns the trails whose texts stand in the len bytes at s, the content of one string of code. context is a rule_finds. */
static uint64_t trails_in(void *context, const unsigned char *s, size_t len)
{
    rule_finds *finds = context;
    const rule_set *rules = finds->rules;
    uint64_t found = 0;
    for (size_t at = 0; at + 1 < len && finds->work > 0; at++) {
        size_t bit = pair_bit(s[at], s[at + 1]);
        if (!(rules->pairs[bit / 8] >> bit % 8 & 1))
            continue;
        uint64_t steps = 0;
        for (uint32_t i = rules->starts[lower(s[at])]; i != 0; i = rules->next[i - 1], steps++) {
            const rule_text *text = &rules->texts[i - 1];
            if (text->trail >= 0 && starts_with(text, s + at, len - at, &steps))
                found |= UINT64_C(1) << text->trail;
        }
        spend(finds, steps);
    }
    uint64_t tried = 0;
    for (size_t i = 0; rules->trail_count > 0 && i < rules->text_count && finds->work > 0; i++) {
        const rule_text *text = &rules->texts[i];
        if (text->trail < 0 || text->regex == NULL || tried >> text->trail & 1)
            continue;
        tried |= UINT64_C(1) << text->trail;
        if (pattern_search(text->regex, s, len, &finds->work))
            found |= UINT64_C(1) << text->trail;
    }
    return found;
}

int rule_finds_start(rule_finds *finds, const rule_set *rules)
{
    *finds = (rule_finds){.rules = rules, .files = calloc(rules->text_count + 1, sizeof *finds->files), .work = WORK_LEAST};
    finds->trails = (text_trails){.find = trails_in, .context = finds, .count = rules->trail_count};
    return finds->files != NULL ? 0 : -1;
}

/* Notes that text number i was first found in the file called name. Returns 0, or -1 when memory runs out. */
static int note_find(rule_finds *finds, size_t i, const char *name)
{
    size_t n = strlen(name) + 1;
    finds->files[i] = malloc(n);
    if (finds->files[i] == NULL)
        return -1;
    memcpy(finds->files[i], name, n);
    return 0;
}

int rules_search(rule_finds *finds, rule_place place, const char *name, const unsigned char *data, size_t len)
{
    const rule_set *rules = finds->rules;
    if (!rules->has_place[place] || finds->work == 0)
        return 0;
    give_work(finds, len);
    for (size_t at = 0; at + 1 < len; at++) {
        size_t bit = pair_bit(data[at], data[at + 1]);
        if (!(rules->pairs[bit / 8] >> bit % 8 & 1))
            continue;
        uint64_t steps = 0;
        for (uint32_t i = rules->starts[lower(data[at])]; i != 0; i = rules->next[i - 1], steps++) {
            const rule_text *text = &rules->texts[i - 1];
            if (text->place == place && finds->files[i - 1] == NULL && starts_with(text, data + at, len - at, &steps)
                && note_find(finds, i - 1, name) != 0)
                return -1;
        }
        if (!spend(finds, steps))
            return 0;
    }
    for (size_t i = 0; i < rules->text_count; i++) {
        const rule_text *text = &rules->texts[i];
        if (text->regex == NULL || text->place != place || finds->files[i] != NULL)
            continue;
        int is_there = text->twin != i ? finds->files[text->twin] != NULL : pattern_search(text->regex, data, len, &finds->work);
        if (is_there && note_find(finds, i, name) != 0)
            return -1;
    }
    return 0;
}

void rules_miss(rule_finds *finds, rule_missed reason)
{
    if (finds->missed == MISSED_NOTHING)
        finds->missed = reason;
}

rule_missed rules_unfinished(const rule_finds *finds)
{
    if (finds->rules == NULL)
        return MISSED_NOTHING;
    return finds->work == 0 ? MISSED_FOR_TIME : finds->missed;
}

const char *rule_missed_text(rule_missed reason)
{
    static const char *const texts[] = {
        "", "the rules took too long", "a file is too much for taking off the work of obfuscators", "it has too much encoded code",
        "it has too many files", "its install scripts start more than a scan follows",
        "a file hands its data on through too many functions", "it has more code than a scan searches",
    };
    return (unsigned)reason < sizeof texts / sizeof texts[0] ? texts[reason] : "";
}

int rule_matches(const rule_finds *finds, const behaviour_map *map, size_t i)
{
    const rule_set *rules = finds->rules;
    const rule *item = &rules->items[i];
    unsigned char stack[STEPS_MOST + 1];
    size_t top = 0;
    if (item->is_off)
        return 0;
    for (size_t k = item->first_step; k < item->first_step + item->step_count; k++) {
        rule_step step = rules->steps[k];
        unsigned n = 0;
        switch (step.kind) {
        case STEP_ACTION:
            stack[top++] = map->actions >> step.a & 1;
            break;
        case STEP_AT_LOAD:
            stack[top++] = map->at_load >> step.a & 1;
            break;
        case STEP_FLOW:
            stack[top++] = map->flows[step.a] >> step.b & 1;
            break;
        case STEP_FEWER:
            for (uint64_t left = map->actions; left != 0; left &= left - 1)
                n++;
            stack[top++] = n < step.a;
            break;
        case STEP_TEXT:
            stack[top++] = finds->files[step.a] != NULL;
            break;
        case STEP_TEXT_FLOW:
            stack[top++] = finds->trails.into[rules->texts[step.a].trail] >> step.b & 1;
            break;
        case STEP_COUNT:
            for (uint32_t c = 0; c < step.b; c++)
                n += stack[--top];
            stack[top++] = n >= step.a;
            break;
        case STEP_AND:
            top--;
            stack[top - 1] &= stack[top];
            break;
        case STEP_OR:
            top--;
            stack[top - 1] |= stack[top];
            break;
        case STEP_NOT:
            stack[top - 1] ^= 1;
            break;
        }
    }
    return stack[0];
}

const char *rule_file(const rule_finds *finds, size_t i)
{
    const rule *item = &finds->rules->items[i];
    for (size_t k = item->first_text; k < item->first_text + item->text_count; k++)
        if (finds->files[k] != NULL && finds->rules->texts[k].place != IN_NAMES)
            return finds->files[k];
    return NULL;
}

void rule_finds_free(rule_finds *finds)
{
    for (size_t i = 0; finds->files != NULL && i < finds->rules->text_count; i++)
        free(finds->files[i]);
    free(finds->files);
    *finds = (rule_finds){0};
}
