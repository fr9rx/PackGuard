#ifndef PACKGUARD_RULES_H
#define PACKGUARD_RULES_H

#include "behaviour.h"
#include "pattern.h"

#include <stddef.h>
#include <stdint.h>

#define RULES_MOST         4096u
#define RULE_TEXTS_MOST    16384u
#define RULE_PATTERNS_MOST 2048u
#define RULE_BYTES_MOST    ((size_t)4 << 20)
#define RULE_POINTS_LIMIT  10

typedef enum {
    IN_CODE,
    IN_COMMANDS,
    IN_NAMES,
    IN_MANIFEST,
    IN_ORIGINAL,
    RULE_PLACES
} rule_place;

typedef enum {
    MISSED_NOTHING,
    MISSED_FOR_TIME,
    MISSED_UNCLEANED,
    MISSED_UNDECODED,
    MISSED_NAMES,
    MISSED_STARTED,
    MISSED_FLOWS,
    MISSED_CODE
} rule_missed;

/* A text a rule looks for: name, bytes or pattern, their place in the source, how, where, first equal pattern, trail or -1. */
typedef struct {
    char *name;
    unsigned char *bytes;
    size_t len;
    pattern *regex;
    size_t start;
    size_t end;
    int nocase;
    rule_place place;
    size_t twin;
    int trail;
} rule_text;

typedef enum {
    STEP_ACTION,
    STEP_AT_LOAD,
    STEP_FLOW,
    STEP_FEWER,
    STEP_TEXT,
    STEP_TEXT_FLOW,
    STEP_COUNT,
    STEP_AND,
    STEP_OR,
    STEP_NOT
} rule_step_kind;

/* One step of a condition behind its operands: actions or texts by number, or how many actions or true results there may be. */
typedef struct {
    rule_step_kind kind;
    uint32_t a;
    uint32_t b;
} rule_step;

/* One rule: what it says about itself, its points when weak, its texts and steps, and where it stands in the source. */
typedef struct {
    char *name;
    char *group;
    char *about;
    int is_strong;
    int points;
    int is_off;
    size_t first_text;
    size_t text_count;
    size_t first_step;
    size_t step_count;
    size_t condition_start;
    size_t condition_end;
    size_t start;
    size_t end;
    size_t line;
} rule;

/* Rules that were read: their source, themselves, and the texts and steps of all of them. */
typedef struct {
    char *source;
    size_t source_len;
    rule *items;
    size_t count;
    rule_text *texts;
    size_t text_count;
    rule_step *steps;
    size_t step_count;
    uint32_t *next;
    uint32_t starts[256];
    unsigned char pairs[8192];
    int has_place[RULE_PLACES];
    size_t trail_count;
} rule_set;

/* What is wrong with the source of rules, and where: line and column count from 1. */
typedef struct {
    size_t line;
    size_t column;
    char what[200];
} rule_problem;

/* What was found of a package: for each text the file with it first or NULL, where followed texts go, work left, given, and gaps. */
typedef struct {
    const rule_set *rules;
    char **files;
    text_trails trails;
    uint64_t work;
    uint64_t given;
    rule_missed missed;
} rule_finds;

/*
 * Reads the len bytes of source into out. A rule looks like one of YARA:
 *
 *   rule environment_to_chat {
 *     meta:
 *       group = "exfiltration"
 *       about = "Sends all environment variables to a chat"
 *       points = 4
 *     strings:
 *       $hook = "discord.com/api/webhooks" nocase
 *       $curl = /curl\s+-d/ in commands
 *     condition:
 *       env.all -> web.send and any of them
 *   }
 *
 * "off" in front of rule keeps it without using it. meta and strings may be left
 * out. strength = "strong", which is also what a rule without points is, flags a
 * package alone; points from 1 to 9 make a weak rule, and weak rules flag a
 * package together from RULE_POINTS_LIMIT points on.
 *
 * A string is a text in quotes, with \" \\ \n \r \t \xHH, or a pattern between
 * slashes as pattern_compile() reads it. "nocase" behind either, or an i right
 * behind the second slash, makes both cases of a letter equal. It is looked for
 * in the package's JavaScript, cleaned of the work of obfuscators and with what
 * is encoded in it, or with "in original" in that JavaScript as it was written,
 * "in commands" in what install scripts run, "in names" in the names of all its
 * files, one per line, and "in manifest" in package.json as it is.
 *
 * A condition has: an action of behaviour_name(), true when the package does
 * it; "action at load"; "action -> action", true when the result of one goes
 * into the other; "$text"; "$text -> action", true when a string of the code
 * with that text goes into the action; "any of them", "all of them", "2 of
 * them", "2 of ($a, $b*)"; "actions < 15", true when the package does fewer than
 * 15 kinds of things; and, or, not and brackets. Comments are those of C.
 *
 * Returns 0, or -1 when something is wrong, which problem then says, or when
 * memory runs out; out is then empty.
 */
int rules_parse(rule_set *out, const char *source, size_t len, rule_problem *problem);

/* Frees everything rules holds and leaves it empty. */
void rules_free(rule_set *rules);

/* Returns the word a source has for place, such as "commands". */
const char *rule_place_name(rule_place place);

/*
 * Makes finds ready for one package. finds must then stay where it is until
 * rule_finds_free(), because its trails point to it.
 * Returns 0, or -1 when memory runs out.
 */
int rule_finds_start(rule_finds *finds, const rule_set *rules);

/*
 * Looks for the texts of a place in the len bytes at data, which come from the
 * file called name. The time is linear in len, and there is a limit for all
 * rules together of a few seconds per package and per MiB, and of about a minute
 * per package in all, which only thousands of patterns, very slow ones or a
 * package full of what they almost match reach. From then on nothing more is
 * found, and rules_unfinished() says so.
 * Returns 0, or -1 when memory runs out.
 */
int rules_search(rule_finds *finds, rule_place place, const char *name, const unsigned char *data, size_t len);

/* Notes that a limit kept part of the package from being searched. Only the first reason is kept. */
void rules_miss(rule_finds *finds, rule_missed reason);

/*
 * Returns why part of a package was not searched for the rules of finds: because
 * that took too long, or for the reason that rules_miss() was given. Returns
 * MISSED_NOTHING when all of it was. Such a package must be flagged: whoever
 * makes one could otherwise put enough filler into it to hide the rest from the
 * rules.
 */
rule_missed rules_unfinished(const rule_finds *finds);

/* Returns a few words for a reason, such as "the rules took too long". */
const char *rule_missed_text(rule_missed reason);

/* Returns 1 when rule number i, unless it is off, is true for a package with these finds and this map, otherwise 0. */
int rule_matches(const rule_finds *finds, const behaviour_map *map, size_t i);

/* Returns the file with the first text of rule number i that was found, or NULL when none was. */
const char *rule_file(const rule_finds *finds, size_t i);

/* Frees what finds holds and leaves it empty. */
void rule_finds_free(rule_finds *finds);

#endif
