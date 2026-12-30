#ifndef PACKGUARD_RULE_TOOL_H
#define PACKGUARD_RULE_TOOL_H

#include <stddef.h>

/* What "packguard rules" was asked for: the malware file, a file of rules, which job, where to write, and packages to try. */
typedef struct {
    const char *model;
    const char *rules_file;
    const char *out_file;
    int is_set;
    int is_json;
    char *const *packages;
    size_t package_count;
    size_t nthreads;
} rule_tool_options;

/*
 * Works with the rules of a malware file for light mode, or with those in a text
 * file as rules_parse() reads them:
 *
 *   packages given  tries the rules of opt->rules_file, or of the model without
 *                   one, on these packages alone, without any counts. One JSON
 *                   line per package goes to the standard output, in order:
 *                   {package, matched, points, flagged, actions}, with
 *                   unfinished true and because behind them when part of it was not
 *                   searched (see rules_unfinished()), which also flags it, or
 *                   {package, error} when it cannot be read
 *   is_set          puts the rules of opt->rules_file into the model, in place of
 *                   those it has, and writes it to opt->out_file, or back when
 *                   that is NULL. A file without rules takes them all out.
 *                   Limits and counts stay as they are
 *   otherwise       checks the rules and writes them to opt->out_file, or to the
 *                   standard output when that is NULL: as text, or with is_json
 *                   as {source, actions, problem, rules}, where problem is null
 *                   or {line, column, what} and rules then is empty. Each rule
 *                   is {name, group, about, strong, points, off, line, start,
 *                   end, condition, texts}, start and end being its bytes in
 *                   source, and each text {name, value, pattern, nocase, place}
 *                   with value as it is written there
 *
 * Returns 0 on success. Returns -1 (with a message) when a file cannot be read or
 * written, a package cannot be read, or the rules are wrong; the JSON of wrong
 * rules is written all the same.
 */
int run_rule_tool(const rule_tool_options *opt);

#endif
