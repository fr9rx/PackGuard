#ifndef PACKGUARD_REPORT_H
#define PACKGUARD_REPORT_H

#include "word_points.h"

#include <stddef.h>
#include <stdio.h>

/* One nearby reference group and the lowest NCD to it. */
typedef struct {
    const char *group;
    double ncd;
} report_near;

/* One reference package that was the closest match of at least one chunk. */
typedef struct {
    const char *package;
    const char *group;
    double ncd;
    size_t chunks;
} report_match;

/* One scored chunk of the package and the reference chunk closest to it. */
typedef struct {
    const char *file;
    const char *kind;
    size_t start;
    double ncd;
    double threshold;
    int has_threshold;
    int flagged;
    const char *match_file;
    const char *match_package;
    size_t match_start;
    const unsigned char *text;
    size_t text_len;
    const report_near *near;
    size_t near_count;
    int ignored;
    double benign_ncd;
    int has_benign;
    const char *benign_match;
    double rule_ncd;
    int has_rule;
} report_chunk;

/* One scored normalised-view chunk: where it is, its closest malware and benign references and its verdict. */
typedef struct {
    const char *file;
    size_t start;
    size_t length;
    double ncd;
    const char *match_file;
    double benign_ncd;
    int has_benign;
    const char *benign_match;
    double threshold;
    int has_threshold;
    int flagged;
    int ignored;
    const report_near *near;
    size_t near_count;
    double rule_ncd;
    int has_rule;
} report_view_chunk;

/* One code shape that weighed towards malware: its text, its bits in the window and how often it occurs there. */
typedef struct {
    const char *text;
    double bits;
    size_t times;
} report_shape;

/* One thing install scripts start: its name, kind and starter, why it is unread, and for JavaScript its keywords. */
typedef struct {
    const char *name;
    const char *kind;
    const char *from;
    const char *reason;
    const char *hits;
    int flagged;
} report_started;

/* One thing a package does that speaks for malware: an action, the one its result goes into (or NULL), and for how many bits. */
typedef struct {
    const char *action;
    const char *into;
    double points;
} report_step;

/* One rule that is true for the package: what it says about itself, the file with its first text (or NULL), and its weight. */
typedef struct {
    const char *name;
    const char *group;
    const char *about;
    const char *file;
    int is_strong;
    int points;
} report_rule;

/* Stage 1 result for one package, as written by write_report(). */
typedef struct {
    const char *package;
    const char *version;
    const char *mode;
    const char *model;
    double score;
    int has_score;
    double score_raw;
    int has_score_raw;
    double score_normalized;
    int has_score_normalized;
    const char *score_view;
    const char *normalized_match_file;
    const char *normalized_match_package;
    size_t normalized_match_start;
    double normalized_match_ncd;
    size_t ignored_small_chunks;
    size_t ignored_small_norm_chunks;
    int low_confidence;
    double threshold;
    int has_threshold;
    int flagged;
    const char *rule;
    const char *clean_mode;
    size_t clean_changed;
    size_t clean_solved;
    size_t clean_unsolved;
    int fixed_names;
    unsigned primitive_score;
    int has_primitive;
    int primitive_flagged;
    const char *primitive_hits;
    int has_count;
    double count_score;
    double count_threshold;
    int count_flagged;
    const char *count_file;
    size_t count_first;
    size_t count_tokens;
    int count_grammar;
    const report_shape *count_shapes;
    size_t count_shape_count;
    int has_word_points;
    int has_words;
    double word_score;
    double word_threshold;
    int word_flagged;
    const telling_word *words;
    size_t word_count;
    int has_script_model;
    double script_score;
    double script_threshold;
    int script_flagged;
    int script_keywords;
    const unsigned char *script_text;
    size_t script_text_len;
    int has_started_code;
    double started_code_score;
    double started_code_threshold;
    int started_code_flagged;
    const char *started_code_file;
    int has_behaviour;
    int behaviour_known;
    double behaviour_score;
    double behaviour_threshold;
    int behaviour_flagged;
    size_t behaviour_in_parts;
    const report_step *steps;
    size_t step_count;
    int has_rules;
    int rule_points;
    int rule_limit;
    int rules_flagged;
    const char *rules_missed;
    const report_rule *rules;
    size_t rule_count;
    int has_trace;
    int trace_flagged;
    int trace_votes;
    const report_started *started;
    size_t started_count;
    int has_benign;
    size_t benign_vetoed;
    double seconds;
    int has_seconds;
    const report_match *matched;
    size_t matched_count;
    const report_chunk *chunks;
    size_t count;
    const report_view_chunk *norm_chunks;
    size_t norm_count;
    int has_ast;
    double score_ast;
    int has_score_ast;
    double ast_threshold;
    int ast_flagged;
    const char *ast_match_file;
    const char *ast_match_package;
    size_t ast_match_start;
    double ast_match_ncd;
    size_t ignored_small_ast_chunks;
    const report_view_chunk *ast_chunks;
    size_t ast_count;
} package_report;

/*
 * Writes r to out as the JSON object stage 2 reads:
 * package, version, mode, model and flagged (only when mode is not NULL, that
 * is for a scan with a model file alone: "light", the checksum of that file and
 * the verdict), score (null when has_score is 0), ignored_small_chunks
 * and ignored_small_norm_chunks (each only when positive: raw and normalised
 * chunks left out for being short), low_confidence (only when set), threshold and flagged
 * (only when has_threshold is set; flagged is r->flagged, the OR of the
 * per-chunk rules, the primitive rule, the count models and the points for telling
 * words), rule (only when not NULL: the
 * decision rule chunks were judged by), clean (only when clean_mode is not
 * NULL, that is when JavaScript was cleaned: {mode, changed, solved,
 * unsolved}, the mode and how many of the package's JavaScript files cleaning
 * changed, solved and could not solve), names ("fixed", only when fixed_names
 * is set, that is when the normalised and AST views and the count model, unless
 * it reads the rules of a grammar, kept the names that the platform fixes and
 * at least one of them ran), primitive_score,
 * primitive_flagged and primitive_hits (only when has_primitive is set; what
 * the primitive rule says about install scripts counts towards flagged only
 * without script_model),
 * count_score, count_threshold, count_flagged and count_match (only when
 * has_count is set, that is when the JavaScript count model ran: the bits per
 * token by which the package's best window looks more like malware than like
 * benign code, or null when count_file is NULL because there was no
 * JavaScript; and that window as {file, token, tokens}, its file, first
 * syntax-tree token and length, left out without JavaScript), count_grammar
 * (true, only when count_grammar is set, that is when the model read the
 * rules of a grammar) and count_shapes (only when count_grammar and
 * count_flagged are set: a list of {shape, bits, times} in the given order,
 * the code shapes that weighed most towards malware in that window),
 * word_points (only when has_word_points is set: {score, threshold, flagged,
 * words}, the sum of the points of the telling words in the package's
 * JavaScript, null when has_words is 0 because there is no JavaScript, the sum
 * above which the package is flagged, whether it is, and the words themselves
 * in the given order as {word, kind, points}, see telling_word),
 * script_model (only when has_script_model is set, that is when the count
 * model judged the install commands in place of the primitive rule: {score,
 * threshold, flagged, keywords, text}, the bits per character by which the
 * best window of the commands looks more like malware than like harmless ones,
 * null without commands, the score above which the package is flagged, whether
 * it is, whether the primitive rule, which then has no vote on them, flags the
 * commands, and the text of that window, left out when script_text is NULL),
 * started_code (only when has_started_code is set, in light mode: {score,
 * threshold, flagged, file}, the bits per token by which the code that install
 * scripts start looks more like malware than like harmless code, null when they
 * start none, that is when started_code_file is NULL, the score above which the
 * package is flagged, whether it is, and the file with that code, left out
 * without one),
 * behaviour (only when has_behaviour is set, in light mode with maps of what
 * packages do: {score, threshold, flagged, in_parts, steps}, how much more the
 * package does what known malware does than what known harmless packages do, from
 * -1 to 1, null when behaviour_known is 0 because it has no code or nothing is
 * known of it, the score above which it is flagged, whether it is, how many files
 * were too large to be looked at as a whole, so that data going from one part to
 * another is not seen, left out when it is 0, and what it does or has
 * that speaks most for malware, in the given order, as {action, into, points}: an
 * action or a fact about the package, the action its result goes into, left out
 * when it is NULL, and the bits by which that is more common among malware),
 * rules (only when has_rules is set, in light mode with rules in the malware
 * file: {points, limit, flagged, unfinished, because, matched}, the points of the
 * weak rules that are true for the package, how many of them flag it, whether the
 * rules flag it, true and rules_missed when that says why part of the package was
 * not searched, which flags it too, both left out when it is NULL, and these rules
 * as {name, group, about, strong, points, file}, where points is 0 for a strong
 * one, which flags alone, and file is left out when it is NULL),
 * install_trace (only when has_trace is set: {flagged, votes, items}, whether
 * the primitive rule flags a JavaScript file that an install script starts,
 * whether that counts towards flagged, and one entry per file or package.json
 * script started, with name, kind ("js", "shell", "script" or "unread"), from
 * (what starts it, left out for the install scripts themselves), hits and
 * flagged (only for "js") and reason (only for "unread")),
 * benign_vetoed (only when has_benign is set: how many chunks were within
 * their threshold but no closer to malware than to benign code by the
 * margin), seconds (scan time, only when has_seconds is set),
 * matched_packages (only when matched is not NULL: a list of {package,
 * group, ncd, chunks} in the given order), then one entry per chunk with
 * file, kind (when not NULL), start, ncd (only when match_file is not NULL, that
 * is when the chunk was compared with references), rule_ncd (only when has_rule is
 * set: the distance the rule judged, null when too few groups were near),
 * threshold and flagged (each only when has_threshold is set; a chunk's
 * flagged is its own rule result, so an ignored chunk can show flagged
 * without counting towards the package), ignored (only when set), match (as ncd:
 * {file, package (when match_package is not NULL), start}), benign_ncd and benign_match
 * (only when the chunk has_benign), near (only when the chunk has
 * near_count > 0: a list of {group, ncd}, closest first) and text; and,
 * when norm_chunks is not NULL, normalized_chunks: one entry per normalised
 * chunk with file, start, length, ncd, rule_ncd (when has_rule), match,
 * benign_ncd and benign_match (when it has_benign), threshold and flagged
 * (when has_threshold; as for raw chunks, flagged is the chunk's own rule
 * result), ignored (only when set) and near (as for raw chunks).
 * When has_ast is set the AST view adds, each after the normalised view's
 * field of the same kind: score_ast (null when has_score_ast is 0), ast_match
 * (as normalized_match, only when ast_match_file is not NULL),
 * ignored_small_ast_chunks (only when positive), and ast_chunks after
 * normalized_chunks, with entries of the same form (the list is written even
 * when empty); ast_threshold and ast_flagged (whether an AST chunk is flagged)
 * follow threshold and flagged. Without has_ast none of these is written.
 * r and everything it points to are only borrowed for the call.
 * Strings are escaped per RFC 8259. Chunk text is raw file bytes cut at
 * fixed offsets, so any byte that is not part of a valid UTF-8 sequence is
 * written as � to keep the output valid UTF-8. A non-finite number is
 * written as null.
 *
 * Returns 0 on success, -1 if r is invalid or writing to out fails.
 */
int write_report(FILE *out, const package_report *r);

/*
 * Writes what write_report() writes, without line breaks and the indentation
 * after them, so that the whole object is on one line that is not ended yet.
 *
 * Returns 0 on success, -1 if r is invalid or writing to out fails.
 */
int write_report_line(FILE *out, const package_report *r);

/* Writes s to out as a quoted JSON string, escaped as in write_report(); NULL becomes "". */
void write_json_string(FILE *out, const char *s);

/*
 * Writes r to a new file at path with write_report(), replacing any file
 * already there.
 *
 * Returns 0 on success, -1 on failure with errno set.
 */
int write_report_file(const char *path, const package_report *r);

#endif
