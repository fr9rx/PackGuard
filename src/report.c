#include "report.h"

#include <errno.h>
#include <float.h>
#include <math.h>
#include <stdarg.h>
#include <string.h>

/* Where a report goes, and whether it leaves out line breaks and the indentation after them. */
typedef struct {
    FILE *file;
    int one_line;
} report_out;

/*
 * Returns the length of the well-formed UTF-8 sequence that starts at s,
 * or 0 if the bytes there are not one (overlong forms, surrogates, code
 * points above U+10FFFF and sequences cut off by the end are rejected).
 */
static size_t utf8_sequence(const unsigned char *s, size_t len)
{
    unsigned char c = s[0];
    if (c < 0x80)
        return 1;

    size_t need;
    unsigned char lo = 0x80, hi = 0xBF;
    if (c >= 0xC2 && c <= 0xDF) {
        need = 2;
    } else if (c >= 0xE0 && c <= 0xEF) {
        need = 3;
        if (c == 0xE0)
            lo = 0xA0;
        else if (c == 0xED)
            hi = 0x9F;
    } else if (c >= 0xF0 && c <= 0xF4) {
        need = 4;
        if (c == 0xF0)
            lo = 0x90;
        else if (c == 0xF4)
            hi = 0x8F;
    } else {
        return 0;
    }

    if (len < need || s[1] < lo || s[1] > hi)
        return 0;
    for (size_t i = 2; i < need; i++)
        if (s[i] < 0x80 || s[i] > 0xBF)
            return 0;
    return need;
}

/* Writes len bytes of s to out as the body of a JSON string. */
static void json_escape(FILE *out, const unsigned char *s, size_t len)
{
    size_t i = 0;
    while (i < len) {
        unsigned char c = s[i];
        if (c == '"' || c == '\\') {
            fputc('\\', out);
            fputc(c, out);
            i++;
        } else if (c == '\n') {
            fputs("\\n", out);
            i++;
        } else if (c == '\r') {
            fputs("\\r", out);
            i++;
        } else if (c == '\t') {
            fputs("\\t", out);
            i++;
        } else if (c < 0x20 || c == 0x7F) {
            fprintf(out, "\\u%04x", c);
            i++;
        } else {
            size_t n = utf8_sequence(s + i, len - i);
            if (n == 0) {
                fputs("\\ufffd", out);
                i++;
            } else {
                fwrite(s + i, 1, n, out);
                i += n;
            }
        }
    }
}

void write_json_string(FILE *out, const char *s)
{
    fputc('"', out);
    if (s != NULL)
        json_escape(out, (const unsigned char *)s, strlen(s));
    fputc('"', out);
}

/* Writes layout, which holds no package text, to out as out->one_line asks. */
static void put(const report_out *out, const char *layout)
{
    if (!out->one_line) {
        fputs(layout, out->file);
        return;
    }
    while (*layout != '\0') {
        size_t n = strcspn(layout, "\n");
        fwrite(layout, 1, n, out->file);
        layout += n;
        if (*layout == '\n')
            layout += 1 + strspn(layout + 1, " ");
    }
}

/* Writes formatted layout of at most 255 characters to out as put() does. */
static void putf(const report_out *out, const char *format, ...)
{
    char text[256];
    va_list args;
    va_start(args, format);
    vsnprintf(text, sizeof text, format, args);
    va_end(args);
    put(out, text);
}

/* Writes the NUL-terminated string s to out as a quoted JSON string; NULL becomes "". */
static void put_string(const report_out *out, const char *s)
{
    write_json_string(out->file, s);
}

/* Writes x to out with four decimals, or null when it is not finite. */
static void put_number(const report_out *out, double x)
{
    if (isfinite(x))
        fprintf(out->file, "%.4f", x);
    else
        fputs("null", out->file);
}

/* Writes ', "rule_ncd": x' to out when has_rule is set, with null for DBL_MAX. */
static void write_rule_ncd(const report_out *out, int has_rule, double x)
{
    if (!has_rule)
        return;
    put(out, ", \"rule_ncd\": ");
    if (x < DBL_MAX)
        put_number(out, x);
    else
        put(out, "null");
}

/* Writes ', "near": [...]' with count groups to out when there are any. */
static void write_near(const report_out *out, const report_near *near, size_t count)
{
    if (near == NULL || count == 0)
        return;
    put(out, ", \"near\": [");
    for (size_t k = 0; k < count; k++) {
        put(out, k ? ", { \"group\": " : "{ \"group\": ");
        put_string(out, near[k].group);
        put(out, ", \"ncd\": ");
        put_number(out, near[k].ncd);
        put(out, " }");
    }
    put(out, "]");
}

/* Writes ', "<key>": {file, package, start, ncd}' for a view's closest match to out, nothing when file is NULL. */
static void write_view_match(const report_out *out, const char *key, const char *file, const char *package,
                             size_t start, double ncd)
{
    if (file == NULL)
        return;
    putf(out, ",\n  \"%s\": { \"file\": ", key);
    put_string(out, file);
    put(out, ", \"package\": ");
    put_string(out, package);
    putf(out, ", \"start\": %zu, \"ncd\": ", start);
    put_number(out, ncd);
    put(out, " }");
}

/* Writes ', "<key>": [...]' with one entry per chunk of a token view to out. */
static void write_view_chunks(const report_out *out, const char *key, const report_view_chunk *chunks, size_t count)
{
    putf(out, ",\n  \"%s\": [", key);
    for (size_t i = 0; i < count; i++) {
        const report_view_chunk *c = &chunks[i];
        putf(out, "%s\n    { \"file\": ", i ? "," : "");
        put_string(out, c->file);
        putf(out, ", \"start\": %zu, \"length\": %zu, \"ncd\": ", c->start, c->length);
        put_number(out, c->ncd);
        write_rule_ncd(out, c->has_rule, c->rule_ncd);
        put(out, ", \"match\": ");
        put_string(out, c->match_file);
        if (c->has_benign) {
            put(out, ", \"benign_ncd\": ");
            put_number(out, c->benign_ncd);
            put(out, ", \"benign_match\": ");
            put_string(out, c->benign_match);
        }
        if (c->has_threshold) {
            put(out, ", \"threshold\": ");
            put_number(out, c->threshold);
            putf(out, ", \"flagged\": %s", c->flagged ? "true" : "false");
        }
        if (c->ignored)
            put(out, ", \"ignored\": true");
        write_near(out, c->near, c->near_count);
        put(out, " }");
    }
    put(out, count ? "\n  ]" : "]");
}

/* Writes ', "chunks": [...]' with one entry per raw chunk of r to out. */
static void write_chunks(const report_out *out, const package_report *r)
{
    put(out, ",\n  \"chunks\": [");
    for (size_t i = 0; i < r->count; i++) {
        const report_chunk *c = &r->chunks[i];
        putf(out, "%s\n    { \"file\": ", i ? "," : "");
        put_string(out, c->file);
        if (c->kind != NULL) {
            put(out, ", \"kind\": ");
            put_string(out, c->kind);
        }
        putf(out, ", \"start\": %zu", c->start);
        if (c->match_file != NULL) {
            put(out, ", \"ncd\": ");
            put_number(out, c->ncd);
        }
        write_rule_ncd(out, c->has_rule, c->rule_ncd);
        if (c->has_threshold) {
            put(out, ", \"threshold\": ");
            put_number(out, c->threshold);
            putf(out, ", \"flagged\": %s", c->flagged ? "true" : "false");
        }
        if (c->ignored)
            put(out, ", \"ignored\": true");
        if (c->match_file != NULL) {
            put(out, ", \"match\": { \"file\": ");
            put_string(out, c->match_file);
            if (c->match_package != NULL) {
                put(out, ", \"package\": ");
                put_string(out, c->match_package);
            }
            putf(out, ", \"start\": %zu }", c->match_start);
        }
        if (c->has_benign) {
            put(out, ", \"benign_ncd\": ");
            put_number(out, c->benign_ncd);
            put(out, ", \"benign_match\": ");
            put_string(out, c->benign_match);
        }
        write_near(out, c->near, c->near_count);
        put(out, ", \"text\": \"");
        if (c->text != NULL)
            json_escape(out->file, c->text, c->text_len);
        put(out, "\" }");
    }
    put(out, r->count ? "\n  ]" : "]");
}

/* Writes ', "count_grammar": true' to out and, when the count model flagged r, ', "count_shapes": [...]'. */
static void write_shapes(const report_out *out, const package_report *r)
{
    put(out, ",\n  \"count_grammar\": true");
    if (!r->count_flagged)
        return;
    put(out, ",\n  \"count_shapes\": [");
    for (size_t i = 0; i < r->count_shape_count; i++) {
        put(out, i ? ",\n    { \"shape\": " : "\n    { \"shape\": ");
        put_string(out, r->count_shapes[i].text);
        put(out, ", \"bits\": ");
        put_number(out, r->count_shapes[i].bits);
        putf(out, ", \"times\": %zu }", r->count_shapes[i].times);
    }
    put(out, r->count_shape_count ? "\n  ]" : "]");
}

/* Writes ', "word_points": {...}' of r to out. */
static void write_words(const report_out *out, const package_report *r)
{
    put(out, ",\n  \"word_points\": { \"score\": ");
    put_number(out, r->has_words ? r->word_score : NAN);
    put(out, ", \"threshold\": ");
    put_number(out, r->word_threshold);
    putf(out, ", \"flagged\": %s, \"words\": [", r->word_flagged ? "true" : "false");
    for (size_t i = 0; i < r->word_count; i++) {
        put(out, i ? ",\n    { \"word\": " : "\n    { \"word\": ");
        put_string(out, r->words[i].text);
        put(out, ", \"kind\": ");
        put_string(out, r->words[i].kind);
        put(out, ", \"points\": ");
        put_number(out, r->words[i].points);
        put(out, " }");
    }
    put(out, r->word_count ? "\n  ] }" : "] }");
}

/* Writes ', "script_model": {...}' of r to out. */
static void write_script_model(const report_out *out, const package_report *r)
{
    put(out, ",\n  \"script_model\": { \"score\": ");
    put_number(out, r->script_text != NULL ? r->script_score : NAN);
    put(out, ", \"threshold\": ");
    put_number(out, r->script_threshold);
    putf(out, ", \"flagged\": %s, \"keywords\": %s", r->script_flagged ? "true" : "false",
         r->script_keywords ? "true" : "false");
    if (r->script_text != NULL) {
        put(out, ", \"text\": \"");
        json_escape(out->file, r->script_text, r->script_text_len);
        put(out, "\"");
    }
    put(out, " }");
}

/* Writes ', "started_code": {...}' of r to out. */
static void write_started_code(const report_out *out, const package_report *r)
{
    put(out, ",\n  \"started_code\": { \"score\": ");
    put_number(out, r->started_code_file != NULL ? r->started_code_score : NAN);
    put(out, ", \"threshold\": ");
    put_number(out, r->started_code_threshold);
    putf(out, ", \"flagged\": %s", r->started_code_flagged ? "true" : "false");
    if (r->started_code_file != NULL) {
        put(out, ", \"file\": ");
        put_string(out, r->started_code_file);
    }
    put(out, " }");
}

/* Writes ', "behaviour": {...}' of r to out. */
static void write_behaviour(const report_out *out, const package_report *r)
{
    put(out, ",\n  \"behaviour\": { \"score\": ");
    put_number(out, r->behaviour_known ? r->behaviour_score : NAN);
    put(out, ", \"threshold\": ");
    put_number(out, r->behaviour_threshold);
    putf(out, ", \"flagged\": %s", r->behaviour_flagged ? "true" : "false");
    if (r->behaviour_in_parts > 0)
        putf(out, ", \"in_parts\": %zu", r->behaviour_in_parts);
    put(out, ", \"steps\": [");
    for (size_t i = 0; i < r->step_count; i++) {
        put(out, i ? ",\n    { \"action\": " : "\n    { \"action\": ");
        put_string(out, r->steps[i].action);
        if (r->steps[i].into != NULL) {
            put(out, ", \"into\": ");
            put_string(out, r->steps[i].into);
        }
        put(out, ", \"points\": ");
        put_number(out, r->steps[i].points);
        put(out, " }");
    }
    put(out, r->step_count ? "\n  ] }" : "] }");
}

/* Writes ', "rules": {...}' of r to out. */
static void write_rules(const report_out *out, const package_report *r)
{
    putf(out, ",\n  \"rules\": { \"points\": %d, \"limit\": %d, \"flagged\": %s", r->rule_points, r->rule_limit,
         r->rules_flagged ? "true" : "false");
    if (r->rules_missed != NULL) {
        put(out, ", \"unfinished\": true, \"because\": ");
        put_string(out, r->rules_missed);
    }
    put(out, ", \"matched\": [");
    for (size_t i = 0; i < r->rule_count; i++) {
        const report_rule *rule = &r->rules[i];
        put(out, i ? ",\n    { \"name\": " : "\n    { \"name\": ");
        put_string(out, rule->name);
        put(out, ", \"group\": ");
        put_string(out, rule->group);
        put(out, ", \"about\": ");
        put_string(out, rule->about);
        putf(out, ", \"strong\": %s, \"points\": %d", rule->is_strong ? "true" : "false", rule->points);
        if (rule->file != NULL) {
            put(out, ", \"file\": ");
            put_string(out, rule->file);
        }
        put(out, " }");
    }
    put(out, r->rule_count ? "\n  ] }" : "] }");
}

/* Writes ', "install_trace": {...}' of r to out. */
static void write_trace(const report_out *out, const package_report *r)
{
    putf(out, ",\n  \"install_trace\": { \"flagged\": %s, \"votes\": %s, \"items\": [", r->trace_flagged ? "true" : "false",
         r->trace_votes ? "true" : "false");
    for (size_t i = 0; i < r->started_count; i++) {
        const report_started *s = &r->started[i];
        put(out, i ? ",\n    { \"name\": " : "\n    { \"name\": ");
        put_string(out, s->name);
        put(out, ", \"kind\": ");
        put_string(out, s->kind);
        if (s->from != NULL) {
            put(out, ", \"from\": ");
            put_string(out, s->from);
        }
        if (s->hits != NULL) {
            put(out, ", \"hits\": ");
            put_string(out, s->hits);
            putf(out, ", \"flagged\": %s", s->flagged ? "true" : "false");
        }
        if (s->reason != NULL) {
            put(out, ", \"reason\": ");
            put_string(out, s->reason);
        }
        put(out, " }");
    }
    put(out, r->started_count ? "\n  ] }" : "] }");
}

/* Writes r to out as write_report() describes. Returns 0 on success, -1 on failure. */
static int write_to(const report_out *out, const package_report *r)
{
    if (out->file == NULL || r == NULL || (r->chunks == NULL && r->count > 0)
        || (r->started == NULL && r->started_count > 0) || (r->words == NULL && r->word_count > 0)
        || (r->steps == NULL && r->step_count > 0) || (r->rules == NULL && r->rule_count > 0)
        || (r->matched == NULL && r->matched_count > 0) || (r->norm_chunks == NULL && r->norm_count > 0)
        || (r->ast_chunks == NULL && r->ast_count > 0) || (r->count_shapes == NULL && r->count_shape_count > 0))
        return -1;

    put(out, "{\n  \"package\": ");
    put_string(out, r->package);
    put(out, ",\n  \"version\": ");
    put_string(out, r->version);
    if (r->mode != NULL) {
        put(out, ",\n  \"mode\": ");
        put_string(out, r->mode);
        put(out, ",\n  \"model\": ");
        put_string(out, r->model);
        putf(out, ",\n  \"flagged\": %s", r->flagged ? "true" : "false");
    }
    put(out, ",\n  \"score\": ");
    if (r->has_score)
        put_number(out, r->score);
    else
        put(out, "null");
    if (r->has_score_raw) {
        put(out, ",\n  \"score_raw\": ");
        put_number(out, r->score_raw);
    }
    if (r->has_score_normalized) {
        put(out, ",\n  \"score_normalized\": ");
        put_number(out, r->score_normalized);
    }
    if (r->has_ast) {
        put(out, ",\n  \"score_ast\": ");
        if (r->has_score_ast)
            put_number(out, r->score_ast);
        else
            put(out, "null");
    }
    if (r->score_view != NULL) {
        put(out, ",\n  \"score_view\": ");
        put_string(out, r->score_view);
    }
    write_view_match(out, "normalized_match", r->normalized_match_file, r->normalized_match_package,
                     r->normalized_match_start, r->normalized_match_ncd);
    if (r->has_ast)
        write_view_match(out, "ast_match", r->ast_match_file, r->ast_match_package, r->ast_match_start,
                         r->ast_match_ncd);
    if (r->ignored_small_chunks > 0)
        putf(out, ",\n  \"ignored_small_chunks\": %zu", r->ignored_small_chunks);
    if (r->ignored_small_norm_chunks > 0)
        putf(out, ",\n  \"ignored_small_norm_chunks\": %zu", r->ignored_small_norm_chunks);
    if (r->has_ast && r->ignored_small_ast_chunks > 0)
        putf(out, ",\n  \"ignored_small_ast_chunks\": %zu", r->ignored_small_ast_chunks);
    if (r->low_confidence)
        put(out, ",\n  \"low_confidence\": true");
    if (r->has_threshold) {
        put(out, ",\n  \"threshold\": ");
        put_number(out, r->threshold);
        putf(out, ",\n  \"flagged\": %s", r->flagged ? "true" : "false");
    }
    if (r->has_ast) {
        put(out, ",\n  \"ast_threshold\": ");
        put_number(out, r->ast_threshold);
        putf(out, ",\n  \"ast_flagged\": %s", r->ast_flagged ? "true" : "false");
    }
    if (r->rule != NULL) {
        put(out, ",\n  \"rule\": ");
        put_string(out, r->rule);
    }
    if (r->clean_mode != NULL) {
        put(out, ",\n  \"clean\": {\"mode\": ");
        put_string(out, r->clean_mode);
        putf(out, ", \"changed\": %zu, \"solved\": %zu, \"unsolved\": %zu}", r->clean_changed, r->clean_solved,
             r->clean_unsolved);
    }
    if (r->fixed_names)
        put(out, ",\n  \"names\": \"fixed\"");
    if (r->has_primitive) {
        putf(out, ",\n  \"primitive_score\": %u", r->primitive_score);
        putf(out, ",\n  \"primitive_flagged\": %s", r->primitive_flagged ? "true" : "false");
        if (r->primitive_hits != NULL) {
            put(out, ",\n  \"primitive_hits\": ");
            put_string(out, r->primitive_hits);
        }
    }
    if (r->has_count) {
        put(out, ",\n  \"count_score\": ");
        put_number(out, r->count_file != NULL ? r->count_score : NAN);
        put(out, ",\n  \"count_threshold\": ");
        put_number(out, r->count_threshold);
        putf(out, ",\n  \"count_flagged\": %s", r->count_flagged ? "true" : "false");
        if (r->count_file != NULL) {
            put(out, ",\n  \"count_match\": { \"file\": ");
            put_string(out, r->count_file);
            putf(out, ", \"token\": %zu, \"tokens\": %zu }", r->count_first, r->count_tokens);
        }
        if (r->count_grammar)
            write_shapes(out, r);
    }
    if (r->has_word_points)
        write_words(out, r);
    if (r->has_script_model)
        write_script_model(out, r);
    if (r->has_started_code)
        write_started_code(out, r);
    if (r->has_behaviour)
        write_behaviour(out, r);
    if (r->has_rules)
        write_rules(out, r);
    if (r->has_trace)
        write_trace(out, r);
    if (r->has_benign)
        putf(out, ",\n  \"benign_vetoed\": %zu", r->benign_vetoed);
    if (r->has_seconds) {
        put(out, ",\n  \"seconds\": ");
        put_number(out, r->seconds);
    }
    if (r->matched != NULL) {
        put(out, ",\n  \"matched_packages\": [");
        for (size_t i = 0; i < r->matched_count; i++) {
            const report_match *m = &r->matched[i];
            put(out, i ? ",\n    { \"package\": " : "\n    { \"package\": ");
            put_string(out, m->package);
            put(out, ", \"group\": ");
            put_string(out, m->group);
            put(out, ", \"ncd\": ");
            put_number(out, m->ncd);
            putf(out, ", \"chunks\": %zu }", m->chunks);
        }
        put(out, r->matched_count ? "\n  ]" : "]");
    }
    write_chunks(out, r);
    if (r->norm_chunks != NULL)
        write_view_chunks(out, "normalized_chunks", r->norm_chunks, r->norm_count);
    if (r->has_ast)
        write_view_chunks(out, "ast_chunks", r->ast_chunks, r->ast_count);
    put(out, "\n}\n");

    return ferror(out->file) ? -1 : 0;
}

int write_report(FILE *out, const package_report *r)
{
    return write_to(&(report_out){out, 0}, r);
}

int write_report_line(FILE *out, const package_report *r)
{
    return write_to(&(report_out){out, 1}, r);
}

int write_report_file(const char *path, const package_report *r)
{
    if (path == NULL) {
        errno = EINVAL;
        return -1;
    }
    FILE *fp = fopen(path, "wb");
    if (fp == NULL)
        return -1;
    int rc = write_report(fp, r);
    int saved_errno = errno;
    if (fclose(fp) != 0 && rc == 0) {
        saved_errno = errno;
        rc = -1;
    }
    if (rc != 0 && saved_errno == 0)
        saved_errno = EIO;
    errno = saved_errno;
    return rc;
}
