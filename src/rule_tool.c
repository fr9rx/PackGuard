#include "rule_tool.h"

#include "chunker.h"
#include "light.h"
#include "message.h"
#include "package_text.h"
#include "platform.h"
#include "report.h"
#include "rules.h"
#include "side_file.h"

#include <errno.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BATCH_PACKAGES 256u

/* One package to try rules on: where it is, what was read of it, whether that failed, and the message why. */
typedef struct {
    const char *path;
    package_text text;
    int failed;
    char problem[256];
} try_job;

/* A batch of packages that the threads work through, one after another. */
typedef struct {
    const rule_set *rules;
    try_job *jobs;
    size_t count;
    atomic_size_t next;
} try_batch;

/* Returns the rules in the file at path as malloc'd text and stores its length, or NULL (with a message). */
static char *read_rules(const char *path, size_t *len)
{
    unsigned char *data = read_file(path, len);
    char *text = data != NULL ? realloc(data, *len + 1) : NULL;
    if (text == NULL) {
        complain("%s: %s", path, data == NULL ? strerror(errno) : "out of memory");
        free(data);
        return NULL;
    }
    text[*len] = '\0';
    return text;
}

/* Returns the rules that opt asks for as malloc'd text, from the text file or the model, or NULL (with a message). */
static char *load_rules(const rule_tool_options *opt, size_t *len)
{
    if (opt->rules_file != NULL)
        return read_rules(opt->rules_file, len);
    side_file file;
    if (side_file_read(opt->model, &file) != 0)
        return NULL;
    char *text = file.rules != NULL ? file.rules : calloc(1, 1);
    file.rules = NULL;
    if (file.side != MALWARE) {
        complain("%s is a harmless file; rules are in the malware file", opt->model);
        free(text);
        text = NULL;
    } else if (text == NULL) {
        complain("out of memory");
    }
    *len = text != NULL ? strlen(text) : 0;
    side_file_free(&file);
    return text;
}

/* Reads the len characters of source into out. Returns 0, or -1 (with a message that says where the problem is). */
static int check_rules(rule_set *out, const rule_tool_options *opt, const char *source, size_t len, rule_problem *problem)
{
    if (rules_parse(out, source, len, problem) == 0)
        return 0;
    complain("%s, line %zu, column %zu: %s", opt->rules_file != NULL ? opt->rules_file : opt->model, problem->line,
             problem->column, problem->what);
    return -1;
}

/* Writes the bytes from start to end of source to out as a JSON string. */
static void write_part(FILE *out, char *source, size_t start, size_t end)
{
    char next = source[end];
    source[end] = '\0';
    write_json_string(out, source + start);
    source[end] = next;
}

/* Writes a name in quotes, a colon and the string value to out, with before in front. */
static void write_field(FILE *out, const char *before, const char *name, const char *value)
{
    fprintf(out, "%s\"%s\": ", before, name);
    write_json_string(out, value);
}

/* Writes the rules in source, or problem when it has a line, to out as run_rule_tool() says. */
static void write_rules_json(FILE *out, const rule_set *rules, char *source, const rule_problem *problem)
{
    write_field(out, "{\n  ", "source", source);
    fputs(",\n  \"actions\": [", out);
    for (int i = 0; behaviour_name(i) != NULL; i++) {
        fputs(i ? ", " : "", out);
        write_json_string(out, behaviour_name(i));
    }
    fputs("],\n  \"problem\": ", out);
    if (problem->line > 0) {
        fprintf(out, "{\"line\": %zu, \"column\": %zu", problem->line, problem->column);
        write_field(out, ", ", "what", problem->what);
        fputs("}", out);
    } else {
        fputs("null", out);
    }
    fputs(",\n  \"rules\": [", out);
    for (size_t i = 0; i < rules->count; i++) {
        const rule *item = &rules->items[i];
        write_field(out, i ? ",\n    {" : "\n    {", "name", item->name);
        write_field(out, ", ", "group", item->group);
        write_field(out, ", ", "about", item->about);
        fprintf(out, ", \"strong\": %s, \"points\": %d, \"off\": %s, \"line\": %zu, \"start\": %zu, \"end\": %zu, \"condition\": ",
                item->is_strong ? "true" : "false", item->points, item->is_off ? "true" : "false", item->line, item->start,
                item->end);
        write_part(out, source, item->condition_start, item->condition_end);
        fputs(", \"texts\": [", out);
        for (size_t t = item->first_text; t < item->first_text + item->text_count; t++) {
            const rule_text *text = &rules->texts[t];
            write_field(out, t > item->first_text ? ", {" : "{", "name", text->name);
            fputs(", \"value\": ", out);
            write_part(out, source, text->start, text->end);
            fprintf(out, ", \"pattern\": %s, \"nocase\": %s, \"place\": \"%s\"}", text->regex != NULL ? "true" : "false",
                    text->nocase ? "true" : "false", rule_place_name(text->place));
        }
        fputs("]}", out);
    }
    fputs(rules->count ? "\n  ]\n}\n" : "]\n}\n", out);
}

/* Shows the rules that opt asks for as text or JSON. Returns 0, or -1 (with a message). */
static int show_rules(const rule_tool_options *opt, char *source, size_t len)
{
    rule_set rules;
    rule_problem problem;
    int rc = check_rules(&rules, opt, source, len, &problem);
    FILE *out = rc == 0 || opt->is_json ? (opt->out_file != NULL ? fopen(opt->out_file, "wb") : stdout) : NULL;
    if (out == NULL && rc == 0) {
        complain("%s: %s", opt->out_file, strerror(errno));
        rc = -1;
    }
    if (out != NULL && opt->is_json)
        write_rules_json(out, &rules, source, &problem);
    else if (out != NULL)
        fwrite(source, 1, len, out);
    if (out != NULL && (fflush(out) != 0 || (out != stdout && fclose(out) != 0))) {
        complain("the rules cannot be written: %s", strerror(errno));
        rc = -1;
    }
    size_t strong = 0, off = 0;
    for (size_t i = 0; i < rules.count; i++) {
        strong += (size_t)(rules.items[i].is_strong && !rules.items[i].is_off);
        off += (size_t)rules.items[i].is_off;
    }
    if (rc == 0)
        fprintf(stderr, "packguard: %zu rules: %zu strong, %zu weak, %zu off\n", rules.count, strong, rules.count - strong - off,
                off);
    rules_free(&rules);
    return rc;
}

/* Puts source, checked, into the malware file of opt. Returns 0, or -1 (with a message), which leaves the file as it was. */
static int set_rules(const rule_tool_options *opt, char *source, size_t len)
{
    rule_set rules;
    rule_problem problem;
    side_file file;
    if (check_rules(&rules, opt, source, len, &problem) != 0)
        return -1;
    size_t count = rules.count;
    rules_free(&rules);
    if (side_file_read(opt->model, &file) != 0)
        return -1;
    int rc = file.side == MALWARE ? 0 : -1;
    if (rc != 0)
        complain("%s is a harmless file; rules go into the malware file", opt->model);
    if (rc == 0) {
        free(file.rules);
        file.rules = NULL;
        if (count > 0 && (file.rules = malloc(len + 1)) == NULL) {
            complain("out of memory");
            rc = -1;
        } else if (count > 0) {
            memcpy(file.rules, source, len + 1);
        }
    }
    const char *out = opt->out_file != NULL ? opt->out_file : opt->model;
    if (rc == 0)
        rc = side_file_write(out, &file);
    if (rc == 0)
        fprintf(stderr, "packguard: %s written with %zu rules\n", out, count);
    side_file_free(&file);
    return rc;
}

/* Pool body: reads one package of the batch after another. */
static void try_worker(void *arg, size_t worker)
{
    try_batch *batch = arg;
    const view_options plain = {0};
    (void)worker;
    for (size_t i; (i = atomic_fetch_add(&batch->next, 1)) < batch->count;) {
        try_job *job = &batch->jobs[i];
        forget_complaint();
        job->failed = read_package_text(&job->text, job->path, NULL, &plain, 1, batch->rules) != 0;
        if (job->failed)
            snprintf(job->problem, sizeof job->problem, "%s", last_complaint());
    }
}

/* Writes the JSON line of a package that rules were tried on to the standard output. */
static void write_try(const rule_set *rules, const try_job *job)
{
    write_field(stdout, "{", "package", job->path);
    if (job->failed) {
        write_field(stdout, ", ", "error", job->problem);
        fputs("}\n", stdout);
        return;
    }
    rule_missed missed = rules_unfinished(&job->text.finds);
    int points = 0, is_flagged = missed != MISSED_NOTHING;
    const char *before = "";
    fputs(", \"matched\": [", stdout);
    for (size_t i = 0; i < rules->count; i++) {
        if (!rule_matches(&job->text.finds, &job->text.map, i))
            continue;
        fputs(before, stdout);
        write_json_string(stdout, rules->items[i].name);
        points += rules->items[i].points;
        is_flagged |= rules->items[i].is_strong;
        before = ", ";
    }
    fprintf(stdout, "], \"points\": %d, \"flagged\": %s, \"actions\": [", points,
            is_flagged || points >= RULE_POINTS_LIMIT ? "true" : "false");
    before = "";
    for (int i = 0; behaviour_name(i) != NULL; i++) {
        if (!(job->text.map.actions >> i & 1))
            continue;
        fputs(before, stdout);
        write_json_string(stdout, behaviour_name(i));
        before = ", ";
    }
    fputs("]", stdout);
    if (missed != MISSED_NOTHING)
        write_field(stdout, ", \"unfinished\": true, ", "because", rule_missed_text(missed));
    fputs("}\n", stdout);
}

/* Tries rules on every package of opt. Returns 0, or -1 (with a message) when one could not be read. */
static int try_packages(const rule_tool_options *opt, const rule_set *rules)
{
    thread_pool *pool = pool_create(opt->nthreads);
    try_job *jobs = calloc(BATCH_PACKAGES, sizeof *jobs);
    int rc = pool == NULL || jobs == NULL ? -1 : 0;
    if (rc != 0)
        complain("out of memory, or the threads cannot be started");
    for (size_t at = 0; at < opt->package_count && pool != NULL && jobs != NULL; at += BATCH_PACKAGES) {
        size_t left = opt->package_count - at;
        try_batch batch = {.rules = rules, .jobs = jobs, .count = left < BATCH_PACKAGES ? left : BATCH_PACKAGES};
        for (size_t i = 0; i < batch.count; i++)
            jobs[i] = (try_job){.path = opt->packages[at + i]};
        atomic_init(&batch.next, 0);
        pool_run(pool, try_worker, &batch);
        for (size_t i = 0; i < batch.count; i++) {
            write_try(rules, &jobs[i]);
            rc = jobs[i].failed ? -1 : rc;
            free_package_text(&jobs[i].text);
        }
        fflush(stdout);
    }
    free(jobs);
    pool_free(pool);
    return rc;
}

int run_rule_tool(const rule_tool_options *opt)
{
    size_t len = 0;
    char *source = load_rules(opt, &len);
    if (source == NULL)
        return -1;
    int rc;
    if (opt->package_count > 0) {
        rule_set rules;
        rule_problem problem;
        rc = check_rules(&rules, opt, source, len, &problem);
        if (rc == 0)
            rc = try_packages(opt, &rules);
        rules_free(&rules);
    } else {
        rc = opt->is_set ? set_rules(opt, source, len) : show_rules(opt, source, len);
    }
    free(source);
    return rc;
}
