#include "light.h"

#include "facts.h"
#include "jobs.h"
#include "message.h"
#include "normalise.h"
#include "platform.h"
#include "primitives.h"
#include "report.h"

#include <errno.h>
#include <inttypes.h>
#include <math.h>
#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BATCH_PACKAGES 64u
#define JOB_BATCH      16u
#define HITS_ROOM      128u
#define STARTED_LEAST  32u

static const char *const clean_names[] = {"off", "only", "both"};

/* One package of a batch: its path, what was read of it, the verdict, its code when flagged, its time and why it failed. */
typedef struct {
    const char *path;
    package_text text;
    light_verdict verdict;
    file_list code;
    double seconds;
    char *problem;
    int failed;
} light_job;

/* A batch that the threads work through, one package after another. */
typedef struct {
    const light_model *model;
    light_job *jobs;
    size_t count;
    int all_code;
    atomic_size_t next;
} light_batch;

/* Opens the counts of model->file for scoring. Returns 0, or -1 (with a message) and model is empty. */
static int open_counts(light_model *model)
{
    if (model->file.code != NULL)
        model->code = count_model_open(model->file.code);
    if (model->file.commands != NULL)
        model->commands = count_model_open(model->file.commands);
    if ((model->file.code != NULL && model->code == NULL) || (model->file.commands != NULL && model->commands == NULL)
        || (model->file.code != NULL && (model->file.view.normalise == 0) != (model->file.code->words == NULL))) {
        light_close(model);
        complain("the counts in the model make no sense, or memory ran out");
        return -1;
    }
    return 0;
}

/* Copies the maps of both files into model when both have some. Returns 0, or -1 when memory runs out. */
static int take_maps(light_model *model, const side_file *malware, const side_file *harmless)
{
    const behaviour_list *const from[SIDES] = {&malware->maps, &harmless->maps};
    model->has_maps = malware->maps.count > 0 && harmless->maps.count > 0;
    for (int side = 0; side < SIDES && model->has_maps; side++)
        for (size_t i = 0; i < from[side]->count; i++)
            if (behaviour_push(&model->maps[side], &from[side]->items[i]) != 0)
                return -1;
    return 0;
}

int light_open_sides(light_model *model, const side_file *malware, const side_file *harmless, const light_limits *limits)
{
    *model = (light_model){0};
    if (side_files_join(malware, harmless, limits, &model->file) != 0)
        return -1;
    snprintf(model->name, sizeof model->name, "%016" PRIx64 "+%016" PRIx64, malware->checksum, harmless->checksum);
    model->has_started = model->file.code != NULL;
    model->started = limits->started;
    if (take_maps(model, malware, harmless) != 0) {
        light_close(model);
        complain("out of memory");
        return -1;
    }
    model->map = limits->map;
    model->has_rules = malware->rules != NULL;
    rule_problem problem;
    if (model->has_rules && rules_parse(&model->rules, malware->rules, strlen(malware->rules), &problem) != 0) {
        light_close(model);
        complain("the rules in the malware file, line %zu, column %zu: %s", problem.line, problem.column, problem.what);
        return -1;
    }
    return open_counts(model);
}

/* Returns the limits of file that alarms asks for, as light_open() describes. */
static const light_limits *choose_level(const side_file *file, double alarms)
{
    if (alarms < 0)
        return &file->limits[file->usual];
    size_t i = file->limit_count - 1;
    while (i > 0 && file->limits[i].alarms > alarms)
        i--;
    return &file->limits[i];
}

/* Opens the two files at paths as one model. Returns 0, or -1 (with a message) and model is empty. */
static int open_pair(light_model *model, const char *const *paths, double alarms)
{
    side_file files[2] = {{0}, {0}};
    int rc = side_file_read(paths[0], &files[0]) != 0 || side_file_read(paths[1], &files[1]) != 0 ? -1 : 0;
    int bad = files[0].side == MALWARE ? 0 : 1;
    const side_file *malware = &files[bad], *harmless = &files[1 - bad];
    if (rc == 0 && malware->side == harmless->side) {
        complain("%s and %s are both %s files: a scan needs one of each", paths[0], paths[1],
                 harmless->side == MALWARE ? "malware" : "harmless");
        rc = -1;
    } else if (rc == 0 && malware->limit_count == 0) {
        complain("%s has no limits yet: measure them with packguard light --limits", paths[bad]);
        rc = -1;
    }
    const light_limits *limits = rc == 0 ? choose_level(malware, alarms) : NULL;
    if (rc == 0)
        rc = light_open_sides(model, malware, harmless, limits);
    if (rc == 0) {
        fprintf(stderr, "packguard: limits for %.4g%% false alarms\n", limits->alarms);
        if (malware->partner != harmless->checksum)
            snprintf(model->warnings[model->warning_count++], LIGHT_WARNING_ROOM, "the limits in %s were measured with another "
                     "harmless file, so false alarms may differ: measure them again with packguard light --limits", paths[bad]);
        if (alarms >= 0 && limits->alarms > alarms)
            snprintf(model->warnings[model->warning_count++], LIGHT_WARNING_ROOM, "the strictest limits measured allow %.4g%% "
                     "false alarms, and those are used", limits->alarms);
    }
    side_file_free(&files[0]);
    side_file_free(&files[1]);
    return rc;
}

int light_open(light_model *model, const char *const *paths, size_t count, double alarms)
{
    *model = (light_model){0};
    if (count == 2)
        return open_pair(model, paths, alarms);
    if (is_side_file(paths[0])) {
        complain("%s is only one side of a light model: name the malware file and the harmless file, each with --model",
                 paths[0]);
        return -1;
    }
    if (alarms >= 0) {
        complain("%s has one set of limits, so --false-alarms needs a malware file and a harmless file", paths[0]);
        return -1;
    }
    if (model_file_read(paths[0], &model->file) != 0)
        return -1;
    snprintf(model->name, sizeof model->name, "%016" PRIx64, model->file.checksum);
    return open_counts(model);
}

void light_close(light_model *model)
{
    count_model_free(model->code);
    count_model_free(model->commands);
    model_file_free(&model->file);
    for (int side = 0; side < SIDES; side++)
        behaviour_free(&model->maps[side]);
    rules_free(&model->rules);
    *model = (light_model){0};
}

view_options light_view(const light_model *model)
{
    view_options view = model->file.view;
    if (view.normalise)
        view.collapse = 0;
    return view;
}

int light_read(const light_model *model, package_text *out, const char *path, const archive *files)
{
    view_options view = light_view(model);
    return read_package_text(out, path, files, &view, model->has_maps, model->has_rules ? &model->rules : NULL);
}

/* Fills out with the rules of model that are true for text, and flags it when they took too long. Returns 0 or -1. */
static int judge_rules(const light_model *model, const package_text *text, light_verdict *out)
{
    const rule_set *rules = &model->rules;
    out->rules = calloc(rules->count + 1, 1);
    if (out->rules == NULL)
        return -1;
    for (size_t i = 0; i < rules->count; i++) {
        out->rules[i] = (unsigned char)rule_matches(&text->finds, &text->map, i);
        out->rules_flagged |= out->rules[i] && rules->items[i].is_strong;
        out->rule_points += out->rules[i] ? rules->items[i].points : 0;
    }
    out->rules_flagged |= out->rule_points >= RULE_POINTS_LIMIT || rules_unfinished(&text->finds) != MISSED_NOTHING;
    return 0;
}

/* Scores the commands of trace, those of the scripts themselves and those behind them each on their own. Returns 0 or -1. */
static int judge_commands(const count_model *model, const install_trace *trace, light_verdict *out)
{
    const size_t starts[] = {0, trace->own_len}, ends[] = {trace->own_len, trace->commands_len};
    for (size_t i = 0; i < 2; i++) {
        int better = count_model_score(model, trace->commands + starts[i], ends[i] - starts[i], &out->commands);
        if (better < 0)
            return -1;
        if (better)
            out->commands_at = starts[i] + out->commands.first;
    }
    out->commands_flagged = out->commands.score > count_model_limit(model, out->commands.total);
    return 0;
}

double started_score(const count_window *own, size_t window)
{
    size_t tokens = own->tokens > STARTED_LEAST ? own->tokens : STARTED_LEAST;
    return own->score * (double)window / (double)(tokens < window ? tokens : window);
}

/* Returns a copy of the name of file relative to the package at path, or NULL when memory runs out. */
static char *copy_name(const char *file, const char *path)
{
    const char *name = relative_to(file, path);
    size_t len = strlen(name) + 1;
    char *copy = malloc(len);
    if (copy != NULL)
        memcpy(copy, name, len);
    return copy;
}

/* Returns the likeness to malware above which a package with this many tokens of code is flagged for what it does. */
static double map_limit(const light_model *model, size_t tokens)
{
    size_t window = model->file.code != NULL ? model->file.code->window : 1;
    return model->map.threshold + limit_rise(model->map.growth, tokens, window);
}

int light_judge(const light_model *model, package_text *text, const char *path, light_verdict *out)
{
    const view_options *view = &model->file.view;
    const word_points_data *points = model->file.points;
    const char *best_file = NULL, *started_file = NULL;
    *out = (light_verdict){.code = {.score = -INFINITY}, .started_score = -INFINITY, .commands = {.score = -INFINITY}};
    int rc = 0;
    if (points != NULL && (out->words = calloc(points->count + 1, 1)) == NULL)
        rc = -1;
    if (rc == 0 && model->has_rules)
        rc = judge_rules(model, text, out);
    if (rc == 0 && model->commands != NULL)
        rc = judge_commands(model->commands, &text->trace, out);
    for (size_t i = 0; i < text->code.count && rc == 0; i++) {
        chunk_list *file = &text->code.items[i].chunks;
        if (file->file_size == 0)
            continue;
        out->has_code = 1;
        if (points != NULL)
            word_points_find(points, file->buffer, file->file_size, out->words);
        if (view->normalise && view->collapse)
            file->file_size = collapse_repeats_ex(file->buffer, file->file_size, view->fixed_names);
        if (model->code == NULL)
            continue;
        const char *name = text->code.items[i].path;
        count_window own = {.score = -INFINITY};
        if (count_model_score(model->code, file->buffer, file->file_size, &own) < 0)
            rc = -1;
        if (keep_window(&out->code, &own))
            best_file = name;
        if (model->has_started && is_started_js(&text->trace, relative_to(name, path))) {
            double score = started_score(&own, model->file.code->window);
            if (score > out->started_score) {
                out->started_score = score;
                started_file = name;
            }
        }
    }
    if (rc == 0 && best_file != NULL && (out->code_file = copy_name(best_file, path)) == NULL)
        rc = -1;
    if (rc == 0 && started_file != NULL && (out->started_file = copy_name(started_file, path)) == NULL)
        rc = -1;
    if (rc != 0) {
        complain("out of memory");
        return -1;
    }
    out->code_flagged = model->code != NULL && out->code.score > count_model_limit(model->code, out->code.total);
    out->started_flagged = model->has_started && out->started_score > model->started.threshold;
    if (points != NULL && out->has_code) {
        out->word_score = word_points_sum(points, out->words);
        out->words_flagged = out->word_score > model_points_limit(&model->file, out->code.total);
    }
    if (model->has_maps && out->has_code) {
        out->map_score = behaviour_likeness(&text->map, &model->maps[MALWARE], &model->maps[HARMLESS]);
        out->map_flagged = out->map_score > map_limit(model, out->code.total);
    }
    return 0;
}

void free_light_verdict(light_verdict *verdict)
{
    free(verdict->code_file);
    free(verdict->started_file);
    free(verdict->words);
    free(verdict->rules);
    *verdict = (light_verdict){0};
}

/* Returns 1 when any check flags the package, otherwise 0. */
static int is_flagged(const light_verdict *verdict)
{
    return verdict->code_flagged || verdict->commands_flagged || verdict->words_flagged || verdict->started_flagged
           || verdict->map_flagged || verdict->rules_flagged;
}

/*
 * Pool body: reads and judges one package of the batch after another, and reads
 * the code of a flagged one, or of every one with all_code, for its report,
 * unless that is too much.
 */
static void judge_worker(void *arg, size_t worker)
{
    light_batch *batch = arg;
    (void)worker;
    for (size_t i; (i = atomic_fetch_add(&batch->next, 1)) < batch->count;) {
        light_job *job = &batch->jobs[i];
        double start = now_seconds();
        forget_complaint();
        job->failed = light_read(batch->model, &job->text, job->path, NULL) != 0
                      || light_judge(batch->model, &job->text, job->path, &job->verdict) != 0
                      || ((batch->all_code || is_flagged(&job->verdict)) && !job->text.is_too_large
                          && read_package_code(&job->code, job->path) != 0);
        if (job->failed) {
            size_t len = strlen(last_complaint()) + 1;
            job->problem = malloc(len);
            if (job->problem != NULL)
                memcpy(job->problem, last_complaint(), len);
        }
        job->seconds = now_seconds() - start;
    }
}

/* Fills started, one entry per item of trace, with the keywords of JavaScript written to hits, HITS_ROOM bytes each. */
static void list_started(const install_trace *trace, report_started *started, char *hits)
{
    for (size_t i = 0; i < trace->count; i++, hits += HITS_ROOM) {
        const trace_item *item = &trace->items[i];
        primitives_hits_string(item->hits, hits, HITS_ROOM);
        started[i] = (report_started){
            .name = item->name,
            .kind = trace_kind_name(item->kind),
            .from = item->from != SIZE_MAX ? trace->items[item->from].name : NULL,
            .reason = item->reason,
            .hits = item->kind == TRACE_JS ? hits : NULL,
            .flagged = item->is_flagged,
        };
    }
}

/*
 * Returns one row per chunk of the files in code, named relative to path, and
 * stores how many there are. A row holds only where the text is and the text:
 * nothing was compared with it. Returns NULL when memory runs out.
 */
static report_chunk *list_code(const file_list *code, const char *path, size_t *count)
{
    size_t n = 0;
    for (size_t i = 0; i < code->count; i++)
        n += code->items[i].chunks.count;
    report_chunk *rows = malloc((n + 1) * sizeof *rows);
    *count = 0;
    for (size_t i = 0; rows != NULL && i < code->count; i++) {
        const loaded_file *file = &code->items[i];
        for (size_t k = 0; k < file->chunks.count; k++)
            rows[(*count)++] = (report_chunk){
                .file = relative_to(file->path, path),
                .kind = kind_report_name(file->kind),
                .start = file->chunks.chunks[k].offset,
                .text = file->chunks.chunks[k].data,
                .text_len = file->chunks.chunks[k].length,
            };
    }
    return rows;
}

/* Writes report to where scan sends it: a line of a job, a file of its own, one file, or standard output. Returns 0 or -1. */
static int send_report(const light_scan *scan, const light_job *job, size_t ending, const package_report *report)
{
    if (scan->jobs)
        return job_report(job->path, report);
    if (scan->out_dir == NULL && scan->out_file == NULL)
        return write_report(stdout, report) == 0 && fflush(stdout) == 0 ? 0 : -1;
    char *path = NULL;
    if (scan->out_dir != NULL) {
        size_t len;
        const char *base = last_component(job->path, &len);
        size_t room = strlen(scan->out_dir) + len + 7;
        path = malloc(room);
        if (path == NULL)
            return -1;
        snprintf(path, room, "%s/%.*s.json", scan->out_dir, (int)(len - ending), base);
    }
    int rc = write_report_file(path != NULL ? path : scan->out_file, report);
    if (rc != 0)
        complain("%s: %s", path != NULL ? path : scan->out_file, strerror(errno));
    free(path);
    return rc;
}

/* Fills out with what speaks most for malware in map, when it was flagged for that. Returns how many entries there are. */
static size_t list_steps(const light_model *model, const light_verdict *v, const behaviour_map *map, report_step out[BEHAVIOUR_STEPS])
{
    behaviour_step steps[BEHAVIOUR_STEPS];
    size_t count = v->map_flagged ? behaviour_steps(map, &model->maps[MALWARE], &model->maps[HARMLESS], steps) : 0;
    for (size_t i = 0; i < count; i++) {
        int fact = steps[i].action - BEHAVIOUR_ACTIONS;
        const char *name = fact < 0 ? behaviour_name(steps[i].action) : fact_name(fact);
        out[i] = (report_step){name != NULL ? name : "", behaviour_name(steps[i].into), steps[i].points};
    }
    return count;
}

/* Fills out, one entry per rule of model, with the rules that are true for the package. Returns how many entries there are. */
static size_t list_rules(const light_model *model, const light_verdict *v, const rule_finds *finds, report_rule *out)
{
    size_t count = 0;
    for (size_t i = 0; i < model->rules.count; i++) {
        const rule *item = &model->rules.items[i];
        if (v->rules != NULL && v->rules[i])
            out[count++] = (report_rule){item->name, item->group, item->about, rule_file(finds, i), item->is_strong, item->points};
    }
    return count;
}

/* Builds and sends the report of a judged package and prints one line about it to stderr. Returns 0 or -1. */
static int write_light(const light_scan *scan, const light_model *model, const light_job *job)
{
    const light_verdict *v = &job->verdict;
    const install_trace *trace = &job->text.trace;
    const word_points_data *points = model->file.points;
    size_t ending = path_type(job->path) == PATH_FILE ? package_file_ending(job->path) : 0;
    size_t items = trace->count ? trace->count : 1;
    char name[512], version[512];
    report_started *started = malloc(items * sizeof *started);
    char *hits = malloc(items * HITS_ROOM);
    telling_word *words = malloc((points != NULL ? points->count + 1 : 1) * sizeof *words);
    size_t row_count;
    report_step steps[BEHAVIOUR_STEPS];
    report_chunk *rows = list_code(&job->code, job->path, &row_count);
    report_rule *rules = malloc((model->rules.count + 1) * sizeof *rules);
    int rc = started == NULL || hits == NULL || words == NULL || rows == NULL || rules == NULL ? -1 : 0;
    if (rc == 0) {
        list_started(trace, started, hits);
        package_id(job->path, ending, name, version, sizeof name);
        package_report report = {
            .package = name,
            .version = version,
            .mode = "light",
            .model = model->name,
            .flagged = is_flagged(v),
            .clean_mode = model->file.view.clean != CLEAN_OFF ? clean_names[model->file.view.clean] : NULL,
            .clean_changed = job->text.code.changed,
            .clean_solved = job->text.code.solved,
            .clean_unsolved = job->text.code.unsolved,
            .fixed_names = model->file.view.fixed_names,
            .has_count = model->code != NULL,
            .count_score = v->code.score,
            .count_threshold = model->code != NULL ? count_model_limit(model->code, v->code.total) : 0.0,
            .count_flagged = v->code_flagged,
            .count_file = v->code_file,
            .count_first = v->code.first,
            .count_tokens = v->code.tokens,
            .has_word_points = points != NULL,
            .has_words = v->has_code,
            .word_score = v->word_score,
            .word_threshold = model_points_limit(&model->file, v->code.total),
            .word_flagged = v->words_flagged,
            .words = words,
            .word_count = points != NULL ? word_points_list(points, v->words, words) : 0,
            .has_script_model = model->commands != NULL,
            .script_score = v->commands.score,
            .script_threshold = model->commands != NULL ? count_model_limit(model->commands, v->commands.total) : 0.0,
            .script_flagged = v->commands_flagged,
            .script_keywords = primitives_flagged(primitives_scan(trace->commands, trace->commands_len), 1),
            .script_text = v->commands.tokens > 0 ? trace->commands + v->commands_at : NULL,
            .script_text_len = v->commands.tokens,
            .has_started_code = model->has_started,
            .started_code_score = v->started_score,
            .started_code_threshold = model->started.threshold,
            .started_code_flagged = v->started_flagged,
            .started_code_file = v->started_file,
            .has_behaviour = model->has_maps,
            .behaviour_known = v->has_code && (job->text.map.actions != 0 || job->text.map.facts != 0),
            .behaviour_score = v->map_score,
            .behaviour_threshold = map_limit(model, v->code.total),
            .behaviour_flagged = v->map_flagged,
            .behaviour_in_parts = job->text.in_parts,
            .steps = steps,
            .step_count = list_steps(model, v, &job->text.map, steps),
            .has_rules = model->has_rules,
            .rule_points = v->rule_points,
            .rule_limit = RULE_POINTS_LIMIT,
            .rules_flagged = v->rules_flagged,
            .rules_missed = rules_unfinished(&job->text.finds) != MISSED_NOTHING ? rule_missed_text(rules_unfinished(&job->text.finds)) : NULL,
            .rules = rules,
            .rule_count = list_rules(model, v, &job->text.finds, rules),
            .has_trace = 1,
            .trace_flagged = trace->is_flagged,
            .started = started,
            .started_count = trace->count,
            .seconds = job->seconds,
            .has_seconds = 1,
            .chunks = rows,
            .count = row_count,
        };
        rc = send_report(scan, job, ending, &report);
        fprintf(stderr, "packguard: %s: %s, code %.4f, commands %.4f, started code %.4f, %.4f points, behaviour %.4f%s, %.2f s\n",
                job->path, report.flagged ? "flagged" : "clean", v->code.score, v->commands.score, v->started_score, v->word_score,
                v->map_score, job->text.in_parts > 0 ? ", with a file too large to follow its data as a whole" : "", job->seconds);
    }
    free(rows);
    free(rules);
    free(words);
    free(hits);
    free(started);
    return rc;
}

/* Says why part of the package of job was not searched for the rules, so that some may have been missed and it is flagged. */
static void warn_unfinished(const light_scan *scan, const light_job *job)
{
    char text[LIGHT_WARNING_ROOM];
    snprintf(text, sizeof text, "%.200s was not searched completely for the rules, because %s, so it is flagged: filler can hide code from them",
             job->path, rule_missed_text(rules_unfinished(&job->text.finds)));
    if (scan->jobs)
        job_warning(text);
    else
        fprintf(stderr, "packguard: warning: %s\n", text);
}

/* Scans packages[0..n) together and writes their reports in order. Returns how many failed. */
static int scan_together(const light_scan *scan, const light_model *model, thread_pool *pool, char **packages, size_t n)
{
    int failures = 0;
    light_batch batch = {.model = model, .jobs = calloc(n, sizeof *batch.jobs), .count = n, .all_code = scan->all_code};
    if (batch.jobs != NULL) {
        for (size_t i = 0; i < n; i++)
            batch.jobs[i].path = packages[i];
        atomic_init(&batch.next, 0);
        pool_run(pool, judge_worker, &batch);
    }
    for (size_t i = 0; i < n; i++) {
        light_job *job = batch.jobs != NULL ? &batch.jobs[i] : NULL;
        if (job != NULL && !job->failed && job->text.bundled > 0) {
            fprintf(stderr, "packguard: warning: %s: %zu files of packages bundled inside it were not judged\n", job->path,
                    job->text.bundled);
            if (scan->jobs)
                job_unscanned(job->path, job->text.bundled);
        }
        if (job != NULL && !job->failed && rules_unfinished(&job->text.finds) != MISSED_NOTHING)
            warn_unfinished(scan, job);
        if (job == NULL || job->failed || write_light(scan, model, job) != 0) {
            const char *problem = job != NULL && job->problem != NULL && job->problem[0] != '\0' ? job->problem
                                                                                                  : "the scan failed";
            fprintf(stderr, "packguard: %s: scan failed\n", packages[i]);
            if (scan->jobs)
                job_failed(packages[i], problem);
            failures++;
        }
        if (job != NULL) {
            free(job->problem);
            free_light_verdict(&job->verdict);
            free_package_text(&job->text);
            free_files(&job->code);
        }
    }
    free(batch.jobs);
    return failures;
}

/* Scans the packages whose paths come in on standard input until it ends. Returns how many failed, or -1. */
static int scan_jobs(const light_scan *scan, const light_model *model, thread_pool *pool)
{
    line_reader *reader = line_reader_start(stdin);
    if (reader == NULL) {
        job_fatal("standard input cannot be read");
        return -1;
    }
    char *lines[JOB_BATCH];
    size_t n;
    int failures = 0;
    while ((n = line_reader_take(reader, lines, JOB_BATCH)) > 0) {
        failures += scan_together(scan, model, pool, lines, n);
        for (size_t i = 0; i < n; i++)
            free(lines[i]);
        if (ferror(stdout))
            return -1;
    }
    if (line_reader_free(reader) != 0) {
        job_fatal("out of memory while reading standard input");
        return -1;
    }
    return failures;
}

int scan_light(const light_scan *scan)
{
    light_model model;
    double start = now_seconds();
    if (light_open(&model, scan->model_paths, scan->model_count, scan->alarms) != 0) {
        if (scan->jobs)
            job_fatal(last_complaint());
        return -1;
    }
    thread_pool *pool = pool_create(scan->nthreads);
    if (pool == NULL) {
        light_close(&model);
        complain("the threads cannot be started");
        if (scan->jobs)
            job_fatal(last_complaint());
        return -1;
    }
    for (size_t i = 0; i < model.warning_count; i++)
        if (scan->jobs)
            job_warning(model.warnings[i]);
        else
            fprintf(stderr, "packguard: warning: %s\n", model.warnings[i]);
    fprintf(stderr, "packguard: light mode, model %s opened in %.2f s on %zu threads\n", model.name, now_seconds() - start,
            scan->nthreads);
    int failures = 0;
    if (scan->jobs) {
        job_ready(now_seconds() - start, scan->nthreads, 0, 0);
        failures = scan_jobs(scan, &model, pool);
    }
    for (size_t i = 0; i < scan->package_count; i += BATCH_PACKAGES) {
        size_t n = scan->package_count - i < BATCH_PACKAGES ? scan->package_count - i : BATCH_PACKAGES;
        failures += scan_together(scan, &model, pool, scan->packages + i, n);
    }
    pool_free(pool);
    light_close(&model);
    return failures;
}
