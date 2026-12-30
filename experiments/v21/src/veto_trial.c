#include "count_model.c"

#include "light.h"
#include "normalise.h"
#include "package_text.h"
#include "platform.h"
#include "primitives.h"

#include <stdatomic.h>
#include <stdio.h>

#define LINE_ROOM    4096u
#define COSTS        6
#define SHARES       5
#define SEEN         4
#define CLIPS        4
#define LENGTHS      5
#define TOLLS        5
#define FIRST_LENGTH (2 + COSTS + SHARES + SEEN + CLIPS)
#define CODE_RULES   (FIRST_LENGTH + LENGTHS + TOLLS)
#define WORD_CHOICES 3
#define WORD_GATES   5
#define WORD_RULES   (WORD_CHOICES * WORD_GATES)
#define DENSE_LEAST  32u

static const double costs[COSTS] = {0.5, 0.75, 1.0, 1.5, 2.0, 2.5};
static const double shares[SHARES] = {0.5, 0.6, 0.7, 0.8, 0.9};
static const uint32_t seen[SEEN] = {1, 2, 4, 16};
static const double clips[CLIPS] = {1.0, 2.0, 3.0, 5.0};
static const size_t lengths[LENGTHS] = {16, 32, 64, 256, 512};
static const double tolls[TOLLS] = {0.1, 0.25, 0.5, 1.0, 1.5};
static const double word_least[WORD_CHOICES] = {0.0, 2.0, 4.0};
static const double word_gates[WORD_GATES] = {-INFINITY, 0.0, 0.1, 0.2, 0.4};

/* What is judged of the code that install scripts start: whether anything runs, the old rule, files, scores and words. */
typedef struct {
    int runs;
    int rule;
    size_t files;
    size_t unread;
    size_t tokens;
    double code[CODE_RULES];
    double dense;
    double words;
} install_facts;

/* One package: its side and path as they came in, what every rule says about it, how much it holds, and whether that failed. */
typedef struct {
    char *line;
    double code[CODE_RULES];
    double words[WORD_RULES];
    double commands;
    size_t tokens;
    size_t command_bytes;
    install_facts install;
    int failed;
} trial_job;

/* All packages, which the threads work through one after another, and the model that judges them. */
typedef struct {
    const light_model *model;
    trial_job *jobs;
    size_t count;
    atomic_size_t next;
} trial_batch;

/* What is known of every token of one file: gain for malware, cost for the harmless counts, and how often those held its run. */
typedef struct {
    double *gain;
    double *cost;
    uint32_t *held;
    size_t count;
} token_facts;

/* Returns how often the harmless counts held s[at] together with the up to order symbols before it. */
static uint32_t times_held(const count_model *m, const uint16_t *s, size_t at)
{
    size_t back = at < (size_t)m->data->order ? at : (size_t)m->data->order;
    uint64_t run = 0;
    for (size_t k = back + 1; k-- > 0;)
        run = run << m->bits | run_part(m, s[at - k]);
    return find_run(m, run)->count[1];
}

/* Fills facts for the token stream of one file. Returns 0, or -1 when memory runs out; free its three lists either way. */
static int find_facts(const count_model *m, const unsigned char *stream, size_t len, token_facts *facts)
{
    symbol_list symbols = {malloc((len / 2 + 1) * sizeof *symbols.items), 0};
    int rc = symbols.items == NULL || read_symbols(m, stream, len, &symbols) != 0 ? -1 : 0;
    *facts = (token_facts){.count = symbols.count};
    facts->gain = malloc((symbols.count + 1) * sizeof *facts->gain);
    facts->cost = malloc((symbols.count + 1) * sizeof *facts->cost);
    facts->held = malloc((symbols.count + 1) * sizeof *facts->held);
    if (facts->gain == NULL || facts->cost == NULL || facts->held == NULL)
        rc = -1;
    for (size_t at = 0; at < symbols.count && rc == 0; at++) {
        double p[2];
        count_model_probability(m, symbols.items, at, p);
        facts->gain[at] = log2(p[0] / p[1]);
        facts->cost[at] = -log2(p[1]);
        facts->held[at] = times_held(m, symbols.items, at);
    }
    free(symbols.items);
    return rc;
}

/*
 * Raises best, one score per rule, to what the windows of one file reach:
 * the plain mean gain; that divided by the mean cost; the plain mean where the
 * harmless counts need at least costs[] bits per token; where they held at
 * most shares[] of the runs; the mean when a token whose run they held seen[]
 * times or more can only speak against malware; and with each token's gain cut
 * at clips[]. Returns the best plain mean of this file.
 */
static double rate_windows(const token_facts *f, size_t window, double *best)
{
    double sums[1 + SEEN + CLIPS] = {0}, cost = 0, top = -INFINITY;
    size_t held = 0;
    for (size_t at = 0; at < f->count; at++) {
        for (int leaving = 0; leaving < 2; leaving++) {
            if (leaving && at < window)
                break;
            size_t t = leaving ? at - window : at;
            double sign = leaving ? -1.0 : 1.0, gain = f->gain[t];
            sums[0] += sign * gain;
            for (int i = 0; i < SEEN; i++)
                sums[1 + i] += sign * (f->held[t] >= seen[i] && gain > 0 ? 0.0 : gain);
            for (int i = 0; i < CLIPS; i++)
                sums[1 + SEEN + i] += sign * fmax(-clips[i], fmin(clips[i], gain));
            cost += sign * f->cost[t];
            held += f->held[t] > 0 ? (leaving ? (size_t)-1 : 1) : 0;
        }
        if (at + 1 < window && at + 1 < f->count)
            continue;
        double tokens = (double)(at + 1 < window ? at + 1 : window), plain = sums[0] / (double)window;
        int r = 0;
        top = fmax(top, plain);
        best[r] = fmax(best[r], plain);
        r++;
        best[r] = fmax(best[r], sums[0] / (cost + 0.1 * (double)window));
        r++;
        for (int i = 0; i < COSTS; i++, r++)
            if (cost / tokens >= costs[i])
                best[r] = fmax(best[r], plain);
        for (int i = 0; i < SHARES; i++, r++)
            if ((double)held / tokens <= shares[i])
                best[r] = fmax(best[r], plain);
        for (int i = 0; i < SEEN + CLIPS; i++, r++)
            best[r] = fmax(best[r], sums[1 + i] / (double)window);
    }
    return top;
}

/*
 * Raises best, one score per rule, from FIRST_LENGTH on: first the mean gain of
 * the best window of each of lengths[], then for each of tolls[] the most bits
 * that a stretch of any length gives when every token of it costs that toll.
 */
static void rate_lengths(const token_facts *f, double *best)
{
    for (int i = 0; i < LENGTHS; i++) {
        double sum = 0, *top = &best[FIRST_LENGTH + i];
        for (size_t at = 0; at < f->count; at++) {
            sum += f->gain[at] - (at >= lengths[i] ? f->gain[at - lengths[i]] : 0.0);
            if (at + 1 >= lengths[i] || at + 1 == f->count)
                *top = fmax(*top, sum / (double)lengths[i]);
        }
    }
    for (int i = 0; i < TOLLS; i++) {
        double sum = 0, *top = &best[FIRST_LENGTH + LENGTHS + i];
        for (size_t at = 0; at < f->count; at++) {
            sum = fmax(0.0, sum + f->gain[at] - tolls[i]);
            *top = fmax(*top, sum);
        }
    }
}

/* Returns 1 when trace says that install scripts start the JavaScript file called name, directly or through another one. */
static int is_begun(const install_trace *trace, const char *name)
{
    for (size_t i = 0; i < trace->count; i++)
        if (trace->items[i].kind == TRACE_JS && strcmp(trace->items[i].name, name) == 0)
            return 1;
    return 0;
}

/* Judges the package of job by every rule. Returns 0, or -1 when it cannot be read or memory runs out. */
static int judge(const light_model *model, trial_job *job)
{
    const word_points_data *points = model->file.points;
    view_options view = light_view(model);
    package_text text = {0};
    int rc = read_package_text(&text, job->line + 2, NULL, &view, 0, NULL);
    unsigned char *found = calloc(points->count + 1, 1), *all = calloc((points->count + 1) * (WORD_GATES + 1), 1);
    rc = rc != 0 || found == NULL || all == NULL ? -1 : 0;
    install_facts *install = &job->install;
    const install_trace *trace = &text.trace;
    for (int r = 0; r < CODE_RULES; r++)
        job->code[r] = install->code[r] = -INFINITY;
    install->dense = -INFINITY;
    install->runs = trace->commands_len > 0 || trace->count > 0;
    install->rule = trace->is_flagged || primitives_flagged(primitives_scan(trace->commands, trace->commands_len), 1);
    for (size_t i = 0; i < trace->count; i++)
        install->unread += trace->items[i].kind == TRACE_UNREAD;
    int has_code = 0;
    for (size_t i = 0; rc == 0 && i < text.code.count; i++) {
        chunk_list *file = &text.code.items[i].chunks;
        token_facts facts = {0};
        if (file->file_size == 0)
            continue;
        has_code = 1;
        memset(found, 0, points->count + 1);
        word_points_find(points, file->buffer, file->file_size, found);
        if (model->file.view.normalise && model->file.view.collapse)
            file->file_size = collapse_repeats_ex(file->buffer, file->file_size, model->file.view.fixed_names);
        rc = find_facts(model->code, file->buffer, file->file_size, &facts);
        double top = rc == 0 ? rate_windows(&facts, model->file.code->window, job->code) : 0;
        if (rc == 0)
            rate_lengths(&facts, job->code);
        job->tokens += facts.count;
        if (rc == 0 && is_begun(trace, relative_to(text.code.items[i].path, job->line + 2))) {
            size_t window = model->file.code->window, tokens = facts.count < window ? facts.count : window;
            double sum = rate_windows(&facts, window, install->code) * (double)window;
            install->dense = fmax(install->dense, sum / (double)(tokens > DENSE_LEAST ? tokens : DENSE_LEAST));
            install->files++;
            install->tokens += facts.count;
            for (size_t w = 0; w < points->count; w++)
                all[WORD_GATES * (points->count + 1) + w] |= found[w];
        }
        for (int g = 0; g < WORD_GATES; g++)
            for (size_t w = 0; w < points->count && top >= word_gates[g]; w++)
                all[(size_t)g * (points->count + 1) + w] |= found[w];
        free(facts.gain);
        free(facts.cost);
        free(facts.held);
    }
    for (int g = 0; g < WORD_GATES && rc == 0; g++)
        for (int c = 0; c < WORD_CHOICES; c++) {
            double sum = has_code ? 0.0 : -INFINITY;
            for (size_t w = 0; w < points->count; w++)
                if (all[(size_t)g * (points->count + 1) + w] && points->points[w] >= word_least[c])
                    sum += points->points[w];
            job->words[g * WORD_CHOICES + c] = sum;
        }
    install->words = install->files > 0 ? 0.0 : -INFINITY;
    for (size_t w = 0; rc == 0 && w < points->count; w++)
        if (all[WORD_GATES * (points->count + 1) + w] && points->points[w] >= 2.0)
            install->words += points->points[w];
    count_window commands = {.score = -INFINITY};
    if (rc == 0 && model->commands != NULL
        && (count_model_score(model->commands, trace->commands, trace->own_len, &commands) < 0
            || count_model_score(model->commands, trace->commands + trace->own_len, trace->commands_len - trace->own_len,
                                 &commands) < 0))
        rc = -1;
    job->commands = commands.score;
    job->command_bytes = commands.total;
    free(found);
    free(all);
    free_package_text(&text);
    return rc;
}

/* Pool body: judges one package after another. */
static void worker(void *arg, size_t number)
{
    trial_batch *batch = arg;
    (void)number;
    for (size_t i; (i = atomic_fetch_add(&batch->next, 1)) < batch->count;)
        batch->jobs[i].failed = judge(batch->model, &batch->jobs[i]) != 0;
}

/* Prints a tab and x, or a number below every score for minus infinity. */
static void print_score(double x)
{
    printf("\t%.5g", x > -1e6 ? x : -1e6);
}

/*
 * veto_trial <malware.model> <harmless.model> <threads>: reads lines "M path" and "H path" from standard input and
 * prints for each package its side, its path, how many tokens and bytes of commands it holds, whether anything runs at
 * install, what the old install-script rule says, the files started then and their scores, the score of the commands and
 * what every rule gives all its code, separated by tabs. The first line names the columns.
 */
int main(int argc, char **argv)
{
    static char line[LINE_ROOM];
    side_file files[2] = {{0}, {0}};
    const light_limits none = {0};
    light_model model;
    trial_batch batch = {.model = &model};
    if (argc != 4 || side_file_read(argv[1], &files[0]) != 0 || side_file_read(argv[2], &files[1]) != 0
        || light_open_sides(&model, &files[0], &files[1], &none) != 0 || model.code == NULL || model.file.points == NULL
        || model.code->rules != NULL)
        return 1;
    while (fgets(line, sizeof line, stdin) != NULL) {
        line[strcspn(line, "\r\n")] = '\0';
        batch.jobs = realloc(batch.jobs, (batch.count + 1) * sizeof *batch.jobs);
        size_t len = strlen(line) + 1;
        char *copy = malloc(len);
        if (batch.jobs == NULL || copy == NULL || len < 4)
            return 1;
        memcpy(copy, line, len);
        batch.jobs[batch.count++] = (trial_job){.line = copy};
    }
    atomic_init(&batch.next, 0);
    thread_pool *pool = pool_create((size_t)atoi(argv[3]));
    if (pool == NULL)
        return 1;
    pool_run(pool, worker, &batch);
    printf("side\tpath\ttokens\tcommand_bytes\truns\trule\tbegun_files\tbegun_unread\tbegun_tokens\tcommands\tbegun_plain\tbegun_relative"
           "\tbegun_dense\tbegun_words\tplain\trelative");
    for (int i = 0; i < COSTS; i++)
        printf("\tcost>=%g", costs[i]);
    for (int i = 0; i < SHARES; i++)
        printf("\theld<=%g", shares[i]);
    for (int i = 0; i < SEEN; i++)
        printf("\tseen>=%u", (unsigned)seen[i]);
    for (int i = 0; i < CLIPS; i++)
        printf("\tclip%g", clips[i]);
    for (int i = 0; i < LENGTHS; i++)
        printf("\twindow%zu", lengths[i]);
    for (int i = 0; i < TOLLS; i++)
        printf("\tstretch%g", tolls[i]);
    for (int g = 0; g < WORD_GATES; g++)
        for (int c = 0; c < WORD_CHOICES; c++)
            printf("\twords%g_gate%g", word_least[c], g == 0 ? -1.0 : word_gates[g]);
    printf("\n");
    size_t failed = 0;
    for (size_t i = 0; i < batch.count; i++) {
        const trial_job *job = &batch.jobs[i];
        failed += (size_t)job->failed;
        if (job->failed)
            continue;
        const install_facts *install = &job->install;
        printf("%c\t%s\t%zu\t%zu\t%d\t%d\t%zu\t%zu\t%zu", job->line[0], job->line + 2, job->tokens, job->command_bytes,
               install->runs, install->rule, install->files, install->unread, install->tokens);
        print_score(job->commands);
        print_score(install->code[0]);
        print_score(install->code[1]);
        print_score(install->dense);
        print_score(install->words);
        for (int r = 0; r < CODE_RULES; r++)
            print_score(job->code[r]);
        for (int r = 0; r < WORD_RULES; r++)
            print_score(job->words[r]);
        printf("\n");
    }
    fprintf(stderr, "%zu packages, %zu could not be read\n", batch.count, failed);
    return fflush(stdout) != 0;
}
