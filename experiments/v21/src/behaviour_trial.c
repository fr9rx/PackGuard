#include "archive.h"
#include "behaviour.h"
#include "clean.h"
#include "normalise.h"
#include "package_text.h"
#include "platform.h"

#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LINE_ROOM    4096u
#define FILE_MOST    ((size_t)3 << 20)
#define PACKAGE_MOST ((size_t)24 << 20)

/* One package: its line and what came out of it, one part per file. */
typedef struct {
    char *line;
    char *out;
    size_t len;
    size_t cap;
    int failed;
} map_job;

/* All packages, which the threads work through one after another. */
typedef struct {
    map_job *jobs;
    size_t count;
    atomic_size_t next;
} map_batch;

/* Appends text to what job has to say. Returns 0, or -1 when memory runs out. */
static int say(map_job *job, const char *text)
{
    size_t n = strlen(text);
    if (job->len + n + 1 > job->cap) {
        size_t cap = (job->len + n + 1) * 2;
        char *more = realloc(job->out, cap);
        if (more == NULL)
            return -1;
        job->out = more;
        job->cap = cap;
    }
    memcpy(job->out + job->len, text, n + 1);
    job->len += n;
    return 0;
}

/* Adds the map of len bytes of code to what job has to say, unless it is empty. Returns 0, or -1 when memory runs out. */
static int say_map(map_job *job, const unsigned char *code, size_t len, int hidden)
{
    behaviour_map map = {0};
    char part[96];
    if (behaviour_add(&map, code, len, NULL) != 0)
        return -1;
    if (map.actions == 0)
        return 0;
    snprintf(part, sizeof part, "\t%llx:%llx:%d:", (unsigned long long)map.actions, (unsigned long long)map.at_load, hidden);
    int rc = say(job, part);
    for (int a = 0; a < BEHAVIOUR_ACTIONS && rc == 0; a++)
        if (map.flows[a] != 0) {
            snprintf(part, sizeof part, "%d>%llx,", a, (unsigned long long)map.flows[a]);
            rc = say(job, part);
        }
    return rc;
}

/* Maps one file: the code without an obfuscator's work, and the code hidden in it. Returns 0, or -1 when memory runs out. */
static int map_file(map_job *job, const unsigned char *data, size_t len)
{
    clean_stats stats;
    size_t clean_len;
    payload_list hidden = {0};
    unsigned char *clean = clean_js(data, len, &stats, &clean_len);
    if (clean == NULL)
        return -1;
    int rc = say_map(job, clean, clean_len, 0);
    find_clean_payloads(clean, clean_len, &hidden);
    for (size_t i = 0; i < hidden.count && rc == 0; i++)
        rc = say_map(job, hidden.data[i], hidden.len[i], 1);
    free_payloads(&hidden);
    free(clean);
    return rc;
}

/* Says for archive_open_tgz() to keep the JavaScript files of a package that are not those of a package inside it. */
static int is_wanted(void *context, const char *name, uint64_t size)
{
    size_t *left = context;
    if (size > FILE_MOST || size > *left || strstr(name, "node_modules/") != NULL
        || !(ends_with(name, ".js") || ends_with(name, ".cjs") || ends_with(name, ".mjs")))
        return 0;
    *left -= (size_t)size;
    return 1;
}

/* Pool body: maps one package after another. */
static void worker(void *arg, size_t number)
{
    map_batch *batch = arg;
    (void)number;
    for (size_t i; (i = atomic_fetch_add(&batch->next, 1)) < batch->count;) {
        map_job *job = &batch->jobs[i];
        archive files = {0};
        size_t left = PACKAGE_MOST;
        job->failed = archive_open_tgz(&files, job->line + 2, is_wanted, &left) != 0;
        for (size_t f = 0; !job->failed && f < files.count; f++)
            job->failed = map_file(job, files.files[f].data, files.files[f].size) != 0;
        archive_free(&files);
    }
}

/*
 * behaviour_trial <threads>: reads lines "M path" and "H path" from standard input and prints for each package its side, its
 * file name and one field per JavaScript file and per piece of hidden code: the actions in it and those that run at load as
 * sets of bits, whether it was hidden, and for each action which others its result goes into. The first line names the
 * actions in the order of the bits.
 */
int main(int argc, char **argv)
{
    static char line[LINE_ROOM];
    map_batch batch = {0};
    if (argc != 2)
        return 1;
    while (fgets(line, sizeof line, stdin) != NULL) {
        line[strcspn(line, "\r\n")] = '\0';
        batch.jobs = realloc(batch.jobs, (batch.count + 1) * sizeof *batch.jobs);
        size_t len = strlen(line) + 1;
        char *copy = malloc(len);
        if (batch.jobs == NULL || copy == NULL || len < 4)
            return 1;
        memcpy(copy, line, len);
        batch.jobs[batch.count++] = (map_job){.line = copy};
    }
    atomic_init(&batch.next, 0);
    thread_pool *pool = pool_create((size_t)atoi(argv[1]));
    if (pool == NULL)
        return 1;
    pool_run(pool, worker, &batch);
    for (int a = 0; a < BEHAVIOUR_ACTIONS; a++)
        printf("%s%s", a > 0 ? " " : "", behaviour_name(a));
    printf("\n");
    size_t failed = 0;
    for (size_t i = 0; i < batch.count; i++) {
        const map_job *job = &batch.jobs[i];
        const char *name = strrchr(job->line, '/');
        failed += (size_t)job->failed;
        printf("%c\t%s%s\n", job->line[0], name != NULL ? name + 1 : job->line + 2, job->out != NULL ? job->out : "");
    }
    fprintf(stderr, "%zu packages, %zu could not be read in full\n", batch.count, failed);
    return fflush(stdout) != 0;
}
