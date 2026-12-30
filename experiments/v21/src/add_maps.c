#include "behaviour.h"
#include "byte_io.h"
#include "message.h"
#include "package_text.h"
#include "platform.h"
#include "side_file.h"

#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LINE_ROOM 4096u
#define OLD_MAGIC "PGLIGHT3"
#define NEW_MAGIC "PGLIGHT6"

/* One package: its path, its map, and whether it could be read. */
typedef struct {
    char *path;
    behaviour_map map;
    int failed;
} map_job;

/* All packages, which the threads work through one after another. */
typedef struct {
    map_job *jobs;
    size_t count;
    atomic_size_t next;
} map_batch;

/* Pool body: maps one package after another. */
static void worker(void *arg, size_t number)
{
    map_batch *batch = arg;
    const view_options raw = {0};
    (void)number;
    for (size_t i; (i = atomic_fetch_add(&batch->next, 1)) < batch->count;) {
        package_text text = {0};
        batch->jobs[i].failed = read_package_text(&text, batch->jobs[i].path, NULL, &raw, 1, NULL) != 0;
        batch->jobs[i].map = text.map;
        free_package_text(&text);
    }
}

/*
 * Writes the file at from, which must have no limits, to the path to with the magic of files that may hold maps: without
 * limits and maps nothing else differs. Returns 0, or -1 (with a message).
 */
static int renew(const char *from, const char *to)
{
    size_t len;
    uint64_t checksum;
    unsigned char *data = read_file(from, &len);
    byte_reader r = {data, len, 0, 0};
    byte_writer w = {0};
    if (data == NULL || open_model_file(&r, OLD_MAGIC, &checksum) != 0) {
        free(data);
        complain("%s: not an older file of one side", from);
        return -1;
    }
    start_model_file(&w, NEW_MAGIC);
    put_bytes(&w, data + r.at, len - r.at);
    free(data);
    return finish_model_file(&w, to, SIDE_FILE_MOST, &checksum);
}

/*
 * add_maps <file of one side> <new file> <threads>: reads lines "M path" or "H path" from standard input and writes a file with
 * the same counts and the maps of what those packages do. An older file can hold no maps, so the packages are those that were
 * counted for it. A file of today keeps the maps it has, and the packages are more of the same side.
 */
int main(int argc, char **argv)
{
    static char line[LINE_ROOM];
    map_batch batch = {0};
    side_file file;
    if (argc != 4 || (side_file_read(argv[1], &file) != 0 && (renew(argv[1], argv[2]) != 0 || side_file_read(argv[2], &file) != 0)))
        return 1;
    while (fgets(line, sizeof line, stdin) != NULL) {
        line[strcspn(line, "\r\n")] = '\0';
        size_t len = strlen(line);
        batch.jobs = realloc(batch.jobs, (batch.count + 1) * sizeof *batch.jobs);
        char *copy = malloc(len + 1);
        if (batch.jobs == NULL || copy == NULL || len < 3)
            return 1;
        memcpy(copy, line + 2, len - 1);
        batch.jobs[batch.count++] = (map_job){.path = copy};
    }
    atomic_init(&batch.next, 0);
    thread_pool *pool = pool_create((size_t)atoi(argv[3]));
    if (pool == NULL)
        return 1;
    pool_run(pool, worker, &batch);
    size_t failed = 0;
    for (size_t i = 0; i < batch.count; i++) {
        failed += (size_t)batch.jobs[i].failed;
        const behaviour_map *map = &batch.jobs[i].map;
        if (!batch.jobs[i].failed && (map->actions != 0 || map->facts != 0) && behaviour_push(&file.maps, map) != 0)
            return 1;
    }
    printf("%zu packages, %zu could not be read, %zu maps\n", batch.count, failed, file.maps.count);
    return side_file_write(argv[2], &file) != 0;
}
