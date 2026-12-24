#define _GNU_SOURCE

#include "../../../src/ast_view.h"
#include "../../../src/normalise.h"

#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define VOCAB_SLOTS 262144u
#define VOCAB_MAX 65535u

/* One input file: the number of its package, its path and the symbols read from it. */
typedef struct {
    long package;
    char *path;
    uint16_t *symbols;
    size_t count;
} input_file;

/* Everything the threads share: the files, the next one to take, the vocabulary and whether something failed. */
typedef struct {
    input_file *files;
    size_t count;
    size_t next;
    int bytes;
    int failed;
    char **words;
    uint32_t word_count;
    uint32_t *slots;
    pthread_mutex_t take;
    pthread_rwlock_t vocab;
} work;

/* Returns the FNV-1a hash of n bytes. */
static uint64_t hash_bytes(const void *data, size_t n)
{
    const unsigned char *s = data;
    uint64_t h = 0xcbf29ce484222325u;
    for (size_t i = 0; i < n; i++)
        h = (h ^ s[i]) * 0x100000001b3u;
    return h;
}

/* Returns the slot of the word s in the vocabulary: the one that holds it, or the empty one where it belongs. */
static uint32_t word_slot(const work *w, const char *s, size_t n)
{
    uint32_t i = (uint32_t)hash_bytes(s, n) & (VOCAB_SLOTS - 1);
    while (w->slots[i] != 0) {
        const char *have = w->words[w->slots[i] - 1];
        if (strlen(have) == n && memcmp(have, s, n) == 0)
            break;
        i = (i + 1) & (VOCAB_SLOTS - 1);
    }
    return i;
}

/*
 * Returns the number of the word s, adding it when it is new, or -1 on
 * failure. The caller holds the vocabulary's read lock and holds it again
 * when the function returns.
 */
static long word_number(work *w, const char *s, size_t n)
{
    uint32_t i = word_slot(w, s, n);
    if (w->slots[i] != 0)
        return (long)w->slots[i] - 1;
    pthread_rwlock_unlock(&w->vocab);
    pthread_rwlock_wrlock(&w->vocab);
    i = word_slot(w, s, n);
    if (w->slots[i] == 0 && w->word_count < VOCAB_MAX) {
        char *copy = strndup(s, n);
        if (copy != NULL) {
            w->words[w->word_count] = copy;
            w->slots[i] = ++w->word_count;
        }
    }
    long number = (long)w->slots[i] - 1;
    pthread_rwlock_unlock(&w->vocab);
    pthread_rwlock_rdlock(&w->vocab);
    return number;
}

/* Reads the file at path into a malloc'd buffer and stores its length. Returns NULL on failure. */
static unsigned char *read_file(const char *path, size_t *len)
{
    FILE *f = fopen(path, "rb");
    if (f == NULL)
        return NULL;
    unsigned char *data = NULL;
    if (fseek(f, 0, SEEK_END) == 0) {
        long size = ftell(f);
        rewind(f);
        data = size >= 0 ? malloc((size_t)size + 1) : NULL;
        if (data != NULL && fread(data, 1, (size_t)size, f) != (size_t)size) {
            free(data);
            data = NULL;
        }
        *len = data != NULL ? (size_t)size : 0;
    }
    fclose(f);
    return data;
}

/* Fills file->symbols: its bytes, or the tokens of its syntax tree with repeated blocks removed. Returns 0 or -1. */
static int read_symbols(work *w, input_file *file)
{
    size_t len, n;
    unsigned char *data = read_file(file->path, &len);
    if (data == NULL)
        return -1;
    unsigned char *stream = data;
    n = len;
    if (!w->bytes) {
        stream = ast_js(data, len, 1, &n);
        free(data);
        if (stream == NULL)
            return -1;
        n = collapse_repeats(stream, n);
    }
    file->symbols = malloc((n + 1) * sizeof(uint16_t));
    if (file->symbols == NULL) {
        free(stream);
        return -1;
    }
    int rc = 0;
    pthread_rwlock_rdlock(&w->vocab);
    for (size_t i = 0; i < n && rc == 0;) {
        if (w->bytes) {
            file->symbols[file->count++] = stream[i++];
            continue;
        }
        size_t end = i;
        while (end < n && stream[end] != ' ')
            end++;
        if (end > i) {
            long number = word_number(w, (const char *)stream + i, end - i);
            if (number < 0)
                rc = -1;
            else
                file->symbols[file->count++] = (uint16_t)number;
        }
        i = end + 1;
    }
    pthread_rwlock_unlock(&w->vocab);
    free(stream);
    return rc;
}

/* Thread body: reads one file after another until none is left. */
static void *run(void *arg)
{
    work *w = arg;
    for (;;) {
        pthread_mutex_lock(&w->take);
        size_t i = w->failed ? w->count : w->next++;
        pthread_mutex_unlock(&w->take);
        if (i >= w->count)
            return NULL;
        if (read_symbols(w, &w->files[i]) != 0) {
            fprintf(stderr, "cannot read %s\n", w->files[i].path);
            pthread_mutex_lock(&w->take);
            w->failed = 1;
            pthread_mutex_unlock(&w->take);
        }
    }
}

/* Reads lines "<package>\t<path>" into w->files. Returns 0, or -1 on failure. */
static int read_list(work *w, const char *path)
{
    FILE *f = fopen(path, "r");
    if (f == NULL)
        return -1;
    char *line = NULL;
    size_t cap = 0, room = 0;
    ssize_t n;
    int rc = 0;
    while (rc == 0 && (n = getline(&line, &cap, f)) > 0) {
        if (line[n - 1] == '\n')
            line[n - 1] = '\0';
        char *tab = strchr(line, '\t');
        if (w->count == room) {
            room = room ? room * 2 : 1024;
            input_file *more = realloc(w->files, room * sizeof *more);
            if (more == NULL) {
                rc = -1;
                break;
            }
            w->files = more;
        }
        char *copy = tab != NULL ? strdup(tab + 1) : NULL;
        if (copy == NULL)
            rc = -1;
        else
            w->files[w->count++] = (input_file){strtol(line, NULL, 10), copy, NULL, 0};
    }
    free(line);
    fclose(f);
    return rc;
}

/* Compares two words by their bytes, for qsort(). */
static int by_text(const void *a, const void *b)
{
    return strcmp(*(char *const *)a, *(char *const *)b);
}

/*
 * Renumbers every symbol so that the vocabulary is in strcmp() order: the
 * numbers then do not depend on which thread met a word first.
 * Returns 0, or -1 when memory runs out.
 */
static int sort_vocabulary(work *w)
{
    char **sorted = malloc((w->word_count + 1) * sizeof *sorted);
    uint16_t *to = malloc((w->word_count + 1) * sizeof *to);
    if (sorted == NULL || to == NULL) {
        free(sorted);
        free(to);
        return -1;
    }
    memcpy(sorted, w->words, w->word_count * sizeof *sorted);
    qsort(sorted, w->word_count, sizeof *sorted, by_text);
    for (uint32_t i = 0; i < w->word_count; i++)
        to[w->slots[word_slot(w, sorted[i], strlen(sorted[i]))] - 1] = (uint16_t)i;
    for (size_t i = 0; i < w->count; i++)
        for (size_t j = 0; j < w->files[i].count; j++)
            w->files[i].symbols[j] = to[w->files[i].symbols[j]];
    memcpy(w->words, sorted, w->word_count * sizeof *sorted);
    free(sorted);
    free(to);
    return 0;
}

/* Opens <prefix><suffix> for writing, or returns NULL. */
static FILE *open_output(const char *prefix, const char *suffix)
{
    char path[4096];
    if (snprintf(path, sizeof path, "%s%s", prefix, suffix) >= (int)sizeof path)
        return NULL;
    return fopen(path, "wb");
}

/* Writes the symbols, one line "package start count hash" per file, and the vocabulary. Returns 0 or -1. */
static int write_corpus(const work *w, const char *prefix)
{
    FILE *symbols = open_output(prefix, ".symbols");
    FILE *files = open_output(prefix, ".files");
    FILE *vocab = open_output(prefix, ".vocab");
    int ok = symbols != NULL && files != NULL && vocab != NULL;
    size_t start = 0;
    for (size_t i = 0; ok && i < w->count; i++) {
        const input_file *f = &w->files[i];
        ok = fwrite(f->symbols, sizeof(uint16_t), f->count, symbols) == f->count &&
             fprintf(files, "%ld %zu %zu %016llx\n", f->package, start, f->count,
                     (unsigned long long)hash_bytes(f->symbols, f->count * sizeof(uint16_t))) > 0;
        start += f->count;
    }
    for (uint32_t i = 0; ok && i < (w->bytes ? 256 : w->word_count); i++)
        ok = w->bytes ? fprintf(vocab, "%u\n", (unsigned)i) > 0 : fprintf(vocab, "%s\n", w->words[i]) > 0;
    FILE *all[] = {symbols, files, vocab};
    for (size_t i = 0; i < 3; i++)
        if (all[i] != NULL && fclose(all[i]) != 0)
            ok = 0;
    return ok ? 0 : -1;
}

/*
 * tokenise js|bytes <list> <out-prefix> <threads>: turns the listed files
 * into symbols for count_score. Prints how many files and symbols it wrote.
 */
int main(int argc, char **argv)
{
    if (argc != 5 || (strcmp(argv[1], "js") != 0 && strcmp(argv[1], "bytes") != 0)) {
        fprintf(stderr, "usage: tokenise js|bytes <list> <out-prefix> <threads>\n");
        return 2;
    }
    work w = {.bytes = argv[1][0] == 'b'};
    pthread_t threads[64];
    long wanted = strtol(argv[4], NULL, 10);
    size_t nthreads = wanted < 1 ? 1 : wanted > 64 ? 64 : (size_t)wanted;
    w.words = calloc(VOCAB_MAX, sizeof *w.words);
    w.slots = calloc(VOCAB_SLOTS, sizeof *w.slots);
    pthread_mutex_init(&w.take, NULL);
    pthread_rwlock_init(&w.vocab, NULL);
    if (w.words == NULL || w.slots == NULL || read_list(&w, argv[2]) != 0) {
        fprintf(stderr, "cannot read %s\n", argv[2]);
        return 1;
    }
    size_t started = 0;
    while (started < nthreads && pthread_create(&threads[started], NULL, run, &w) == 0)
        started++;
    if (started == 0)
        run(&w);
    for (size_t i = 0; i < started; i++)
        pthread_join(threads[i], NULL);
    if (w.failed || (!w.bytes && sort_vocabulary(&w) != 0) || write_corpus(&w, argv[3]) != 0) {
        fprintf(stderr, "failed\n");
        return 1;
    }
    size_t total = 0;
    for (size_t i = 0; i < w.count; i++) {
        total += w.files[i].count;
        free(w.files[i].symbols);
        free(w.files[i].path);
    }
    printf("%zu files, %zu symbols, %u words\n", w.count, total, w.bytes ? 256u : (unsigned)w.word_count);
    for (uint32_t i = 0; i < w.word_count; i++)
        free(w.words[i]);
    free(w.words);
    free(w.slots);
    free(w.files);
    return 0;
}
