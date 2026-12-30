#ifdef _WIN32
#define _CRT_RAND_S
#else
#define _POSIX_C_SOURCE 200809L
#endif

#include "platform.h"

#include <errno.h>
#include <inttypes.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#include <stdio.h>
#include <windows.h>
#else
#include <dirent.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#endif

#define LONGEST_LINE 65536u

/* qsort() comparator for an array of C strings, ordered by strcmp(). */
static int compare_names(const void *a, const void *b)
{
    return strcmp(*(char *const *)a, *(char *const *)b);
}

/*
 * Appends a copy of name to the growing array *names.
 * Returns 0 on success, -1 if memory runs out.
 */
static int push_name(char ***names, size_t *count, size_t *cap, const char *name)
{
    if (*count == *cap) {
        size_t bigger_cap = *cap ? *cap * 2 : 64;
        char **bigger = realloc(*names, bigger_cap * sizeof *bigger);
        if (bigger == NULL)
            return -1;
        *names = bigger;
        *cap = bigger_cap;
    }
    size_t len = strlen(name) + 1;
    char *copy = malloc(len);
    if (copy == NULL)
        return -1;
    memcpy(copy, name, len);
    (*names)[(*count)++] = copy;
    return 0;
}

void free_names(char **names, size_t count)
{
    for (size_t i = 0; i < count; i++)
        free(names[i]);
    free(names);
}

/* Stores the path of the running program, not ended, in path. Returns its length, or 0 when it is unknown or longer than size. */
static size_t program_path(char *path, size_t size)
{
#ifdef _WIN32
    DWORD n = GetModuleFileNameA(NULL, path, (DWORD)size);
    return n < size ? n : 0;
#else
    ssize_t n = readlink("/proc/self/exe", path, size);
    return n > 0 && (size_t)n < size ? (size_t)n : 0;
#endif
}

char *path_beside_program(const char *name)
{
    size_t more = strlen(name) + 1;
    char *path = malloc(LONGEST_LINE + more);
    if (path == NULL)
        return NULL;
    size_t n = program_path(path, LONGEST_LINE);
    while (n > 0 && !is_path_sep(path[n - 1]))
        n--;
    if (n == 0) {
        free(path);
        return NULL;
    }
    memcpy(path + n, name, more);
    return path;
}

#ifdef _WIN32

size_t cpu_count(void)
{
    DWORD n = GetActiveProcessorCount(ALL_PROCESSOR_GROUPS);
    return n > 0 ? (size_t)n : 1;
}

double now_seconds(void)
{
    LARGE_INTEGER freq, now;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&now);
    return (double)now.QuadPart / (double)freq.QuadPart;
}

/* CreateThread() entry point that runs the thread_handle's fn(arg). */
static DWORD WINAPI thread_trampoline(LPVOID param)
{
    thread_handle *t = param;
    t->fn(t->arg);
    return 0;
}

int thread_start(thread_handle *t, void *(*fn)(void *), void *arg)
{
    t->fn = fn;
    t->arg = arg;
    t->handle = CreateThread(NULL, 0, thread_trampoline, t, 0, NULL);
    return t->handle != NULL ? 0 : -1;
}

void thread_join(thread_handle *t)
{
    WaitForSingleObject(t->handle, INFINITE);
    CloseHandle(t->handle);
    t->handle = NULL;
}

typedef CRITICAL_SECTION pool_mutex;
typedef CONDITION_VARIABLE pool_cond;

/* Prepares a mutex and the two condition variables of a pool. */
static void sync_init(pool_mutex *m, pool_cond *a, pool_cond *b)
{
    InitializeCriticalSection(m);
    InitializeConditionVariable(a);
    InitializeConditionVariable(b);
}

/* Releases what sync_init() prepared. */
static void sync_free(pool_mutex *m, pool_cond *a, pool_cond *b)
{
    (void)a;
    (void)b;
    DeleteCriticalSection(m);
}

/* Locks m. */
static void mutex_lock(pool_mutex *m)
{
    EnterCriticalSection(m);
}

/* Unlocks m. */
static void mutex_unlock(pool_mutex *m)
{
    LeaveCriticalSection(m);
}

/* Unlocks m, sleeps until c is signalled and locks m again. */
static void cond_wait(pool_cond *c, pool_mutex *m)
{
    SleepConditionVariableCS(c, m, INFINITE);
}

/* Wakes every thread waiting on c. */
static void cond_wake_all(pool_cond *c)
{
    WakeAllConditionVariable(c);
}

path_kind path_type(const char *path)
{
    DWORD attr = GetFileAttributesA(path);
    if (attr == INVALID_FILE_ATTRIBUTES)
        return PATH_MISSING;
    if (attr & FILE_ATTRIBUTE_DIRECTORY)
        return PATH_DIR;
    if (attr & FILE_ATTRIBUTE_DEVICE)
        return PATH_OTHER;
    return PATH_FILE;
}

uint64_t path_size(const char *path)
{
    WIN32_FILE_ATTRIBUTE_DATA found;
    if (!GetFileAttributesExA(path, GetFileExInfoStandard, &found))
        return 0;
    return (uint64_t)found.nFileSizeHigh << 32 | found.nFileSizeLow;
}

int is_link(const char *path)
{
    WIN32_FIND_DATAA found;
    HANDLE handle = FindFirstFileA(path, &found);
    if (handle == INVALID_HANDLE_VALUE)
        return 0;
    FindClose(handle);
    return (found.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 && IsReparseTagNameSurrogate(found.dwReserved0);
}

int list_dir(const char *path, char ***names, size_t *count)
{
    *names = NULL;
    *count = 0;
    size_t len = strlen(path);
    char *pattern = malloc(len + 3);
    if (pattern == NULL)
        return -1;
    memcpy(pattern, path, len);
    if (len > 0 && !is_path_sep(path[len - 1]))
        pattern[len++] = '\\';
    pattern[len++] = '*';
    pattern[len] = '\0';

    WIN32_FIND_DATAA data;
    HANDLE find = FindFirstFileExA(pattern, FindExInfoBasic, &data, FindExSearchNameMatch,
                                   NULL, FIND_FIRST_EX_LARGE_FETCH);
    free(pattern);
    if (find == INVALID_HANDLE_VALUE) {
        errno = GetLastError() == ERROR_PATH_NOT_FOUND ? ENOENT : EACCES;
        return -1;
    }

    size_t cap = 0;
    int rc = 0;
    do {
        const char *name = data.cFileName;
        if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0)
            continue;
        if (push_name(names, count, &cap, name) != 0) {
            rc = -1;
            break;
        }
    } while (FindNextFileA(find, &data));
    FindClose(find);

    if (rc != 0) {
        free_names(*names, *count);
        *names = NULL;
        *count = 0;
        errno = ENOMEM;
        return -1;
    }
    if (*count > 1)
        qsort(*names, *count, sizeof **names, compare_names);
    return 0;
}

int is_path_sep(char c)
{
    return c == '/' || c == '\\';
}

/* Makes f pass on its bytes as they are, without changes to line ends and without an end at Ctrl+Z. */
static void make_binary(FILE *f)
{
    _setmode(_fileno(f), _O_BINARY);
}

/* Returns 1 when path names a device such as NUL, which Windows also finds behind the name of a folder, otherwise 0. */
static int is_device(const char *path)
{
    char full[MAX_PATH];
    DWORD n = GetFullPathNameA(path, sizeof full, full, NULL);
    return n > 0 && n < sizeof full && strncmp(full, "\\\\.\\", 4) == 0;
}

/* Waits until what was written to f is on the disk. Returns 0 or -1. */
static int reach_disk(FILE *f)
{
    return fflush(f) == 0 && _commit(_fileno(f)) == 0 ? 0 : -1;
}

/* Puts the file from in the place of to. Returns 0, or -1 with errno set. */
static int move_over(const char *from, const char *to)
{
    if (MoveFileExA(from, to, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
        return 0;
    errno = EACCES;
    return -1;
}

/* Fills len bytes at out with random bytes of the system. Returns 0 or -1. */
static int system_random(unsigned char *out, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        unsigned x;
        if (rand_s(&x) != 0)
            return -1;
        out[i] = (unsigned char)x;
    }
    return 0;
}

static SRWLOCK big_work = SRWLOCK_INIT;

void big_work_begin(void)
{
    AcquireSRWLockExclusive(&big_work);
}

void big_work_end(void)
{
    ReleaseSRWLockExclusive(&big_work);
}

#else

size_t cpu_count(void)
{
    long n = sysconf(_SC_NPROCESSORS_ONLN);
    return n > 0 ? (size_t)n : 1;
}

double now_seconds(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (double)ts.tv_sec + (double)ts.tv_nsec / 1e9;
}

int thread_start(thread_handle *t, void *(*fn)(void *), void *arg)
{
    return pthread_create(&t->id, NULL, fn, arg) == 0 ? 0 : -1;
}

void thread_join(thread_handle *t)
{
    pthread_join(t->id, NULL);
}

typedef pthread_mutex_t pool_mutex;
typedef pthread_cond_t pool_cond;

/* Prepares a mutex and the two condition variables of a pool. */
static void sync_init(pool_mutex *m, pool_cond *a, pool_cond *b)
{
    pthread_mutex_init(m, NULL);
    pthread_cond_init(a, NULL);
    pthread_cond_init(b, NULL);
}

/* Releases what sync_init() prepared. */
static void sync_free(pool_mutex *m, pool_cond *a, pool_cond *b)
{
    pthread_cond_destroy(a);
    pthread_cond_destroy(b);
    pthread_mutex_destroy(m);
}

/* Locks m. */
static void mutex_lock(pool_mutex *m)
{
    pthread_mutex_lock(m);
}

/* Unlocks m. */
static void mutex_unlock(pool_mutex *m)
{
    pthread_mutex_unlock(m);
}

/* Unlocks m, sleeps until c is signalled and locks m again. */
static void cond_wait(pool_cond *c, pool_mutex *m)
{
    pthread_cond_wait(c, m);
}

/* Wakes every thread waiting on c. */
static void cond_wake_all(pool_cond *c)
{
    pthread_cond_broadcast(c);
}

path_kind path_type(const char *path)
{
    struct stat st;
    if (stat(path, &st) != 0)
        return PATH_MISSING;
    if (S_ISREG(st.st_mode))
        return PATH_FILE;
    if (S_ISDIR(st.st_mode))
        return PATH_DIR;
    return PATH_OTHER;
}

uint64_t path_size(const char *path)
{
    struct stat st;
    return stat(path, &st) == 0 && st.st_size > 0 ? (uint64_t)st.st_size : 0;
}

int is_link(const char *path)
{
    struct stat st;
    return lstat(path, &st) == 0 && S_ISLNK(st.st_mode);
}

int list_dir(const char *path, char ***names, size_t *count)
{
    *names = NULL;
    *count = 0;
    DIR *dir = opendir(path);
    if (dir == NULL)
        return -1;

    size_t cap = 0;
    int rc = 0;
    for (;;) {
        errno = 0;
        const struct dirent *entry = readdir(dir);
        if (entry == NULL)
            break;
        const char *name = entry->d_name;
        if (strcmp(name, ".") == 0 || strcmp(name, "..") == 0)
            continue;
        if (push_name(names, count, &cap, name) != 0) {
            rc = -1;
            break;
        }
    }
    int saved_errno = errno;
    closedir(dir);

    if (rc != 0 || saved_errno != 0) {
        free_names(*names, *count);
        *names = NULL;
        *count = 0;
        errno = saved_errno ? saved_errno : ENOMEM;
        return -1;
    }
    if (*count > 1)
        qsort(*names, *count, sizeof **names, compare_names);
    return 0;
}

int is_path_sep(char c)
{
    return c == '/';
}

/* Files pass on their bytes as they are here, so there is nothing to do for f. */
static void make_binary(FILE *f)
{
    (void)f;
}

/* Returns 1 when path names a device or anything else that is no file and no folder, otherwise 0. */
static int is_device(const char *path)
{
    return path_type(path) == PATH_OTHER;
}

/* Waits until what was written to f is on the disk. Returns 0 or -1. */
static int reach_disk(FILE *f)
{
    return fflush(f) == 0 && fsync(fileno(f)) == 0 ? 0 : -1;
}

/* Puts the file from in the place of to. Returns 0, or -1 with errno set. */
static int move_over(const char *from, const char *to)
{
    return rename(from, to);
}

/* Fills len bytes at out with random bytes of the system. Returns 0 or -1. */
static int system_random(unsigned char *out, size_t len)
{
    FILE *f = fopen("/dev/urandom", "rb");
    size_t n = f != NULL ? fread(out, 1, len, f) : 0;
    if (f != NULL)
        fclose(f);
    return n == len ? 0 : -1;
}

static pthread_mutex_t big_work = PTHREAD_MUTEX_INITIALIZER;

void big_work_begin(void)
{
    pthread_mutex_lock(&big_work);
}

void big_work_end(void)
{
    pthread_mutex_unlock(&big_work);
}

#endif

/* Writes len bytes of data to path, with is_new to a file that must not exist yet, up to the disk. Returns 0, or -1 with errno. */
static int write_whole(const char *path, const void *data, size_t len, int is_new)
{
    FILE *f = fopen(path, is_new ? "wbx" : "wb");
    if (f == NULL)
        return -1;
    errno = 0;
    int rc = fwrite(data, 1, len, f) == len && (!is_new || reach_disk(f) == 0) ? 0 : -1;
    int problem = errno;
    if (fclose(f) != 0 && rc == 0) {
        problem = errno;
        rc = -1;
    }
    errno = problem;
    return rc;
}

int replace_file(const char *path, const void *data, size_t len)
{
    if (is_link(path) || is_device(path))
        return write_whole(path, data, len, 0);
    uint64_t number;
    size_t path_len = strlen(path), folder_len = path_len;
    while (folder_len > 0 && !is_path_sep(path[folder_len - 1]))
        folder_len--;
    size_t room = path_len + sizeof ".0123456789abcdef.part";
    char *part = malloc(room);
    if (part == NULL) {
        errno = ENOMEM;
        return -1;
    }
    random_bytes(&number, sizeof number);
    snprintf(part, room, "%s.%016" PRIx64 ".part", path, number);
    int rc = write_whole(part, data, len, 1);
    if (rc != 0 && (errno == ENOENT || errno == ENAMETOOLONG)) {
        snprintf(part, room, "%.*s%08" PRIx64, (int)folder_len, path, number >> 32);
        rc = write_whole(part, data, len, 1);
    }
    int is_ours = rc == 0 || errno != EEXIST;
    if (rc == 0)
        rc = move_over(part, path);
    if (rc != 0 && is_ours) {
        int problem = errno;
        remove(part);
        errno = problem;
    }
    free(part);
    return rc;
}

void random_bytes(void *out, size_t len)
{
    unsigned char *bytes = out;
    if (system_random(bytes, len) == 0)
        return;
    uint64_t x = (uint64_t)(now_seconds() * 1e9) ^ (uint64_t)(uintptr_t)&x;
    for (size_t i = 0; i < len; i++) {
        x = (x ^ x >> 29) * UINT64_C(0x9e3779b97f4a7c15) + 1;
        bytes[i] = (unsigned char)(x >> 56);
    }
}

void stdout_binary(void)
{
    make_binary(stdout);
}

/* One pool thread: its handle, its index and the pool it serves. */
typedef struct {
    thread_handle thread;
    thread_pool *pool;
    size_t index;
} pool_thread;

/* Worker threads plus the current job and the counters that hand it out. */
struct thread_pool {
    pool_mutex lock;
    pool_cond wake;
    pool_cond idle;
    pool_thread *threads;
    size_t count;
    size_t started;
    unsigned long generation;
    size_t busy;
    int stop;
    void (*fn)(void *, size_t);
    void *arg;
};

/*
 * Body of every pool thread: sleeps until a new job generation is posted,
 * runs the job once with its own index, reports that it is done, and repeats
 * until the pool stops.
 */
static void *pool_main(void *param)
{
    pool_thread *t = param;
    thread_pool *p = t->pool;
    unsigned long seen = 0;
    mutex_lock(&p->lock);
    for (;;) {
        while (!p->stop && p->generation == seen)
            cond_wait(&p->wake, &p->lock);
        if (p->stop)
            break;
        seen = p->generation;
        void (*fn)(void *, size_t) = p->fn;
        void *arg = p->arg;
        mutex_unlock(&p->lock);
        fn(arg, t->index);
        mutex_lock(&p->lock);
        if (--p->busy == 0)
            cond_wake_all(&p->idle);
    }
    mutex_unlock(&p->lock);
    return NULL;
}

thread_pool *pool_create(size_t nthreads)
{
    if (nthreads == 0)
        return NULL;
    thread_pool *p = calloc(1, sizeof *p);
    if (p == NULL)
        return NULL;
    p->threads = calloc(nthreads, sizeof *p->threads);
    if (p->threads == NULL) {
        free(p);
        return NULL;
    }
    sync_init(&p->lock, &p->wake, &p->idle);
    p->count = nthreads;
    for (; p->started < nthreads; p->started++) {
        pool_thread *t = &p->threads[p->started];
        t->pool = p;
        t->index = p->started;
        if (thread_start(&t->thread, pool_main, t) != 0) {
            pool_free(p);
            return NULL;
        }
    }
    return p;
}

void pool_run(thread_pool *pool, void (*fn)(void *arg, size_t worker), void *arg)
{
    mutex_lock(&pool->lock);
    pool->fn = fn;
    pool->arg = arg;
    pool->busy = pool->count;
    pool->generation++;
    cond_wake_all(&pool->wake);
    while (pool->busy > 0)
        cond_wait(&pool->idle, &pool->lock);
    mutex_unlock(&pool->lock);
}

void pool_free(thread_pool *pool)
{
    if (pool == NULL)
        return;
    mutex_lock(&pool->lock);
    pool->stop = 1;
    cond_wake_all(&pool->wake);
    mutex_unlock(&pool->lock);
    for (size_t i = 0; i < pool->started; i++)
        thread_join(&pool->threads[i].thread);
    sync_free(&pool->lock, &pool->wake, &pool->idle);
    free(pool->threads);
    free(pool);
}

/* A line that was read and not taken yet. */
typedef struct queued_line {
    struct queued_line *next;
    char *text;
} queued_line;

/* The file being read, its thread, and the queue between that thread and the one that takes lines. */
struct line_reader {
    FILE *in;
    thread_handle thread;
    pool_mutex lock;
    pool_cond ready;
    pool_cond unused;
    queued_line *first;
    queued_line *last;
    int ended;
    int lost;
};

/*
 * Reads one line from in without its line break into buffer, which holds
 * LONGEST_LINE + 1 bytes. A line that cannot be a path is changed so that it
 * still names no file: a zero byte becomes a line break, and what goes past
 * LONGEST_LINE is left out. Returns 1, or 0 at the end of the file.
 */
static int read_line(FILE *in, char *buffer)
{
    size_t len = 0;
    int c = getc(in);
    if (c == EOF)
        return 0;
    for (; c != EOF && c != '\n'; c = getc(in))
        if (len < LONGEST_LINE)
            buffer[len++] = (char)(c == '\0' ? '\n' : c);
    while (len > 0 && buffer[len - 1] == '\r')
        len--;
    buffer[len] = '\0';
    return 1;
}

/*
 * Body of a line reader's thread: puts every line that is not empty in the
 * queue until the file ends, or until memory runs out and a line is lost.
 */
static void *read_lines(void *param)
{
    line_reader *r = param;
    char *buffer = malloc(LONGEST_LINE + 1);
    int lost = buffer == NULL;
    while (!lost && read_line(r->in, buffer)) {
        if (buffer[0] == '\0')
            continue;
        size_t size = strlen(buffer) + 1;
        char *text = malloc(size);
        queued_line *line = malloc(sizeof *line);
        if (text == NULL || line == NULL) {
            free(text);
            free(line);
            lost = 1;
            continue;
        }
        memcpy(text, buffer, size);
        *line = (queued_line){NULL, text};
        mutex_lock(&r->lock);
        if (r->last != NULL)
            r->last->next = line;
        else
            r->first = line;
        r->last = line;
        cond_wake_all(&r->ready);
        mutex_unlock(&r->lock);
    }
    free(buffer);
    mutex_lock(&r->lock);
    r->lost = lost;
    r->ended = 1;
    cond_wake_all(&r->ready);
    mutex_unlock(&r->lock);
    return NULL;
}

line_reader *line_reader_start(FILE *in)
{
    line_reader *r = calloc(1, sizeof *r);
    if (r == NULL)
        return NULL;
    r->in = in;
    make_binary(in);
    sync_init(&r->lock, &r->ready, &r->unused);
    if (thread_start(&r->thread, read_lines, r) != 0) {
        sync_free(&r->lock, &r->ready, &r->unused);
        free(r);
        return NULL;
    }
    return r;
}

size_t line_reader_take(line_reader *reader, char **lines, size_t max)
{
    size_t n = 0;
    mutex_lock(&reader->lock);
    while (reader->first == NULL && !reader->ended)
        cond_wait(&reader->ready, &reader->lock);
    while (n < max && reader->first != NULL) {
        queued_line *line = reader->first;
        reader->first = line->next;
        if (reader->first == NULL)
            reader->last = NULL;
        lines[n++] = line->text;
        free(line);
    }
    mutex_unlock(&reader->lock);
    return n;
}

int line_reader_free(line_reader *reader)
{
    if (reader == NULL)
        return 0;
    thread_join(&reader->thread);
    int rc = reader->lost ? -1 : 0;
    while (reader->first != NULL) {
        queued_line *line = reader->first;
        reader->first = line->next;
        free(line->text);
        free(line);
    }
    sync_free(&reader->lock, &reader->ready, &reader->unused);
    free(reader);
    return rc;
}
