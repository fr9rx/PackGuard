#ifndef PACKGUARD_PLATFORM_H
#define PACKGUARD_PLATFORM_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#define BIG_WORK_BYTES ((size_t)1 << 20)

#ifdef _WIN32
/* A worker thread started by thread_start(). */
typedef struct {
    void *handle;
    void *(*fn)(void *);
    void *arg;
} thread_handle;
#else
#include <pthread.h>
/* A worker thread started by thread_start(). */
typedef struct {
    pthread_t id;
} thread_handle;
#endif

/* What a path names on disk. */
typedef enum {
    PATH_MISSING,
    PATH_FILE,
    PATH_DIR,
    PATH_OTHER
} path_kind;

/*
 * Returns the number of logical processors this process may run on,
 * across all processor groups on Windows. Always at least 1.
 */
size_t cpu_count(void);

/* Returns a monotonic clock reading in seconds. */
double now_seconds(void);

/*
 * Starts fn(arg) on a new thread. On Windows t must stay at the same
 * address until thread_join() returns.
 *
 * Returns 0 on success, -1 on failure.
 */
int thread_start(thread_handle *t, void *(*fn)(void *), void *arg);

/* Waits for a thread started by thread_start() to finish and releases it. */
void thread_join(thread_handle *t);

/* Worker threads that are started once and then run one job after another. */
typedef struct thread_pool thread_pool;

/*
 * Starts nthreads (at least 1) worker threads that sleep until pool_run()
 * hands them a job. Release the pool with pool_free().
 *
 * Returns the pool, or NULL if memory runs out or a thread cannot start.
 */
thread_pool *pool_create(size_t nthreads);

/*
 * Runs fn(arg, i) on worker i for every i below the pool's thread count,
 * all at the same time, and returns once every call has finished. Jobs run
 * one at a time: pool_run() must not be called from two threads at once.
 */
void pool_run(thread_pool *pool, void (*fn)(void *arg, size_t worker), void *arg);

/* Wakes and joins every worker of pool and frees it. NULL is ignored. */
void pool_free(thread_pool *pool);

/* A thread that reads lines from a file while others work, and the lines nobody took yet. */
typedef struct line_reader line_reader;

/*
 * Starts reading in line by line on a thread of its own. Nothing else may
 * read in until line_reader_free().
 *
 * Returns the reader, or NULL if memory runs out or the thread cannot start.
 */
line_reader *line_reader_start(FILE *in);

/*
 * Waits until a line has been read or the file has ended, then moves up to
 * max lines that are there into lines, in order and without their line
 * breaks. Empty lines are left out. A line with a zero byte or more than
 * 65,536 bytes comes back changed or cut, never as the path of a file. The
 * caller frees each line.
 *
 * Returns how many lines it stored; 0 means that the file has ended.
 */
size_t line_reader_take(line_reader *reader, char **lines, size_t max);

/*
 * Waits for the file to end, then frees the reader and the lines nobody took.
 * NULL is ignored. Returns 0, or -1 when memory ran out and lines were lost.
 */
int line_reader_free(line_reader *reader);

/* Returns what path names, following symbolic links. */
path_kind path_type(const char *path);

/* Returns how many bytes the file at path has, or 0 when that cannot be found out. */
uint64_t path_size(const char *path);

/* Returns 1 when path itself is a symbolic link, or on Windows a junction, wherever it leads, otherwise 0. */
int is_link(const char *path);

/*
 * Writes len bytes of data to the file at path so that whoever opens it finds
 * the old file or the whole new one, also when the program is stopped or the
 * disk is full: the bytes go to a new file beside it, path with a random number
 * and ".part" behind it, which then takes the place of the old one. When that
 * name is too long for the system it is only a number of 8 digits. Only when the
 * program is stopped in between does that file stay. A link or a device is
 * written in place.
 *
 * Returns 0 on success. On failure returns -1 and sets errno, and a file that
 * was at path is as it was.
 */
int replace_file(const char *path, const void *data, size_t len);

/* Fills len bytes at out with random bytes that nobody outside this program can guess. */
void random_bytes(void *out, size_t len);

/*
 * Waits until no other thread is between big_work_begin() and big_work_end(),
 * so that only one at a time does work that needs a lot of memory: whatever makes
 * a syntax tree of more than BIG_WORK_BYTES of code. The two must not be nested,
 * so clean_js(), find_clean_payloads(), ast_js_ex(), find_loads() and
 * behaviour_add(), which use them, must not be called in between.
 */
void big_work_begin(void);

/* Lets the next thread that waits in big_work_begin() go on. */
void big_work_end(void);

/*
 * Lists the entries of the directory at path, without "." and "..", sorted
 * by strcmp() so the order is the same on every platform. Release the
 * result with free_names().
 *
 * Returns 0 on success. On failure returns -1, sets errno and leaves
 * *names NULL and *count 0.
 */
int list_dir(const char *path, char ***names, size_t *count);

/* Frees a list returned by list_dir(). */
void free_names(char **names, size_t count);

/* Returns 1 if c separates path components on this platform, otherwise 0. */
int is_path_sep(char c);

/*
 * Returns the path of a file called name in the folder that the running
 * program is in, malloc'd, or NULL when that folder cannot be found or memory
 * runs out.
 */
char *path_beside_program(const char *name);

/*
 * Switches stdout to binary mode so reports are byte-identical on every
 * platform (no "\r\n" on Windows). Does nothing elsewhere.
 */
void stdout_binary(void);

#endif
