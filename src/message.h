#ifndef PACKGUARD_MESSAGE_H
#define PACKGUARD_MESSAGE_H

#include <stddef.h>

/*
 * Prints "packguard: ", the formatted text and a line break to stderr, and
 * keeps the text (cut at 1 KiB) for last_complaint() on the same thread.
 */
void complain(const char *format, ...);

/* Returns the text of this thread's last complain() since forget_complaint(), or "" when there was none. */
const char *last_complaint(void);

/* Makes last_complaint() return "" until the next complain(). */
void forget_complaint(void);

/* Receives how far a step of loading references is: done of total, with total 0 when it is not known. */
typedef void (*progress_listener)(const char *step, size_t done, size_t total);

/* Sends every later report_progress() to listener; NULL turns them off, which is the default. */
void listen_to_progress(progress_listener listener);

/*
 * Tells the listener, if any, how far step is. Only one thread may call it at
 * a time: the main thread, or one pool thread while the main thread waits.
 */
void report_progress(const char *step, size_t done, size_t total);

#endif
