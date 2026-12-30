#include "message.h"

#include <stdarg.h>
#include <stdio.h>

static _Thread_local char last_text[1024];
static progress_listener progress_to;

void complain(const char *format, ...)
{
    va_list args;
    va_start(args, format);
    vsnprintf(last_text, sizeof last_text, format, args);
    va_end(args);
    fprintf(stderr, "packguard: %s\n", last_text);
}

const char *last_complaint(void)
{
    return last_text;
}

void forget_complaint(void)
{
    last_text[0] = '\0';
}

void listen_to_progress(progress_listener listener)
{
    progress_to = listener;
}

void report_progress(const char *step, size_t done, size_t total)
{
    if (progress_to != NULL)
        progress_to(step, done, total);
}
