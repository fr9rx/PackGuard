#include "jobs.h"

#include "message.h"
#include "platform.h"

#include <stdio.h>
#include <string.h>

#define PROGRESS_SECONDS 0.1

static const char *loading_set = "";
static const char *loading_view = "";
static const char *last_step = "";
static double last_time;

/* Ends the line at hand and sends it on. Returns 0 on success, -1 otherwise. */
static int end_line(void)
{
    fputs("}\n", stdout);
    return fflush(stdout) == 0 && !ferror(stdout) ? 0 : -1;
}

/* Starts a line with its event and one text field. */
static void start_line(const char *event, const char *key, const char *value)
{
    printf("{\"event\":\"%s\",\"%s\":", event, key);
    write_json_string(stdout, value);
}

/* progress_listener that writes a loading line at every new step and otherwise ten times a second. */
static void write_progress(const char *step, size_t done, size_t total)
{
    double now = now_seconds();
    if (strcmp(step, last_step) == 0 && now - last_time < PROGRESS_SECONDS)
        return;
    last_step = step;
    last_time = now;
    start_line("loading", "set", loading_set);
    printf(",\"view\":\"%s\",\"step\":\"%s\",\"done\":%zu,\"total\":%zu", loading_view, step, done, total);
    end_line();
}

void job_loading(const char *set, const char *view)
{
    loading_set = set;
    loading_view = view;
    last_step = "";
    listen_to_progress(write_progress);
    report_progress("read", 0, 0);
}

int job_warning(const char *message)
{
    fprintf(stderr, "packguard: warning: %s\n", message);
    start_line("warning", "message", message);
    return end_line();
}

int job_ready(double seconds, size_t threads, size_t malware_packages, size_t benign_packages)
{
    listen_to_progress(NULL);
    printf("{\"event\":\"ready\",\"seconds\":%.2f,\"threads\":%zu,\"malware_packages\":%zu,\"benign_packages\":%zu",
           seconds, threads, malware_packages, benign_packages);
    return end_line();
}

int job_unscanned(const char *path, size_t files)
{
    start_line("unscanned", "path", path);
    printf(",\"files\":%zu", files);
    return end_line();
}

int job_report(const char *path, const package_report *report)
{
    start_line("report", "path", path);
    fputs(",\"report\":", stdout);
    int rc = write_report_line(stdout, report);
    return end_line() == 0 ? rc : -1;
}

int job_failed(const char *path, const char *message)
{
    start_line("failed", "path", path);
    fputs(",\"message\":", stdout);
    write_json_string(stdout, message);
    return end_line();
}

int job_fatal(const char *message)
{
    start_line("fatal", "message", message);
    return end_line();
}
