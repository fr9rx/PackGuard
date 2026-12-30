#include "side_file.h"

#include <stdio.h>
#include <string.h>

/* Prints PASS or FAIL with what was checked. Returns 1 when it failed. */
static int check(int right, const char *part, const char *what)
{
    printf("%s %s: %s\n", right ? "PASS" : "FAIL", part, what);
    return !right;
}

/* Returns 1 when a and b hold the same words, of which there may be none. */
static int same_words(const count_model_data *a, const count_model_data *b)
{
    if (a->word_count != b->word_count || (a->words == NULL) != (b->words == NULL))
        return 0;
    for (size_t i = 0; a->words != NULL && i < a->word_count; i++)
        if (strcmp(a->words[i], b->words[i]) != 0)
            return 0;
    return 1;
}

/*
 * Splits whole, counts of both sides, into a malware side and a harmless side,
 * joins those again and compares: nothing may be lost and nothing added, down
 * to the bytes of the table. Then joins the two sides the wrong way round,
 * which must give another table. Returns how many checks failed.
 */
static int check_part(const count_model_data *whole, const view_options *view, const char *part)
{
    side_file malware = {.side = MALWARE, .view = *view}, harmless = {.side = HARMLESS, .view = *view};
    const light_limits limits = {.checks = {{whole->threshold, whole->growth}, {whole->threshold, whole->growth}}};
    model_file joined = {0}, crossed = {0};
    malware.counts[CODE] = side_counts_of(whole, MALWARE);
    harmless.counts[CODE] = side_counts_of(whole, HARMLESS);
    int failed = check(malware.counts[CODE] != NULL && harmless.counts[CODE] != NULL, part, "the counts are split");
    if (failed == 0) {
        failed += check(malware.counts[CODE]->runs < whole->runs && harmless.counts[CODE]->runs < whole->runs, part,
                        "each side has only its own runs");
        failed += check(side_files_join(&malware, &harmless, &limits, &joined) == 0 && joined.code != NULL, part,
                        "the sides are joined");
        failed += check(side_files_join(&harmless, &malware, &limits, &crossed) == 0 && crossed.code != NULL, part,
                        "the sides are joined the wrong way round");
    }
    if (failed == 0) {
        const count_model_data *got = joined.code;
        failed += check(same_words(whole, got) && got->runs == whole->runs && got->order == whole->order
                            && got->window == whole->window && got->threshold == whole->threshold
                            && got->growth == whole->growth, part, "words, runs and settings are the same");
        failed += check(got->table_bytes == whole->table_bytes && memcmp(got->table, whole->table, whole->table_bytes) == 0,
                        part, "the table is the same byte for byte");
        failed += check(crossed.code->table_bytes != whole->table_bytes
                            || memcmp(crossed.code->table, whole->table, whole->table_bytes) != 0, part,
                        "crossed sides are noticed");
    }
    model_file_free(&joined);
    model_file_free(&crossed);
    free_side_counts(malware.counts[CODE]);
    free_side_counts(harmless.counts[CODE]);
    return failed;
}

/* side_files_join_check [model]: runs check_part() on every count table without rules in the model file that ships. */
int main(int argc, char **argv)
{
    model_file model;
    if (model_file_read(argc > 1 ? argv[1] : "models/packguard.model", &model) != 0)
        return 1;
    int failed = 0;
    if (model.code != NULL)
        failed += check_part(model.code, &model.view, "code");
    if (model.commands != NULL)
        failed += check_part(model.commands, &model.view, "commands");
    if (model.hidden != NULL)
        failed += check_part(model.hidden, &model.view, "code without names");
    failed += check(model.code != NULL && model.commands != NULL && model.hidden != NULL, "the shipped file", "has all three tables");
    model_file_free(&model);
    return failed != 0;
}
