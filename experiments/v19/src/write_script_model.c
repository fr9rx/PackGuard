#define WRITE_MODEL_PARTS_ONLY
#include "../../v17/src/write_model.c"

/* Writes the model as the C source file src/script_model_data.c. Returns 0 or -1. */
static int write_script_source(const char *path, const byte_list *table, size_t distinct, size_t symbols, int order,
                               size_t window, const char *threshold)
{
    FILE *f = fopen(path, "wb");
    if (f == NULL)
        return -1;
    fprintf(f, "#include \"count_model.h\"\n\nstatic const uint64_t table[] = {");
    for (size_t i = 0; i < table->len; i += 8) {
        uint64_t x = 0;
        for (size_t k = 0; k < 8 && i + k < table->len; k++)
            x |= (uint64_t)table->data[i + k] << (8 * k);
        fprintf(f, "%s0x%" PRIx64 ",", i % 48 == 0 ? "\n    " : " ", x);
    }
    fprintf(f, "\n};\n\nconst count_model_data script_count_model = {\n    .word_count = %zu,\n    .table = table,\n"
               "    .table_bytes = %zu,\n    .runs = %zu,\n    .order = %d,\n    .window = %zu,\n    .threshold = %s,\n};\n",
            symbols, table->len, distinct, order, window, threshold);
    return fclose(f) == 0 ? 0 : -1;
}

/*
 * write_script_model <corpus-prefix> <roles> <order> <window> <threshold>
 * <out.c>: counts the packages with role m and b as count_score does and
 * writes the counts as C source.
 */
int main(int argc, char **argv)
{
    if (argc != 7)
        return 2;
    corpus c = {.windows = {16, 64, 256}};
    int order = atoi(argv[3]);
    longest_run = (size_t)order + 1;
    if (order < 1 || order > MODEL_MAX_ORDER || load(&c, argv[1], argv[2]) != 0 || c.alphabet > 254)
        return 1;
    side sides[2] = {{.c = &c, .role = 'm'}, {.c = &c, .role = 'b'}};
    run_list runs[2];
    for (int i = 0; i < 2; i++) {
        sides[i].use = calloc(c.file_count + 1, 1);
        sides[i].package_total = calloc(c.package_count + 1, sizeof(size_t));
        if (sides[i].use == NULL || sides[i].package_total == NULL)
            return 1;
    }
    if (choose_files(&c, &sides[0], &sides[1]) != 0)
        return 1;
    balance(&sides[0], &sides[1]);
    for (int i = 0; i < 2; i++) {
        noted = (run_list){0};
        count_side(&sides[i]);
        runs[i] = noted;
        if (sides[i].failed)
            return 1;
        qsort(runs[i].runs, runs[i].count, sizeof *runs[i].runs, by_value);
        printf("%c counted %" PRIu64 " symbols, at most %zu per package\n", sides[i].role, sides[i].model.symbols,
               sides[i].cap);
    }
    byte_list table = {0};
    size_t distinct = 0;
    if (pack(&runs[0], &runs[1], &table, &distinct) != 0
        || write_script_source(argv[6], &table, distinct, c.alphabet, order, strtoull(argv[4], NULL, 10), argv[5]) != 0)
        return 1;
    printf("%zu distinct runs, %zu bytes packed\n", distinct, table.len);
    return 0;
}
