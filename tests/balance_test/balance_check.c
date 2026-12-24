#define main count_score_main
#include "../../experiments/v15/src/count_score.c"
#undef main

#define EACH 40u
#define LONGEST 1500u

static int failures;

/* Prints one PASS or FAIL line and counts a failure. */
static void check(const char *name, int ok)
{
    printf("%s %s\n", ok ? "PASS" : "FAIL", name);
    if (!ok)
        failures++;
}

/* Returns how many symbols count_side() takes from the files of side s, or SIZE_MAX when it fails. */
static size_t counted(side *s)
{
    count_side(s);
    size_t n = s->failed ? SIZE_MAX : (size_t)s->model.symbols;
    model_free(&s->model);
    return n;
}

/*
 * Checks balance(), choose_files() and count_side() on 40 malware packages of
 * 20 to 1,500 symbols and 40 benign ones of 50. The last malware package
 * repeats the file of the first, and the last benign one holds the file of
 * the second malware package.
 */
int main(void)
{
    static uint16_t symbols[2 * EACH * LONGEST];
    static corpus_file files[2 * EACH];
    char roles[2 * EACH + 1];
    corpus c = {.symbols = symbols, .files = files, .file_count = 2 * EACH, .roles = roles,
                .package_count = 2 * EACH, .alphabet = 7};
    for (size_t i = 0; i < 2 * EACH; i++) {
        roles[i] = i < EACH ? 'm' : 'b';
        files[i] = (corpus_file){i, c.symbol_count, i < EACH ? 20 + i * 37 : 50, i + 1};
        for (size_t k = 0; k < files[i].count; k++)
            symbols[c.symbol_count++] = (uint16_t)((i * 5 + k * k) % 7);
    }
    files[EACH - 1].hash = files[0].hash;
    files[2 * EACH - 1].hash = files[1].hash;

    unsigned char use[2][2 * EACH] = {{0}};
    size_t total[2][2 * EACH] = {{0}};
    side m = {.c = &c, .role = 'm', .use = use[0], .package_total = total[0]};
    side b = {.c = &c, .role = 'b', .use = use[1], .package_total = total[1]};
    check("files are chosen", choose_files(&c, &m, &b) == 0);
    check("a repeated file counts once", use[0][0] && !use[0][EACH - 1]);
    check("a file both sides hold counts on neither", !use[0][1] && !use[1][2 * EACH - 1]);

    balance(&m, &b);
    size_t from_m = counted(&m), from_b = counted(&b);
    check("the smaller side is counted whole", from_b == (EACH - 1) * 50);
    check("both sides count the same within a symbol per package", from_m <= from_b && from_m + EACH >= from_b);

    int fair = 1;
    for (size_t i = 0; i < EACH; i++) {
        if (!use[0][i])
            continue;
        unsigned char alone[2 * EACH] = {0};
        alone[i] = 1;
        side one = {.c = &c, .role = 'm', .use = alone, .package_total = total[0], .cap = m.cap};
        size_t due = files[i].count < m.cap ? files[i].count : m.cap, got = counted(&one);
        fair &= got <= due && got + 1 >= due;
    }
    check("every package gives all it has or the cap, short ones too", fair);

    printf("%d failure(s)\n", failures);
    return failures ? 1 : 0;
}
