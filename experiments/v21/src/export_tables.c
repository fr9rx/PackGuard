#include "../tables/tables.h"
#include "message.h"
#include "model_file.h"

#include <stdio.h>

/*
 * export_tables <model file>: writes the tables that were compiled into the
 * scanner up to v20 as one model file, the first one that ships. js_count_model
 * (names hidden) comes from experiments/v17/src/write_model.c,
 * js_fixed_count_model from experiments/v20/src/write_model.c,
 * js_grammar_model from experiments/v18/src/grammar_score.c,
 * script_count_model from experiments/v19/src/write_script_model.c and
 * js_word_points from experiments/v20/scripts/measure.py.
 */
int main(int argc, char **argv)
{
    if (argc != 2) {
        fprintf(stderr, "usage: export_tables <model file>\n");
        return 2;
    }
    count_model_data code = js_fixed_count_model, commands = script_count_model, hidden = js_count_model;
    count_model_data grammar = js_grammar_model;
    word_points_data points = js_word_points;
    model_file m = {
        .view = {.normalise = 2, .decode = 1, .collapse = 1, .fixed_names = 1},
        .code = &code,
        .commands = &commands,
        .points = &points,
        .hidden = &hidden,
        .grammar = &grammar,
        .about = "{\"view\": \"ast\", \"fixed_names\": 1, \"clean\": \"off\", \"from\": \"the tables of v20\"}",
    };
    return model_file_write(argv[1], &m) == 0 ? 0 : 1;
}
