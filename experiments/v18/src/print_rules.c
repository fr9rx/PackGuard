#include "../../../src/count_model.h"

#include <stdio.h>
#include <stdlib.h>

/* Prints one line per rule of the shipped grammar: its tokens and its text, with a tab between them. */
int main(void)
{
    count_model *m = count_model_open(&js_grammar_model);
    grammar *g = grammar_open(js_grammar_model.rules, js_grammar_model.rule_count, js_grammar_model.word_count);
    if (m == NULL || g == NULL)
        return 1;
    for (size_t k = 0; k < js_grammar_model.rule_count; k++) {
        count_shape shape = {.symbol = (uint16_t)(js_grammar_model.word_count + k)};
        char *text = count_model_shape_text(m, &shape);
        if (text == NULL)
            return 1;
        printf("%zu\t%s\n", grammar_tokens(g, shape.symbol), text);
        free(text);
    }
    grammar_free(g);
    count_model_free(m);
    return 0;
}
