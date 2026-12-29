#define _GNU_SOURCE

#include "../../../src/ast_view.h"
#include "../../../src/normalise.h"

#define ast_js(data, len, decode, out_len) ast_js_ex(data, len, decode, 1, out_len)
#define collapse_repeats(data, len)        collapse_repeats_ex(data, len, 1)
#include "../../v15/src/tokenise.c"
