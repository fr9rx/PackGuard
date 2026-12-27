#ifndef PACKGUARD_JSLOADS_H
#define PACKGUARD_JSLOADS_H

#include <stddef.h>

#define LOADS_MAX_COUNT 4096u

/* One file that code loads: its path as the code gives it, and whether that starts where the program runs, not at the file. */
typedef struct {
    char *path;
    int from_cwd;
} js_load;

/* The files that a piece of JavaScript loads, in order, and whether there were more than are kept. */
typedef struct {
    js_load *items;
    size_t count;
    size_t cap;
    int too_many;
} load_list;

/*
 * Finds the files of its own package that len bytes of JavaScript load by a
 * fixed name: require("./x"), import "./x", import("./x"), ... from "./x",
 * fork("x") and new Worker("x"), also when the name is put together from
 * __dirname and strings, as in require(path.join(__dirname, "lib", "x")), which
 * gives "./lib/x", or given as new URL("x", import.meta.url). Names of other
 * packages and names that only running the code would show are left out. The
 * loads come from the syntax tree of js_parse(), so comments and strings that
 * only look like one give nothing. At most LOADS_MAX_COUNT loads are kept.
 *
 * out must be empty. Returns 0 on success, -1 when memory runs out; free out
 * with free_loads() in both cases.
 */
int find_loads(const unsigned char *code, size_t len, load_list *out);

/* Frees what find_loads() stored in list and leaves it empty. */
void free_loads(load_list *list);

#endif
