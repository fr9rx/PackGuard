#ifndef PACKGUARD_JSLOADS_H
#define PACKGUARD_JSLOADS_H

#include <stddef.h>

#define LOADS_MAX_COUNT  4096u
#define MENTION_MOST     4096u
#define JAVASCRIPT_PROBE ((size_t)8 << 20)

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

/*
 * Is shown what code names in its strings, with the context given to
 * find_mentions(): a possible file name, or with is_command set the text of a
 * command that the code runs. from_file says that paths in it start at the file.
 */
typedef void (*mention_sink)(void *context, const char *text, int is_command, int from_file);

/*
 * Shows sink every word of up to MENTION_MOST bytes in the strings and
 * templates of len bytes of JavaScript, every text of more than one word and
 * every text that is put together in a way find_loads() can follow, as a whole,
 * and the command of every call of exec(), spawn(), execFile() and the like,
 * whose arguments may come in a list. Of what is not a fixed text, "$x" stands
 * in a command. With this a file can be found that code runs in another way than
 * find_loads() knows, such as execSync("node a.dat") or
 * const n = "./a" + ".dat"; require(n).
 *
 * sink is called in the order of the code and must not wait for other large
 * files, see big_work_begin(). Returns 0 on success, -1 when memory runs out.
 */
int find_mentions(const unsigned char *code, size_t len, mention_sink sink, void *context);

/*
 * Returns 1 when len bytes are JavaScript that node could run, 0 when they hold
 * something that cannot be read as such, as other texts nearly always do, and
 * -1 when memory runs out. Code nested too deeply to read counts as JavaScript.
 * Of more than JAVASCRIPT_PROBE bytes only the start is read, and only the first
 * half of that must be without such errors, because the cut makes some.
 */
int is_javascript(const unsigned char *code, size_t len);

#endif
