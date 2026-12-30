#include "clean.h"

#include "clean_pass.h"
#include "jslex.h"
#include "platform.h"

#include <stdlib.h>
#include <string.h>

#define TOOL_SIGNS 5u
#define CODE_MIN_BYTES 16u
#define SEARCH_STEPS 20000000u

typedef enum {
    PASS_CHANGED,
    PASS_UNCHANGED,
    PASS_LIMIT,
    PASS_SYNTAX,
    PASS_MEMORY
} pass_result;

/* Returns 1 when the len bytes at s hold word, otherwise 0. */
static int has_word(const unsigned char *s, size_t len, const char *word)
{
    size_t n = strlen(word);
    for (size_t i = 0; i + n <= len; i++) {
        const unsigned char *at = memchr(s + i, word[0], len - n - i + 1);
        if (at == NULL)
            return 0;
        i = (size_t)(at - s);
        if (memcmp(at, word, n) == 0)
            return 1;
    }
    return 0;
}

/*
 * Returns 1 when the text of a file that does not parse still shows the
 * tool's loop that turns a string table: push of a shift, near a parseInt.
 */
static int shows_rotation(const unsigned char *data, size_t len)
{
    if (!has_word(data, len, "parseInt"))
        return 0;
    for (size_t i = 0; i + 4 <= len; i++) {
        const unsigned char *at = memchr(data + i, 'p', len - 4 - i + 1);
        if (at == NULL)
            return 0;
        i = (size_t)(at - data);
        size_t near = len - i < 64 ? len - i : 64;
        if (memcmp(at, "push", 4) == 0 && has_word(at, near, "shift"))
            return 1;
    }
    return 0;
}

/* Releases everything a pass holds but the tree. */
static void close_pass(clean_pass *c)
{
    for (uint32_t d = 1; d < c->decoder_count; d++)
        free(c->decoders[d].decoded);
    for (uint32_t t = 1; t < c->table_count; t++)
        free(c->tables[t].used);
    js_names_free(&c->names);
    const_pool_free(&c->pool);
    free(c->value);
    free(c->link);
    free(c->state);
    free(c->action);
    free(c->op);
    free(c->info);
    free(c->first_call);
    free(c->objects);
    free(c->entries);
    free(c->buckets);
    free(c->tables);
    free(c->decoders);
    free(c->groups);
}

/* Returns 1 when identifier n assigns to a built-in function whose results are worked out here, otherwise 0. */
static int replaces_helper(const clean_pass *c, uint32_t n)
{
    static const char *const helpers[] = {"parseInt", "String", "eval", "Function", "Boolean", "decodeURIComponent"};
    if (c->names.use[n] != USE_WRITE || c->names.binding[n] != 0)
        return 0;
    for (size_t i = 0; i < sizeof helpers / sizeof helpers[0]; i++)
        if (js_name_is(&c->names, n, helpers[i]))
            return 1;
    return 0;
}

/*
 * Marks every node that has a function or class in it, and looks for signs
 * of the tool: names such as _0x1a2b, or the parseInt() calls of a checksum.
 * In a file that replaces a built-in function no name is certain.
 */
static void look_over(clean_pass *c)
{
    uint32_t hex = 0;
    uint32_t parses = 0;
    for (uint32_t i = 0; i <= c->names.rank[c->names.root]; i++) {
        uint32_t n = c->names.order[i];
        const js_node *node = &c->nodes[n];
        if (node->type == JS_FUNCTION_DECLARATION || node->type == JS_FUNCTION_EXPRESSION
            || node->type == JS_ARROW_FUNCTION_EXPRESSION || node->type == JS_CLASS_DECLARATION
            || node->type == JS_CLASS_EXPRESSION)
            c->state[n] |= NODE_FUNCTION;
        if (c->state[n] & NODE_FUNCTION)
            c->state[c->names.parent[n]] |= NODE_FUNCTION;
        c->names.has_with |= node->type == JS_IDENTIFIER && replaces_helper(c, n);
        hex += node->type == JS_IDENTIFIER && node->end - node->start > 4 && memcmp(c->src + node->start, "_0x", 3) == 0;
        parses += (uint32_t)clean_is_global(c, n, "parseInt");
    }
    c->shows_tool = hex >= TOOL_SIGNS || parses >= TOOL_SIGNS;
}

/* Returns count elements of size bytes, all zero, noting in *failed when memory runs out. */
static void *zeroed(size_t count, size_t size, int *failed)
{
    void *p = calloc(count ? count : 1, size);
    *failed |= p == NULL;
    return p;
}

/*
 * Prepares a pass over len bytes of data with their tree. Index 0 of every
 * array stands for "none". Returns 0 on success, -1 if memory runs out; the
 * pass is to be released with close_pass() either way.
 */
static int open_pass(clean_pass *c, const unsigned char *data, size_t len, const js_tree *tree, clean_stats *stats)
{
    *c = (clean_pass){.src = data, .len = len, .nodes = tree->nodes, .stats = stats};
    if (js_names_find(data, tree, &c->names) != 0 || const_pool_init(&c->pool, len * 6 + ((size_t)1 << 20)) != 0)
        return -1;
    size_t nodes = tree->count;
    int failed = 0;
    c->value = zeroed(nodes, sizeof *c->value, &failed);
    c->link = zeroed(nodes, sizeof *c->link, &failed);
    c->state = zeroed(nodes, sizeof *c->state, &failed);
    c->action = zeroed(nodes, sizeof *c->action, &failed);
    c->op = zeroed(nodes, sizeof *c->op, &failed);
    c->info = zeroed(c->names.binding_count, sizeof *c->info, &failed);
    c->first_call = zeroed(c->names.scope_count, sizeof *c->first_call, &failed);
    c->objects = zeroed(1, sizeof *c->objects, &failed);
    c->entries = zeroed(1, sizeof *c->entries, &failed);
    c->tables = zeroed(1, sizeof *c->tables, &failed);
    c->decoders = zeroed(1, sizeof *c->decoders, &failed);
    c->groups = zeroed(1, sizeof *c->groups, &failed);
    c->object_count = c->object_cap = 1;
    c->entry_count = c->entry_cap = 1;
    c->table_count = c->table_cap = 1;
    c->decoder_count = c->decoder_cap = 1;
    c->group_count = c->group_cap = 1;
    c->work = SEARCH_STEPS + (uint64_t)nodes * 32;
    if (failed)
        return -1;
    look_over(c);
    return 0;
}

/*
 * Returns 1 when turn n of an array looks like the tool's: in a loop that
 * goes on until a checksum of parseInt() fits, or in one that counts down in
 * a file with other signs of the tool. Otherwise returns 0, also for a loop
 * far larger than the tool's.
 */
static int is_rotation(clean_pass *c, uint32_t n)
{
    const js_names *names = &c->names;
    uint32_t loop = names->parent[n];
    while (loop != 0 && c->nodes[loop].type != JS_WHILE_STATEMENT && c->nodes[loop].type != JS_FOR_STATEMENT
           && c->nodes[loop].type != JS_DO_WHILE_STATEMENT)
        loop = names->parent[loop];
    if (loop == 0)
        return 0;
    uint32_t first = c->nodes[loop].first;
    const js_node *test = &c->nodes[c->nodes[loop].type == JS_FOR_STATEMENT ? c->nodes[first].next : first];
    if (test->type == JS_UPDATE_EXPRESSION && test->op == P_DECREMENT)
        return c->shows_tool;
    if (names->rank[loop] - names->low[loop] > MAX_ROTATION_NODES)
        return 0;
    for (uint32_t i = names->low[loop]; i < names->rank[loop] && clean_spend(c, 1); i++) {
        uint32_t m = names->order[i];
        if (c->nodes[m].type == JS_CALL_EXPRESSION && clean_is_global(c, c->nodes[m].first, "parseInt"))
            return 1;
    }
    return 0;
}

/*
 * Notes in the statistics whether the file still has a rotated table that
 * could not be read, and why: the reason of the table that got furthest.
 */
static void judge_tables(clean_pass *c)
{
    clean_reason reason = CLEAN_NO_DECODER;
    for (uint32_t t = 1; t < c->table_count; t++)
        if (!c->tables[t].solved && c->tables[t].reason > reason)
            reason = c->tables[t].reason;
    c->stats->unsolved = 0;
    c->stats->reason = CLEAN_FINE;
    for (uint32_t i = 0; i < c->turn_count && !c->stats->unsolved; i++) {
        int solved = 0;
        for (uint32_t t = 1; t < c->table_count; t++)
            solved |= c->tables[t].solved && c->tables[t].rotation != 0
                      && js_is_inside(&c->names, c->turns[i], c->tables[t].rotation);
        if (!solved && is_rotation(c, c->turns[i])) {
            c->stats->unsolved = 1;
            c->stats->reason = reason;
        }
    }
}

/*
 * Cleans len bytes of data once and stores the result in *out when it
 * changed. *tool carries over from pass to pass that the tool was
 * recognised.
 */
static pass_result run_pass(const unsigned char *data, size_t len, size_t limit, int *tool, clean_stats *stats,
                            out_buffer *out)
{
    js_tree tree;
    clean_pass c;
    if (js_parse(data, len, &tree) != 0)
        return PASS_MEMORY;
    pass_result result = PASS_MEMORY;
    if (open_pass(&c, data, len, &tree, stats) == 0) {
        c.tool = *tool;
        if (c.names.has_error) {
            result = PASS_SYNTAX;
            stats->is_partial = tree.is_too_deep;
        } else {
            clean_evaluate(&c);
            uint32_t solved = c.limit || c.failed ? 0 : clean_find_tables(&c);
            judge_tables(&c);
            if (solved > 0 && !c.limit && !c.failed) {
                c.tool = 1;
                stats->tables += solved;
                clean_start_again(&c);
                clean_evaluate(&c);
            }
            if (!c.limit && !c.failed)
                clean_mark_drops(&c);
            stats->calls_left = 0;
            int changed = !c.limit && !c.failed && clean_write(&c, out, limit);
            *tool = c.tool;
            result = c.failed ? PASS_MEMORY : c.limit ? PASS_LIMIT : changed ? PASS_CHANGED : PASS_UNCHANGED;
        }
    }
    close_pass(&c);
    js_tree_free(&tree);
    return result;
}

/* Returns 1 when len bytes of data parse without an error, otherwise 0. */
static int parses(const unsigned char *data, size_t len)
{
    js_tree tree;
    if (js_parse(data, len, &tree) != 0)
        return 0;
    int fine = 1;
    for (uint32_t n = 1; n < tree.count && fine; n++)
        fine = tree.nodes[n].type != JS_ERROR;
    js_tree_free(&tree);
    return fine;
}

/* Returns 1 when data holds nothing but white space, otherwise 0. */
static int is_blank(const unsigned char *data, size_t len)
{
    while (len > 0 && (data[len - 1] == ' ' || (data[len - 1] >= 9 && data[len - 1] <= 13)))
        len--;
    return len == 0;
}

/* Returns a malloc'd copy of len bytes of data, or NULL if memory runs out. */
static unsigned char *copy_bytes(const unsigned char *data, size_t len, size_t *out_len)
{
    unsigned char *copy = malloc(len ? len : 1);
    if (copy != NULL && len > 0)
        memcpy(copy, data, len);
    *out_len = len;
    return copy;
}

/* Does what clean_js() promises, without waiting for other large files. */
static unsigned char *clean_text(const unsigned char *data, size_t len, clean_stats *stats, size_t *out_len)
{
    size_t limit = len * 4 + ((size_t)64 << 10);
    unsigned char *text = NULL;
    size_t text_len = len;
    int tool = 0;
    pass_result result = PASS_CHANGED;
    pass_result first = PASS_CHANGED;
    *stats = (clean_stats){0};
    if (len > CLEAN_MAX_BYTES)
        result = PASS_LIMIT;
    while (result == PASS_CHANGED && stats->passes < CLEAN_MAX_PASSES) {
        out_buffer out = {0};
        result = run_pass(text != NULL ? text : data, text_len, limit, &tool, stats, &out);
        if (stats->passes++ == 0)
            first = result;
        if (result == PASS_CHANGED) {
            free(text);
            text = take_bytes(&out, &text_len);
            if (text == NULL)
                result = PASS_MEMORY;
        } else {
            free(out.data);
        }
    }
    if (result == PASS_CHANGED && !parses(text, text_len))
        result = PASS_SYNTAX;
    int gave_up = result != PASS_CHANGED && result != PASS_UNCHANGED;
    if (result == PASS_MEMORY) {
        free(text);
        return NULL;
    }
    if (gave_up || text == NULL || is_blank(text, text_len)) {
        free(text);
        text = copy_bytes(data, len, &text_len);
    } else {
        stats->changed = text_len != len || memcmp(text, data, len) != 0;
    }
    if (gave_up) {
        int is_input = result == PASS_SYNTAX && stats->passes == 1 && first == PASS_SYNTAX;
        int is_too_deep = stats->is_partial;
        size_t passes = stats->passes;
        *stats = (clean_stats){.passes = passes, .reason = is_input ? CLEAN_SYNTAX : result == PASS_SYNTAX
                                                                                      ? CLEAN_BAD_RESULT : CLEAN_LIMIT};
        stats->unsolved = !is_input || shows_rotation(data, len);
        stats->is_partial = !is_input || is_too_deep;
    }
    stats->solved = tool && !stats->unsolved;
    *out_len = text_len;
    return text;
}

unsigned char *clean_js(const unsigned char *data, size_t len, clean_stats *stats, size_t *out_len)
{
    if (len > BIG_WORK_BYTES)
        big_work_begin();
    unsigned char *text = clean_text(data, len, stats, out_len);
    if (len > BIG_WORK_BYTES)
        big_work_end();
    return text;
}

const char *clean_reason_text(clean_reason reason)
{
    static const char *const texts[CLEAN_REASON_COUNT] = {
        "nothing left", "the file does not parse", "no decoder was recognised", "the checksum was not understood",
        "the checksum never fits", "the table is used by other code", "its code does something else too",
        "a limit was hit", "the result did not parse",
    };
    return (unsigned)reason < CLEAN_REASON_COUNT ? texts[reason] : "";
}

/*
 * Returns the argument of call or new expression n that is run as code: the
 * first one of eval, _compile, vm's functions and vm.Script, the last one of
 * Function. Returns 0 for any other call.
 */
static uint32_t code_argument(clean_pass *c, uint32_t n)
{
    static const char *const methods[] = {"_compile", "runInThisContext", "runInNewContext", "runInContext"};
    const js_node *node = &c->nodes[n];
    uint32_t callee = node->first;
    uint32_t called = c->nodes[callee].type == JS_SEQUENCE_EXPRESSION ? c->nodes[callee].last : callee;
    uint32_t first = c->nodes[callee].next;
    char key[KEY_BYTES];
    if ((node->type != JS_CALL_EXPRESSION && node->type != JS_NEW_EXPRESSION) || first == 0)
        return 0;
    if (clean_is_global(c, called, "Function"))
        return node->last;
    if (node->type == JS_CALL_EXPRESSION && clean_is_global(c, called, "eval"))
        return first;
    if (node->type == JS_NEW_EXPRESSION && js_name_is(&c->names, called, "Script"))
        return first;
    if (c->nodes[called].type != JS_MEMBER_EXPRESSION || !clean_key(c, called, key))
        return 0;
    if (node->type == JS_NEW_EXPRESSION)
        return strcmp(key, "Script") == 0 ? first : 0;
    for (size_t i = 0; i < sizeof methods / sizeof methods[0]; i++)
        if (strcmp(key, methods[i]) == 0)
            return first;
    uint32_t object = c->nodes[called].first;
    return strcmp(key, "eval") == 0 && c->nodes[object].type == JS_IDENTIFIER && c->names.binding[object] == 0 ? first : 0;
}

/*
 * Adds every constant string of len bytes of JavaScript that is run as code
 * to list and takes its size from *room, or leaves it out when it is larger.
 */
static void add_code_strings(const unsigned char *data, size_t len, size_t *room, payload_list *list)
{
    static const char *const words[] = {"eval", "Function", "_compile", "runIn", "Script"};
    js_tree tree;
    clean_pass c;
    clean_stats stats = {0};
    int found = 0;
    for (size_t i = 0; i < sizeof words / sizeof words[0]; i++)
        found |= has_word(data, len, words[i]);
    list->is_partial |= found && len > CLEAN_MAX_BYTES;
    if (!found || len > CLEAN_MAX_BYTES || js_parse(data, len, &tree) != 0)
        return;
    if (open_pass(&c, data, len, &tree, &stats) == 0) {
        c.guessing = 1;
        clean_evaluate(&c);
        for (uint32_t n = 1; n < c.names.node_count && !payloads_full(list); n++) {
            uint32_t code = c.state[n] & NODE_SEEN ? code_argument(&c, n) : 0;
            uint32_t v = code != 0 ? clean_value(&c, code) : 0;
            size_t text_len;
            out_buffer text = {0};
            if (v == 0 || !const_is_text(&c.pool, v))
                continue;
            if (c.pool.items[v].length > *room) {
                list->is_partial = 1;
                continue;
            }
            const_write_utf8(&c.pool, v, &text);
            unsigned char *bytes = take_bytes(&text, &text_len);
            if (bytes != NULL && text_len >= CODE_MIN_BYTES && text_len <= *room) {
                *room -= text_len;
                add_payload(list, bytes, text_len);
            } else {
                list->is_partial |= bytes != NULL && text_len > *room;
                free(bytes);
            }
        }
        list->is_partial |= c.limit;
    }
    close_pass(&c);
    js_tree_free(&tree);
}

/*
 * Adds to list the payloads of len bytes of cleaned JavaScript at the given
 * depth, cleans each and then searches it in turn. *room is how many bytes
 * of constant strings may still be added.
 */
static void collect_clean(const unsigned char *data, size_t len, int depth, size_t *room, payload_list *list)
{
    if (depth >= PAYLOAD_MAX_DEPTH || payloads_full(list))
        return;
    size_t first = list->count;
    find_direct_payloads(data, len, list);
    if (len > BIG_WORK_BYTES)
        big_work_begin();
    add_code_strings(data, len, room, list);
    if (len > BIG_WORK_BYTES)
        big_work_end();
    size_t last = list->count;
    for (size_t p = first; p < last; p++) {
        clean_stats stats;
        size_t clean_len;
        unsigned char *clean = clean_js(list->data[p], list->len[p], &stats, &clean_len);
        if (clean != NULL) {
            free(list->data[p]);
            list->data[p] = clean;
            list->len[p] = clean_len;
            list->is_partial |= stats.is_partial;
        }
        collect_clean(list->data[p], list->len[p], depth + 1, room, list);
    }
}

void find_clean_payloads(const unsigned char *data, size_t len, payload_list *out)
{
    size_t room = len * 4 + ((size_t)64 << 10);
    *out = (payload_list){0};
    if (data != NULL && len > 0)
        collect_clean(data, len, 0, &room, out);
}
