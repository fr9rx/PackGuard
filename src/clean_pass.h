#ifndef PACKGUARD_CLEAN_PASS_H
#define PACKGUARD_CLEAN_PASS_H

#include "clean.h"
#include "jsconst.h"
#include "jsscope.h"
#include "outbuf.h"

#include <stddef.h>
#include <stdint.h>

#define KEY_BYTES 32u
#define MAX_DEPTH 64u
#define MAX_TURNS 64u
#define MAX_ROTATION_NODES 16384u
#define UNUSED_TEXT 12u

enum {
    NODE_SEEN = 1 << 0,
    NODE_TRIED = 1 << 1,
    NODE_CONST = 1 << 2,
    NODE_TAIL = 1 << 3,
    NODE_STRING = 1 << 4,
    NODE_PURE = 1 << 5,
    NODE_FUNCTION = 1 << 6,
    NODE_DIRTY = 1 << 7
};

typedef enum {
    ACT_KEEP,
    ACT_TEXT,
    ACT_TAIL,
    ACT_OPERATOR,
    ACT_CALL,
    ACT_TRUE,
    ACT_FALSE,
    ACT_DOT,
    ACT_DROP
} node_action;

typedef enum {
    FROM_JOIN,
    FROM_TABLE,
    FROM_LOOKUP,
    FROM_ESCAPE
} text_origin;

typedef enum {
    KNOWN_NOT_YET,
    KNOWN_BUSY,
    KNOWN_YES,
    KNOWN_NO
} known_state;

typedef enum {
    ENTRY_UNKNOWN,
    ENTRY_TEXT,
    ENTRY_NUMBER,
    ENTRY_OPERATOR,
    ENTRY_CALL
} entry_kind;

/* What a call of a function gives: the decoder it ends in, which argument plus add is the index, and which is the key. */
typedef struct {
    double add;
    uint32_t decoder;
    uint32_t key;
    int index_arg;
    int key_arg;
    int text_index;
} call_target;

/* What is known of one binding: its constant, object, what calling it gives, group, if eval texts name it or others share it. */
typedef struct {
    call_target call;
    uint32_t value;
    uint32_t object;
    uint32_t group;
    uint8_t value_state;
    uint8_t object_state;
    uint8_t call_state;
    uint8_t in_eval;
    uint8_t is_shared;
} binding_info;

/* One lookup object: its entries as a range, its group, and if it is the tool's or only holds the offsets of its decoders. */
typedef struct {
    uint32_t first;
    uint32_t count;
    uint32_t group;
    int is_lookup;
} lookup_object;

/* One entry of a lookup object: its key, value node, kind, operator or parameters, the next in its bucket, and if it is used. */
typedef struct {
    char key[KEY_BYTES];
    uint32_t object;
    uint32_t node;
    uint32_t next;
    uint32_t params;
    uint8_t kind;
    uint8_t op;
    uint8_t used;
} lookup_entry;

/* One string table: its binding, texts and which are used, the code that rotates it, how far, what goes with it, and the outcome. */
typedef struct {
    unsigned char *used;
    uint32_t binding;
    uint32_t array;
    uint32_t list;
    uint32_t count;
    uint32_t shift;
    uint32_t declaration;
    uint32_t rotation;
    uint32_t statement;
    uint32_t turned;
    uint32_t group;
    int is_function;
    int solved;
    clean_reason reason;
} string_table;

/* One decoder of a table: its binding, declaration and code, how its calls are read, its encoding, and its decoded entries. */
typedef struct {
    uint32_t binding;
    uint32_t declaration;
    uint32_t function;
    uint32_t table;
    call_target call;
    int is_encoded;
    int is_rc4;
    int lower_first;
    int is_exact;
    uint32_t *decoded;
} table_decoder;

/* What goes together when nothing refers to it any more: the nodes to drop, if something does, and if it is a string table. */
typedef struct {
    uint32_t first_node;
    int kept;
    int is_table;
} drop_group;

/*
 * One pass over one file: the text, its tree and names, the constants, and
 * per node what it always gives (value), a node or index that goes with it
 * (link), the NODE_ flags, what is to be written in its place (action) and
 * an operator or a text_origin (op). work is how many more steps the
 * searches that are not linear by themselves may take. shows_tool is set
 * when the file has names or a checksum like those of javascript-obfuscator,
 * and tool once its output was recognised, now or in an earlier pass.
 * guessing is set while only hidden code is looked for: a wrong guess does
 * no harm then, so what eval texts could change is not considered.
 */
typedef struct {
    const unsigned char *src;
    size_t len;
    const js_node *nodes;
    js_names names;
    const_pool pool;
    uint32_t *value;
    uint32_t *link;
    uint8_t *state;
    uint8_t *action;
    uint8_t *op;
    binding_info *info;
    uint32_t *first_call;
    lookup_object *objects;
    uint32_t object_count;
    uint32_t object_cap;
    lookup_entry *entries;
    uint32_t entry_count;
    uint32_t entry_cap;
    uint32_t *buckets;
    uint32_t bucket_mask;
    string_table *tables;
    uint32_t table_count;
    uint32_t table_cap;
    table_decoder *decoders;
    uint32_t decoder_count;
    uint32_t decoder_cap;
    drop_group *groups;
    uint32_t group_count;
    uint32_t group_cap;
    uint32_t turns[MAX_TURNS];
    uint32_t turn_count;
    uint64_t work;
    unsigned depth;
    int shows_tool;
    int tool;
    int guessing;
    int limit;
    int failed;
    clean_stats *stats;
} clean_pass;

/* Takes amount steps from the work that is left. Returns 1, or 0 with c->limit set when it is used up. */
int clean_spend(clean_pass *c, uint64_t amount);

/* Stores what Number() gives for constant v in *x and returns 1, or returns 0 when that is no number or too much work. */
int clean_number(clean_pass *c, uint32_t v, double *x);

/*
 * Makes room for one more element of size bytes in *data, which holds count
 * of *cap. Returns 0 on success, -1 with c->failed set if memory runs out.
 */
int clean_grow(clean_pass *c, void **data, uint32_t *cap, uint32_t count, size_t size);

/* Returns child number index of node n, or 0. */
uint32_t clean_child(const clean_pass *c, uint32_t n, uint32_t index);

/*
 * Works out every node in post-order, so that value, state and action hold
 * what clean_value() and the writer need. Before that it looks into the
 * constant texts passed to eval() and Function(): every variable named in
 * one counts as changed there, so nothing is assumed about it.
 */
void clean_evaluate(clean_pass *c);

/* Forgets what was worked out about the nodes, so that it can be again, but not the tables or what eval texts name. */
void clean_start_again(clean_pass *c);

/*
 * Returns the constant expression n always gives: a number, a text or a
 * list of either, or 0 when that is not known. A variable counts when it is
 * assigned once, before n can run.
 */
uint32_t clean_value(clean_pass *c, uint32_t n);

/* Makes constant value the result of expression n, written as a string literal when it is a text. */
void clean_set_value(clean_pass *c, uint32_t n, uint32_t value, text_origin origin);

/*
 * Stores the name of the property that member expression or property n uses,
 * when it is known and plain ASCII below KEY_BYTES characters, in key and
 * returns 1, otherwise 0.
 */
int clean_key(clean_pass *c, uint32_t n, char key[KEY_BYTES]);

/* Returns 1 when n calls method name of an object, whose node goes to *object, otherwise 0. */
int clean_is_method_call(clean_pass *c, uint32_t n, const char *name, uint32_t *object);

/* Returns 1 when identifier n means the global variable of this name, otherwise 0. */
int clean_is_global(const clean_pass *c, uint32_t n, const char *name);

/*
 * Returns the node that binding b is initialised with when it is a variable
 * that is declared once with a value and never assigned again, otherwise 0.
 */
uint32_t clean_initial(const clean_pass *c, uint32_t b);

/* Returns 1 when binding b, for which clean_initial() gives a node, surely has its value when node use runs, otherwise 0. */
int clean_reaches(clean_pass *c, uint32_t b, uint32_t use);

/* Returns the argument that parameter b always has because its function is called once, where it stands, otherwise 0. */
uint32_t clean_argument(const clean_pass *c, uint32_t b);

/* Returns the function that binding b names, declared or as the value of a variable, when it is never replaced, otherwise 0. */
uint32_t clean_function(const clean_pass *c, uint32_t b);

/* Returns the expression that function f returns, when its body does nothing else but declare variables, otherwise 0. */
uint32_t clean_returned(clean_pass *c, uint32_t f);

/* Returns 1 when all parameters of function f are plain names, otherwise 0. */
int clean_has_plain_parameters(const clean_pass *c, uint32_t f);

/* Returns 1 when running the code of node n calls and changes nothing, apart from functions it only defines, otherwise 0. */
int clean_is_inert(clean_pass *c, uint32_t n);

/* Returns 1 when constant v is a number or a text of at most 8 characters, which holds nothing worth reading, otherwise 0. */
int clean_is_short(clean_pass *c, uint32_t v);

/*
 * Returns 1 when the code of node n can be dropped without losing anything
 * worth reading: only variables, numbers, short texts and names, and
 * arithmetic, but no function, call or global name. Otherwise returns 0.
 */
int clean_is_plain(clean_pass *c, uint32_t n);

/*
 * Returns 1 when bytes from to to of the source hold no comment and no name
 * or text that is worth reading and not one the tool writes around table t,
 * or with t 0 in its self-defending code. With any_text set, as for lookup
 * objects, texts are not looked at and names may have five letters. This judges the bytes, not the tree, so nothing in them can go
 * unseen. Otherwise returns 0.
 */
int clean_is_tool_text(clean_pass *c, uint32_t from, uint32_t to, uint32_t t, int any_text);

/* Returns 1 when expression n is always true, as !![] is, otherwise 0. */
int clean_is_true(clean_pass *c, uint32_t n);

/*
 * Returns 1 when the code of node n is what the tool writes around string
 * table t, or with t 0 as its self-defending code, named by binding self.
 * It uses its own variables, the table and its decoders and a few harmless
 * functions, and every text and name in it is one that the tool writes.
 * Otherwise returns 0. Only such code may be dropped, or else malware could
 * hide among the tool's own functions.
 */
int clean_is_own_code(clean_pass *c, uint32_t n, uint32_t t, uint32_t self);

/* Returns 1 when expression n is the array of table t, otherwise 0. */
int clean_is_table(const clean_pass *c, uint32_t n, uint32_t t);

/*
 * Returns entry number index of table t, decoded where that needs no key,
 * when it is long enough to be worth reading and no call was replaced by
 * it, otherwise 0.
 */
uint32_t clean_unused_text(clean_pass *c, uint32_t t, uint32_t index);

/* Returns 1 when statement or declaration n stands in a list of statements, from which it can be dropped, otherwise 0. */
int clean_in_list(const clean_pass *c, uint32_t n);

/* Returns the node to drop to get rid of the declaration of binding b: a declarator or a function declaration, or 0. */
uint32_t clean_declaration(const clean_pass *c, uint32_t b);

/* Returns the statement, or part of one, that call n makes up alone but for a sign such as !, or 0 when it is used. */
uint32_t clean_call_statement(const clean_pass *c, uint32_t n);

/* Returns a new group of things that are dropped together, or 0 if memory runs out. */
uint32_t clean_add_group(clean_pass *c);

/* Marks node n to be dropped with group. */
void clean_drop(clean_pass *c, uint32_t n, uint32_t group);

/*
 * Returns the entry that member expression n reads from a lookup object, or
 * 0 when its object is none: one that is declared once, never changed or
 * passed on, and only read with keys that are known and there.
 */
uint32_t clean_find_entry(clean_pass *c, uint32_t n);

/* Works out call n when it calls a function of a lookup object. Returns 1 when it did, otherwise 0. */
int clean_lookup_call(clean_pass *c, uint32_t n);

/* Works out n from its operator and operands, as in L op R. */
void clean_operator(clean_pass *c, uint32_t n, uint8_t op, uint32_t left, uint32_t right);

/* Finds the string tables with their decoders and rotations and solves them. Returns how many could be solved. */
uint32_t clean_find_tables(clean_pass *c);

/* Works out call n when it ends in the decoder of a solved table. Returns 1 when it did, otherwise 0. */
int clean_decode_call(clean_pass *c, uint32_t n);

/* Stores what a call of binding b gives in *out when it ends in a decoder. Returns 1 when it does, otherwise 0. */
int clean_call_target(clean_pass *c, uint32_t b, call_target *out);

/* Returns 1 when call n moves the first element of an array to its end, as in a.push(a.shift()), otherwise 0. */
int clean_is_turn(clean_pass *c, uint32_t n);

/* Marks the tables, decoders, aliases and wrappers, and the tool's self-defending code, as things to drop. */
void clean_mark_drops(clean_pass *c);

/*
 * Writes the file with every action carried out to out, keeping of what is
 * marked to be dropped all that something still refers to. Texts of a
 * dropped string table that nothing used are added at the end as a list.
 * Returns 1 when the text changed, 0 when it did not or a limit was hit.
 */
int clean_write(clean_pass *c, out_buffer *out, size_t limit);

#endif
