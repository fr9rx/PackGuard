#ifndef PACKGUARD_JSSCOPE_H
#define PACKGUARD_JSSCOPE_H

#include "jsparse.h"

#include <stddef.h>
#include <stdint.h>

typedef enum {
    USE_NONE,
    USE_READ,
    USE_WRITE,
    USE_EXPORT,
    USE_VAR,
    USE_LET,
    USE_CONST,
    USE_FUNCTION,
    USE_CLASS,
    USE_PARAM,
    USE_CATCH,
    USE_IMPORT
} js_use;

enum {
    NAME_TWICE = 1 << 0,
    NAME_LEAKS = 1 << 1
};

/* One declared name: its text, scope and kind, the node that declares it, its uses, and the name it leaks to, if any. */
typedef struct {
    uint32_t name;
    uint32_t scope;
    uint32_t node;
    uint32_t first_use;
    uint32_t uses;
    uint32_t writes;
    uint32_t next;
    uint32_t outer;
    uint32_t leak;
    uint8_t kind;
    uint8_t flags;
} js_binding;

/* One scope: the one around it, the one a var inside it belongs to, its node and names, and whether it uses arguments. */
typedef struct {
    uint32_t parent;
    uint32_t function;
    uint32_t node;
    uint32_t first;
    int has_arguments;
} js_scope;

/* The names of one tree: arrays with one entry per node, the bindings and scopes (index 0 is none), and with statements. */
typedef struct {
    const unsigned char *src;
    const js_node *nodes;
    uint32_t root;
    uint32_t node_count;
    uint32_t *parent;
    uint32_t *order;
    uint32_t *rank;
    uint32_t *low;
    uint32_t *scope;
    uint32_t *binding;
    uint32_t *next_use;
    uint8_t *use;
    js_binding *bindings;
    uint32_t binding_count;
    uint32_t binding_cap;
    js_scope *scopes;
    uint32_t scope_count;
    uint32_t scope_cap;
    int has_with;
    int has_error;
    int collides;
} js_names;

/*
 * Finds out which declaration every identifier of tree means and stores it
 * in *out. src is the text the tree was parsed from; out borrows both, which
 * must outlive it. The time is linear in the size of the tree, and nothing
 * here recurses.
 *
 * For every node reached from the root:
 *   parent    the node around it, 0 for the root
 *   order     all nodes with every node after its children, order[0] first
 *   rank, low where in order the node stands and where its first descendant
 *             does, so the nodes below n are order[low[n]..rank[n])
 *   scope     the scope the node stands in
 *   use       what an identifier does there (a js_use): USE_NONE when it is
 *             no variable, such as a property name or a label; the kinds
 *             from USE_VAR on declare a name. Patterns, properties, member
 *             expressions and declarators carry the use of what is in them,
 *             so USE_WRITE on a member expression means a property is
 *             assigned
 *   binding   the binding an identifier declares or means, 0 when it means
 *             a global or is no variable
 *   next_use  the next identifier with the same binding, in the list that
 *             starts at first_use and holds reads, writes and exports, not
 *             declarations
 *
 * Every declaration is hoisted to its scope: var and parameters to the
 * function, the others to the block. NAME_TWICE marks a name declared more
 * than once in one scope. A function declared in a block can be seen outside
 * it in sloppy code, so its name is also declared in the function; when it
 * is used there too, NAME_LEAKS is set on the one in the block. A function's
 * scope has has_arguments set when its code uses arguments, through which
 * its parameters can be changed. The default values of parameters do not see
 * the variables of the body, and what a switch looks at does not see those
 * declared in it. has_with is set when a name may mean something else than
 * it seems to, because the file has a with statement or writes a name with
 * an escape, and has_error when it has a JS_ERROR node, behind which uses
 * can be missing.
 *
 * Returns 0 on success, or -1 with *out empty but for collides, which is
 * set when the names were chosen to collide in a hash table and not when
 * memory ran out. Release it with js_names_free().
 */
int js_names_find(const unsigned char *src, const js_tree *tree, js_names *out);

/* Frees what js_names_find() allocated and resets names to empty. */
void js_names_free(js_names *names);

/* Returns 1 when node n is node outer or stands inside it, otherwise 0. */
int js_is_inside(const js_names *names, uint32_t n, uint32_t outer);

/* Returns 1 when identifier n is written exactly as text, otherwise 0. */
int js_name_is(const js_names *names, uint32_t n, const char *text);

/* Returns the innermost function around node n, not n itself, or 0 when there is none or a static block is closer. */
uint32_t js_function_around(const js_names *names, uint32_t n);

#endif
