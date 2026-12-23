#ifndef PACKGUARD_TEST_TREE_WALK_H
#define PACKGUARD_TEST_TREE_WALK_H

#include "jsparse.h"
#include "outbuf.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* Reusable buffers of one tree walk: a node stack, a visited mark per node and the line of type names, with ranges when set. */
typedef struct {
    uint32_t *stack;
    unsigned char *seen;
    size_t cap;
    out_buffer line;
    int ranges;
} tree_walker;

/*
 * Makes room in w for a tree of count nodes and clears the visited marks.
 * Returns 0 on success, -1 if memory runs out.
 */
static inline int walker_reserve(tree_walker *w, size_t count)
{
    if (count > w->cap) {
        uint32_t *stack = realloc(w->stack, (2 * count + 2) * sizeof *stack);
        if (stack == NULL)
            return -1;
        w->stack = stack;
        unsigned char *seen = realloc(w->seen, count);
        if (seen == NULL)
            return -1;
        w->seen = seen;
        w->cap = count;
    }
    if (count)
        memset(w->seen, 0, count);
    return 0;
}

/*
 * Returns 1 when the child list of node n stays inside the array, ends, and
 * its last element is the one the node names as last, otherwise 0.
 */
static inline int child_list_ok(const js_tree *t, uint32_t n)
{
    uint32_t child = t->nodes[n].first;
    uint32_t previous = 0;
    uint32_t steps = 0;
    while (child != 0) {
        if (child >= t->count || ++steps >= t->count)
            return 0;
        previous = child;
        child = t->nodes[child].next;
    }
    return t->nodes[n].last == previous;
}

/*
 * Walks the tree in pre-order without recursion, writing the type names of
 * all nodes but JS_NONE into w->line, separated by spaces and each followed
 * by :start:end when w->ranges is set, and checking the structure: the root
 * is a Program, every index is in range, no node is reached twice and
 * start <= end <= len. Returns NULL when all holds, otherwise what is wrong.
 */
static inline const char *walk_tree(tree_walker *w, const js_tree *t, size_t len)
{
    w->line.len = 0;
    if (t->nodes == NULL || t->root == 0 || t->root >= t->count)
        return "root out of range";
    if (t->nodes[t->root].type != JS_PROGRAM)
        return "root is not a Program";
    if (walker_reserve(w, t->count) != 0)
        return "out of memory in the walk";
    size_t top = 0;
    w->stack[top++] = t->root;
    while (top > 0) {
        uint32_t n = w->stack[--top];
        if (n == 0 || n >= t->count)
            return "child index out of range";
        if (w->seen[n])
            return "node reached twice";
        w->seen[n] = 1;
        const js_node *node = &t->nodes[n];
        if (node->type >= JS_TYPE_COUNT)
            return "unknown node type";
        if (node->start > node->end || node->end > len)
            return "start <= end <= len does not hold";
        if (!child_list_ok(t, n))
            return "broken child list";
        if (node->type != JS_NONE) {
            const char *name = js_type_name(node->type);
            if (w->line.len > 0)
                push_byte(&w->line, ' ');
            push_text(&w->line, (const unsigned char *)name, strlen(name));
            if (w->ranges) {
                char range[32];
                int n_range = snprintf(range, sizeof range, ":%u:%u", (unsigned)node->start, (unsigned)node->end);
                push_text(&w->line, (const unsigned char *)range, (size_t)n_range);
            }
        }
        if (n != t->root && node->next != 0)
            w->stack[top++] = node->next;
        if (node->first != 0)
            w->stack[top++] = node->first;
    }
    return w->line.failed ? "out of memory in the walk" : NULL;
}

/* Frees the buffers of w and resets it to empty. */
static inline void walker_free(tree_walker *w)
{
    free(w->stack);
    free(w->seen);
    free(w->line.data);
    *w = (tree_walker){0};
}

#endif
