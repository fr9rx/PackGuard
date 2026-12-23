#include "jsscope.h"

#include "jslex.h"

#include <stdlib.h>
#include <string.h>

/* One distinct identifier text: its hash, where it first stands, and its length. */
typedef struct {
    uint32_t hash;
    uint32_t start;
    uint32_t len;
} name_text;

/* A binding found by its scope and name, 0 for an empty slot. */
typedef struct {
    uint32_t scope;
    uint32_t name;
    uint32_t binding;
} name_slot;

/*
 * What is needed only while the names are found: the distinct identifier
 * texts with a hash table over them, a hash table from scope and name to
 * binding, the text number of every identifier, and how many more occupied
 * slots may be looked at before the names count as chosen to collide.
 */
typedef struct {
    js_names *out;
    name_text *texts;
    uint32_t text_count;
    uint32_t *text_table;
    uint32_t text_mask;
    name_slot *slots;
    uint32_t slot_mask;
    uint32_t *name_of;
    uint64_t probes;
    int failed;
} name_finder;

/* Returns 1 for the three kinds of function node, otherwise 0. */
static int is_function(uint8_t type)
{
    return type == JS_FUNCTION_DECLARATION || type == JS_FUNCTION_EXPRESSION || type == JS_ARROW_FUNCTION_EXPRESSION;
}

/*
 * Fills parent, order, rank and low by walking the tree along its links, and
 * notes with statements and error nodes.
 */
static void walk_order(js_names *names)
{
    const js_node *nodes = names->nodes;
    uint32_t n = names->root;
    uint32_t count = 0;
    names->parent[n] = 0;
    names->low[n] = 0;
    for (;;) {
        names->has_with |= nodes[n].type == JS_WITH_STATEMENT;
        names->has_error |= nodes[n].type == JS_ERROR;
        if (nodes[n].first != 0) {
            names->parent[nodes[n].first] = n;
            n = nodes[n].first;
            names->low[n] = count;
            continue;
        }
        for (;;) {
            names->rank[n] = count;
            names->order[count++] = n;
            if (n == names->root)
                return;
            uint32_t next = nodes[n].next;
            if (next != 0) {
                names->parent[next] = names->parent[n];
                n = next;
                names->low[n] = count;
                break;
            }
            n = names->parent[n];
        }
    }
}

/* Returns the next node in pre-order after n, going back up only as far as root, or 0 at the end. */
static uint32_t next_in_tree(const js_names *names, uint32_t n)
{
    if (names->nodes[n].first != 0)
        return names->nodes[n].first;
    while (n != names->root) {
        if (names->nodes[n].next != 0)
            return names->nodes[n].next;
        n = names->parent[n];
    }
    return 0;
}

/* Returns the 32-bit FNV-1a hash of len bytes of s. */
static uint32_t hash_text(const unsigned char *s, uint32_t len)
{
    uint32_t h = UINT32_C(2166136261);
    for (uint32_t i = 0; i < len; i++)
        h = (h ^ s[i]) * UINT32_C(16777619);
    return h;
}

/* Returns the hash of a name in a scope. */
static uint32_t hash_pair(uint32_t scope, uint32_t name)
{
    uint32_t h = scope * UINT32_C(2654435761) ^ name * UINT32_C(2246822519);
    return h ^ h >> 15;
}

/* Counts one occupied slot of a hash table that had to be passed. Returns 0, and stops the search, when there were too many. */
static int may_probe(name_finder *f)
{
    if (f->probes == 0) {
        f->failed = 1;
        f->out->collides = 1;
        return 0;
    }
    f->probes--;
    return 1;
}

/* Returns the number of the text of identifier n, giving a new text the next number. */
static uint32_t number_text(name_finder *f, uint32_t n)
{
    const js_node *node = &f->out->nodes[n];
    const unsigned char *s = f->out->src + node->start;
    uint32_t len = node->end - node->start;
    uint32_t h = hash_text(s, len);
    uint32_t pos = h & f->text_mask;
    while (f->text_table[pos] != 0) {
        const name_text *t = &f->texts[f->text_table[pos]];
        if ((t->hash == h && t->len == len && memcmp(f->out->src + t->start, s, len) == 0) || !may_probe(f))
            return f->text_table[pos];
        pos = (pos + 1) & f->text_mask;
    }
    f->texts[f->text_count] = (name_text){h, node->start, len};
    f->text_table[pos] = f->text_count;
    return f->text_count++;
}

/* Returns the slot of name in scope, which is empty when the scope does not declare it. */
static name_slot *find_slot(name_finder *f, uint32_t scope, uint32_t name)
{
    uint32_t pos = hash_pair(scope, name) & f->slot_mask;
    while (f->slots[pos].binding != 0 && (f->slots[pos].scope != scope || f->slots[pos].name != name) && may_probe(f))
        pos = (pos + 1) & f->slot_mask;
    return &f->slots[pos];
}

/* Returns a new scope opened by node inside parent, whose var declarations go to function (0: to itself). */
static uint32_t add_scope(name_finder *f, uint32_t parent, uint32_t function, uint32_t node)
{
    js_names *names = f->out;
    if (names->scope_count == names->scope_cap) {
        uint32_t cap = names->scope_cap * 2;
        js_scope *bigger = realloc(names->scopes, cap * sizeof *bigger);
        if (bigger == NULL) {
            f->failed = 1;
            return parent;
        }
        names->scopes = bigger;
        names->scope_cap = cap;
    }
    uint32_t s = names->scope_count++;
    names->scopes[s] = (js_scope){.parent = parent, .function = function ? function : s, .node = node};
    return s;
}

/* Declares the name of identifier n in scope, or marks it as declared twice, and returns its binding. */
static uint32_t declare(name_finder *f, uint32_t n, uint32_t scope, uint8_t kind)
{
    js_names *names = f->out;
    uint32_t name = f->name_of[n];
    name_slot *slot = find_slot(f, scope, name);
    if (slot->binding != 0) {
        names->bindings[slot->binding].flags |= NAME_TWICE;
        return slot->binding;
    }
    if (names->binding_count == names->binding_cap) {
        uint32_t cap = names->binding_cap * 2;
        js_binding *bigger = realloc(names->bindings, cap * sizeof *bigger);
        if (bigger == NULL) {
            f->failed = 1;
            return 0;
        }
        names->bindings = bigger;
        names->binding_cap = cap;
    }
    uint32_t b = names->binding_count++;
    names->bindings[b] = (js_binding){.name = name, .scope = scope, .node = n, .kind = kind,
                                      .next = names->scopes[scope].first};
    names->scopes[scope].first = b;
    *slot = (name_slot){scope, name, b};
    return b;
}

/* Returns the use that the variables of a declaration with this keyword have. */
static uint8_t declared_use(uint8_t keyword)
{
    return keyword == W_VAR ? USE_VAR : keyword == W_LET ? USE_LET : USE_CONST;
}

/*
 * Stores what child c, number index of the children of p, does there: its
 * use, which patterns and declarations hand down, and its scope, which is
 * inner except for the name of a declared function or class.
 */
static void place_child(js_names *names, uint32_t p, uint32_t c, uint32_t index, uint32_t inner)
{
    const js_node *parent = &names->nodes[p];
    uint8_t own = names->use[p];
    uint8_t use = USE_READ;
    int first = index == 0;
    names->scope[c] = inner;
    switch (parent->type) {
    case JS_FUNCTION_DECLARATION:
    case JS_FUNCTION_EXPRESSION:
    case JS_ARROW_FUNCTION_EXPRESSION:
        if (first && (parent->flags & JS_HAS_NAME)) {
            use = USE_FUNCTION;
            if (parent->type == JS_FUNCTION_DECLARATION)
                names->scope[c] = names->scope[p];
        } else if (c != parent->last) {
            use = USE_PARAM;
        }
        break;
    case JS_CLASS_DECLARATION:
    case JS_CLASS_EXPRESSION:
        if (first && (parent->flags & JS_HAS_NAME)) {
            use = USE_CLASS;
            if (parent->type == JS_CLASS_DECLARATION)
                names->scope[c] = names->scope[p];
        }
        break;
    case JS_VARIABLE_DECLARATION:
        use = declared_use(parent->op);
        break;
    case JS_VARIABLE_DECLARATOR:
    case JS_ASSIGNMENT_PATTERN:
        use = first ? own : USE_READ;
        break;
    case JS_ARRAY_PATTERN:
    case JS_OBJECT_PATTERN:
    case JS_REST_ELEMENT:
        use = own;
        break;
    case JS_PROPERTY:
    case JS_METHOD_DEFINITION:
    case JS_PROPERTY_DEFINITION:
        use = first ? ((parent->flags & JS_COMPUTED) ? USE_READ : USE_NONE) : own;
        break;
    case JS_CATCH_CLAUSE:
        use = first && (parent->flags & JS_HAS_NAME) ? USE_CATCH : USE_READ;
        break;
    case JS_ASSIGNMENT_EXPRESSION:
    case JS_UPDATE_EXPRESSION:
    case JS_FOR_IN_STATEMENT:
    case JS_FOR_OF_STATEMENT:
        use = first ? USE_WRITE : USE_READ;
        break;
    case JS_MEMBER_EXPRESSION:
        use = first || (parent->flags & JS_COMPUTED) ? USE_READ : USE_NONE;
        break;
    case JS_LABELED_STATEMENT:
        use = first ? USE_NONE : USE_READ;
        break;
    case JS_BREAK_STATEMENT:
    case JS_CONTINUE_STATEMENT:
    case JS_META_PROPERTY:
    case JS_IMPORT_ATTRIBUTE:
        use = USE_NONE;
        break;
    case JS_IMPORT_SPECIFIER:
        use = first ? USE_NONE : USE_IMPORT;
        break;
    case JS_IMPORT_DEFAULT_SPECIFIER:
    case JS_IMPORT_NAMESPACE_SPECIFIER:
        use = USE_IMPORT;
        break;
    case JS_EXPORT_ALL_DECLARATION:
        use = USE_NONE;
        break;
    case JS_EXPORT_SPECIFIER:
        use = first && !(names->nodes[names->parent[p]].flags & JS_HAS_SOURCE) ? USE_EXPORT : USE_NONE;
        break;
    default:
        break;
    }
    names->use[c] = use;
}

/* Returns the scope the children of node n stand in, opening a new one where the language does. */
static uint32_t scope_inside(name_finder *f, uint32_t n)
{
    js_names *names = f->out;
    uint32_t outer = names->scope[n];
    uint32_t function = names->scopes[outer].function;
    switch (names->nodes[n].type) {
    case JS_FUNCTION_DECLARATION:
    case JS_FUNCTION_EXPRESSION:
    case JS_ARROW_FUNCTION_EXPRESSION:
    case JS_STATIC_BLOCK:
        return add_scope(f, outer, 0, n);
    case JS_BLOCK_STATEMENT:
        if (is_function(names->nodes[names->parent[n]].type))
            return outer;
        return add_scope(f, outer, function, n);
    case JS_CLASS_DECLARATION:
    case JS_CLASS_EXPRESSION:
    case JS_CATCH_CLAUSE:
    case JS_FOR_STATEMENT:
    case JS_FOR_IN_STATEMENT:
    case JS_FOR_OF_STATEMENT:
    case JS_SWITCH_STATEMENT:
        return add_scope(f, outer, function, n);
    default:
        return outer;
    }
}

/* Declares the name of identifier n where its kind of declaration puts it. */
static void declare_here(name_finder *f, uint32_t n)
{
    js_names *names = f->out;
    uint8_t use = names->use[n];
    uint32_t scope = names->scope[n];
    uint32_t function = names->scopes[scope].function;
    if (use == USE_VAR)
        scope = function;
    uint32_t b = declare(f, n, scope, use);
    names->binding[n] = b;
    if (use != USE_FUNCTION || scope == function || names->nodes[names->parent[n]].type != JS_FUNCTION_DECLARATION)
        return;
    uint32_t outer = declare(f, n, function, use);
    names->bindings[outer].flags |= NAME_TWICE;
    names->bindings[b].leak = outer;
}

/* Walks the tree from the root down, giving every node its use and scope and declaring every name. */
static void find_declarations(name_finder *f)
{
    js_names *names = f->out;
    uint32_t root = names->root;
    names->use[root] = USE_READ;
    names->scope[root] = add_scope(f, 0, 0, root);
    for (uint32_t n = root; n != 0 && !f->failed; n = next_in_tree(names, n)) {
        if (names->nodes[n].type == JS_IDENTIFIER) {
            const js_node *node = &names->nodes[n];
            f->name_of[n] = number_text(f, n);
            names->has_with |= names->use[n] != USE_NONE
                               && memchr(names->src + node->start, '\\', node->end - node->start) != NULL;
            if (names->use[n] >= USE_VAR)
                declare_here(f, n);
            continue;
        }
        uint32_t inner = scope_inside(f, n);
        uint32_t index = 0;
        for (uint32_t c = names->nodes[n].first; c != 0; c = names->nodes[c].next)
            place_child(names, n, c, index++, inner);
        if (names->nodes[n].type == JS_SWITCH_STATEMENT)
            names->scope[names->nodes[n].first] = names->scope[n];
    }
}

/*
 * Returns the binding that identifier n means when b is the innermost one
 * of that name: b itself, or one further out when n stands in the default
 * value of a parameter and b in the body of that function, or when n is in
 * what a switch looks at and b is declared in its cases.
 */
static uint32_t skip_hidden(const js_names *names, uint32_t n, uint32_t b)
{
    for (; b != 0; b = names->bindings[b].outer) {
        const js_binding *binding = &names->bindings[b];
        uint32_t s = names->scopes[binding->scope].node;
        int is_hidden = 0;
        if (names->nodes[s].type == JS_SWITCH_STATEMENT)
            is_hidden = js_is_inside(names, n, names->nodes[s].first);
        else if (is_function(names->nodes[s].type))
            is_hidden = binding->kind != USE_PARAM && names->parent[binding->node] != s
                        && names->rank[n] < names->low[names->nodes[s].last];
        if (!is_hidden)
            break;
    }
    return b;
}

/* Makes the names of scope s the visible ones, or with back set the ones they hid. */
static void switch_scope(name_finder *f, uint32_t s, uint32_t *visible, int back)
{
    js_binding *bindings = f->out->bindings;
    for (uint32_t b = f->out->scopes[s].first; b != 0; b = bindings[b].next) {
        if (back) {
            visible[bindings[b].name] = bindings[b].outer;
        } else {
            bindings[b].outer = visible[bindings[b].name];
            visible[bindings[b].name] = b;
        }
    }
}

/* Marks the function whose arguments object the code in scope s sees, which is not an arrow function, as using it. */
static void mark_arguments(js_names *names, uint32_t s)
{
    s = names->scopes[s].function;
    while (s != 0 && !names->scopes[s].has_arguments) {
        names->scopes[s].has_arguments = 1;
        if (names->nodes[names->scopes[s].node].type != JS_ARROW_FUNCTION_EXPRESSION)
            return;
        s = names->scopes[names->scopes[s].parent].function;
    }
}

/* Adds identifier n, which uses a variable, to the binding that is visible there. */
static void add_use(name_finder *f, uint32_t n, uint32_t b)
{
    js_names *names = f->out;
    b = skip_hidden(names, n, b);
    names->binding[n] = b;
    if (js_name_is(names, n, "arguments"))
        mark_arguments(names, names->scope[n]);
    if (b == 0)
        return;
    names->next_use[n] = names->bindings[b].first_use;
    names->bindings[b].first_use = n;
    names->bindings[b].uses++;
    names->bindings[b].writes += names->use[n] == USE_WRITE;
}

/*
 * Walks the tree in the order of the text with the names of the open scopes
 * visible, and gives every use of a variable its binding. The scopes were
 * numbered in this same order, so the next one to open is always known.
 */
static void find_uses(name_finder *f, uint32_t *visible)
{
    js_names *names = f->out;
    const js_node *nodes = names->nodes;
    uint32_t n = names->root;
    uint32_t next_scope = 1;
    for (;;) {
        if (next_scope < names->scope_count && names->scopes[next_scope].node == n)
            switch_scope(f, next_scope++, visible, 0);
        if (nodes[n].type == JS_IDENTIFIER && names->use[n] != USE_NONE && names->use[n] < USE_VAR)
            add_use(f, n, visible[f->name_of[n]]);
        if (nodes[n].first != 0) {
            n = nodes[n].first;
            continue;
        }
        for (;;) {
            uint32_t inner = nodes[n].first != 0 ? names->scope[nodes[n].first] : 0;
            if (nodes[n].last != 0 && names->scope[nodes[n].last] != inner)
                inner = names->scope[nodes[n].last];
            if (inner != 0 && names->scopes[inner].node == n)
                switch_scope(f, inner, visible, 1);
            if (n == names->root)
                return;
            if (nodes[n].next != 0) {
                n = nodes[n].next;
                break;
            }
            n = names->parent[n];
        }
    }
}

/*
 * Reverses the list of uses of every binding, so that it runs in the order
 * of the text, and marks the functions in blocks that are used outside.
 */
static void sort_uses(js_names *names)
{
    for (uint32_t b = 1; b < names->binding_count; b++) {
        uint32_t leak = names->bindings[b].leak;
        if (leak != 0 && names->bindings[leak].uses > 0)
            names->bindings[b].flags |= NAME_LEAKS;
        uint32_t done = 0;
        uint32_t n = names->bindings[b].first_use;
        while (n != 0) {
            uint32_t next = names->next_use[n];
            names->next_use[n] = done;
            done = n;
            n = next;
        }
        names->bindings[b].first_use = done;
    }
}

/* Returns the smallest power of two that is at least twice n. */
static uint32_t table_size(uint32_t n)
{
    uint32_t size = 16;
    while (size < n * 2)
        size *= 2;
    return size;
}

/* Allocates the arrays of names for its nodes. Returns 0 on success, -1 if memory runs out. */
static int allocate_names(js_names *names)
{
    size_t n = names->node_count;
    names->parent = calloc(n, sizeof *names->parent);
    names->order = calloc(n, sizeof *names->order);
    names->rank = calloc(n, sizeof *names->rank);
    names->low = calloc(n, sizeof *names->low);
    names->scope = calloc(n, sizeof *names->scope);
    names->binding = calloc(n, sizeof *names->binding);
    names->next_use = calloc(n, sizeof *names->next_use);
    names->use = calloc(n, sizeof *names->use);
    names->binding_cap = 64;
    names->bindings = calloc(names->binding_cap, sizeof *names->bindings);
    names->scope_cap = 64;
    names->scopes = calloc(names->scope_cap, sizeof *names->scopes);
    names->binding_count = 1;
    names->scope_count = 1;
    return names->parent && names->order && names->rank && names->low && names->scope && names->binding
           && names->next_use && names->use && names->bindings && names->scopes ? 0 : -1;
}

int js_names_find(const unsigned char *src, const js_tree *tree, js_names *out)
{
    *out = (js_names){.src = src, .nodes = tree->nodes, .root = tree->root, .node_count = tree->count};
    name_finder f = {.out = out, .failed = 1};
    uint32_t *visible = NULL;
    uint32_t identifiers = 1;
    if (tree->count > UINT32_MAX / 8 || allocate_names(out) != 0)
        goto done;
    walk_order(out);
    for (uint32_t n = 1; n < tree->count; n++)
        identifiers += tree->nodes[n].type == JS_IDENTIFIER;
    uint32_t size = table_size(identifiers);
    f.text_mask = size - 1;
    f.slot_mask = size * 2 - 1;
    f.probes = (uint64_t)identifiers * 32 + 4096;
    f.text_count = 1;
    f.texts = malloc((size_t)(identifiers + 1) * sizeof *f.texts);
    f.text_table = calloc(size, sizeof *f.text_table);
    f.slots = calloc((size_t)size * 2, sizeof *f.slots);
    f.name_of = calloc(tree->count, sizeof *f.name_of);
    visible = calloc((size_t)identifiers + 1, sizeof *visible);
    f.failed = f.texts == NULL || f.text_table == NULL || f.slots == NULL || f.name_of == NULL || visible == NULL;
    if (f.failed)
        goto done;
    find_declarations(&f);
    if (!f.failed) {
        find_uses(&f, visible);
        sort_uses(out);
    }

done:
    free(visible);
    free(f.name_of);
    free(f.slots);
    free(f.text_table);
    free(f.texts);
    if (f.failed) {
        int collides = out->collides;
        js_names_free(out);
        out->collides = collides;
    }
    return f.failed ? -1 : 0;
}

void js_names_free(js_names *names)
{
    free(names->parent);
    free(names->order);
    free(names->rank);
    free(names->low);
    free(names->scope);
    free(names->binding);
    free(names->next_use);
    free(names->use);
    free(names->bindings);
    free(names->scopes);
    *names = (js_names){0};
}

int js_is_inside(const js_names *names, uint32_t n, uint32_t outer)
{
    return names->low[outer] <= names->rank[n] && names->rank[n] <= names->rank[outer];
}

int js_name_is(const js_names *names, uint32_t n, const char *text)
{
    const js_node *node = &names->nodes[n];
    size_t len = strlen(text);
    return node->type == JS_IDENTIFIER && node->end - node->start == len
           && memcmp(names->src + node->start, text, len) == 0;
}

uint32_t js_function_around(const js_names *names, uint32_t n)
{
    uint32_t s = names->scope[n];
    uint32_t f = names->scopes[names->scopes[s].function].node;
    return is_function(names->nodes[f].type) ? f : 0;
}
