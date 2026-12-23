#include "clean_pass.h"

#include "jslex.h"

#include <stdlib.h>
#include <string.h>

#define TOOL_KEY_LENGTH 5u
#define MAX_CHAIN 64u

/*
 * A lookup object while it is read: the binding that holds it at first and
 * the one it is handed to, if any, the assignments that fill it right after
 * its declaration, and whether all its keys look like the tool's.
 */
typedef struct {
    uint32_t source;
    uint32_t alias;
    uint32_t object;
    uint32_t group;
    uint32_t fills;
    int tool_keys;
    int offset_keys;
} object_reader;

uint32_t clean_add_group(clean_pass *c)
{
    void *groups = c->groups;
    if (clean_grow(c, &groups, &c->group_cap, c->group_count, sizeof *c->groups) != 0)
        return 0;
    c->groups = groups;
    c->groups[c->group_count] = (drop_group){0};
    return c->group_count++;
}

void clean_drop(clean_pass *c, uint32_t n, uint32_t group)
{
    if (n == 0 || group == 0)
        return;
    c->action[n] = ACT_DROP;
    c->value[n] = group;
    c->link[n] = c->groups[group].first_node;
    c->groups[group].first_node = n;
}

uint32_t clean_declaration(const clean_pass *c, uint32_t b)
{
    uint32_t n = c->names.parent[c->names.bindings[b].node];
    uint8_t type = c->nodes[n].type;
    if (type == JS_FUNCTION_DECLARATION)
        return clean_in_list(c, n) ? n : 0;
    return type == JS_VARIABLE_DECLARATOR && clean_in_list(c, c->names.parent[n]) ? n : 0;
}

/* Returns the bucket that key of object belongs in. */
static uint32_t bucket_of(const clean_pass *c, uint32_t object, const char *key)
{
    uint32_t h = UINT32_C(2166136261) ^ object * UINT32_C(2654435761);
    for (const char *p = key; *p != '\0'; p++)
        h = (h ^ (unsigned char)*p) * UINT32_C(16777619);
    return (h ^ h >> 15) & c->bucket_mask;
}

/* Returns the entry of object with this key, or 0; *crowded is set when the bucket is too full to tell. */
static uint32_t find_key(const clean_pass *c, uint32_t object, const char *key, int *crowded)
{
    uint32_t e = c->buckets != NULL ? c->buckets[bucket_of(c, object, key)] : 0;
    for (unsigned i = 0; e != 0; i++, e = c->entries[e].next) {
        if (i == MAX_CHAIN) {
            *crowded = 1;
            return 0;
        }
        if (c->entries[e].object == object && strcmp(c->entries[e].key, key) == 0)
            return e;
    }
    return 0;
}

/* Doubles the number of buckets and files every entry again. Returns 0 on success, -1 if memory runs out. */
static int grow_buckets(clean_pass *c)
{
    uint32_t size = c->buckets != NULL ? (c->bucket_mask + 1) * 2 : 64;
    uint32_t *bigger = calloc(size, sizeof *bigger);
    if (bigger == NULL) {
        c->failed = 1;
        return -1;
    }
    free(c->buckets);
    c->buckets = bigger;
    c->bucket_mask = size - 1;
    for (uint32_t e = 1; e < c->entry_count; e++) {
        uint32_t at = bucket_of(c, c->entries[e].object, c->entries[e].key);
        c->entries[e].next = c->buckets[at];
        c->buckets[at] = e;
    }
    return 0;
}

/* Adds an entry to the object being read. Returns 1, or 0 when its key is there already or memory runs out. */
static int add_entry(clean_pass *c, object_reader *r, const char *key, uint32_t node)
{
    int crowded = 0;
    void *entries = c->entries;
    if ((c->buckets == NULL || c->entry_count > c->bucket_mask) && grow_buckets(c) != 0)
        return 0;
    if (find_key(c, r->object, key, &crowded) != 0 || crowded || strcmp(key, "__proto__") == 0
        || clean_grow(c, &entries, &c->entry_cap, c->entry_count, sizeof *c->entries) != 0)
        return 0;
    c->entries = entries;
    uint32_t at = bucket_of(c, r->object, key);
    lookup_entry *e = &c->entries[c->entry_count];
    *e = (lookup_entry){.object = r->object, .node = node, .next = c->buckets[at]};
    memcpy(e->key, key, strlen(key) + 1);
    c->buckets[at] = c->entry_count++;
    c->objects[r->object].count++;
    size_t letters = strspn(key, "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ");
    r->tool_keys &= letters == TOOL_KEY_LENGTH && key[letters] == '\0';
    r->offset_keys &= strncmp(key, "_0x", 3) == 0;
    return 1;
}

/* Returns 1 when expression n fills the object being read, as in o["key"] = value, and adds that entry, otherwise 0. */
static int add_fill(clean_pass *c, object_reader *r, uint32_t n)
{
    char key[KEY_BYTES];
    uint32_t target = c->nodes[n].first;
    if (c->nodes[n].type != JS_ASSIGNMENT_EXPRESSION || c->nodes[n].op != P_ASSIGN
        || c->nodes[target].type != JS_MEMBER_EXPRESSION
        || c->names.binding[c->nodes[target].first] != r->source || !clean_key(c, target, key)
        || !add_entry(c, r, key, c->nodes[target].next))
        return 0;
    r->fills++;
    clean_drop(c, n, r->group);
    return 1;
}

/*
 * Adds the entries that the statements right after the declaration of the
 * object being read put into it. The first expression that does anything
 * else ends the search.
 */
static void read_fills(clean_pass *c, object_reader *r)
{
    uint32_t declaration = c->names.parent[c->names.parent[c->names.bindings[r->source].node]];
    if (!clean_in_list(c, declaration))
        return;
    for (uint32_t s = c->nodes[declaration].next; c->nodes[s].type == JS_EXPRESSION_STATEMENT; s = c->nodes[s].next) {
        uint32_t e = c->nodes[s].first;
        int is_list = c->nodes[e].type == JS_SEQUENCE_EXPRESSION;
        uint32_t part = is_list ? c->nodes[e].first : e;
        for (; part != 0; part = is_list ? c->nodes[part].next : 0)
            if (!add_fill(c, r, part))
                return;
    }
}

/* Adds the entries written in object literal n. Returns 1, or 0 when it has one that is no plain key and value. */
static int read_literal(clean_pass *c, object_reader *r, uint32_t n)
{
    char key[KEY_BYTES];
    for (uint32_t p = c->nodes[n].first; p != 0; p = c->nodes[p].next)
        if (c->nodes[p].type != JS_PROPERTY || (c->nodes[p].flags & (JS_SHORTHAND | JS_GETTER | JS_SETTER))
            || !clean_key(c, p, key) || !add_entry(c, r, key, c->nodes[c->nodes[p].first].next))
            return 0;
    return 1;
}

/* Returns 1 when identifier n is the parameter p of a function, used only here, otherwise 0. */
static int is_only_use(const clean_pass *c, uint32_t n, uint32_t p)
{
    uint32_t b = c->names.binding[p];
    return n != 0 && c->nodes[p].type == JS_IDENTIFIER && c->nodes[n].type == JS_IDENTIFIER && b != 0
           && c->names.binding[n] == b && c->names.bindings[b].uses == 1 && c->names.bindings[b].flags == 0;
}

/*
 * Compares the parameters from p on, up to the body of their function, with
 * the arguments from a on. Returns how many there are when each parameter
 * is handed on in its place, otherwise UINT32_MAX.
 */
static uint32_t same_order(const clean_pass *c, uint32_t p, uint32_t body, uint32_t a)
{
    uint32_t count = 0;
    for (; p != body && a != 0; p = c->nodes[p].next, a = c->nodes[a].next, count++)
        if (!is_only_use(c, a, p))
            return UINT32_MAX;
    return p == body && a == 0 ? count : UINT32_MAX;
}

/*
 * Reads entry e when its value is function f: one that only applies an
 * operator to its two parameters, calls the first with the others, or hands
 * all to another entry like that.
 */
static void read_function(clean_pass *c, uint32_t e, uint32_t f)
{
    uint32_t body = c->nodes[f].last;
    uint32_t p = c->nodes[f].first;
    uint32_t result = clean_returned(c, f);
    const js_node *node = &c->nodes[result];
    if ((c->nodes[f].flags & (JS_ASYNC | JS_GENERATOR | JS_HAS_NAME)) || result == 0
        || (!(c->nodes[f].flags & JS_EXPRESSION_BODY) && c->nodes[body].first != c->nodes[body].last))
        return;
    if (node->type == JS_BINARY_EXPRESSION || node->type == JS_LOGICAL_EXPRESSION) {
        if (same_order(c, p, body, node->first) == 2) {
            c->entries[e].kind = ENTRY_OPERATOR;
            c->entries[e].op = node->op;
            c->entries[e].params = 2;
        }
        return;
    }
    if (node->type != JS_CALL_EXPRESSION || (node->flags & JS_OPTIONAL))
        return;
    uint32_t callee = node->first;
    if (c->nodes[callee].type == JS_IDENTIFIER) {
        uint32_t count = p != body ? same_order(c, p, body, callee) : UINT32_MAX;
        if (count != UINT32_MAX) {
            c->entries[e].kind = ENTRY_CALL;
            c->entries[e].params = count;
        }
    } else if (c->nodes[callee].type == JS_MEMBER_EXPRESSION) {
        uint32_t other = clean_find_entry(c, callee);
        uint8_t kind = c->entries[other].kind;
        if (other != 0 && (kind == ENTRY_OPERATOR || kind == ENTRY_CALL)
            && same_order(c, p, body, c->nodes[callee].next) == c->entries[other].params) {
            c->entries[e].kind = kind;
            c->entries[e].op = c->entries[other].op;
            c->entries[e].params = c->entries[other].params;
        }
    }
}

/* Finds out what kind of value entry e has. */
static void read_entry(clean_pass *c, uint32_t e)
{
    uint32_t n = c->entries[e].node;
    uint8_t type = c->nodes[n].type;
    if (type == JS_FUNCTION_EXPRESSION || type == JS_ARROW_FUNCTION_EXPRESSION) {
        read_function(c, e, n);
        return;
    }
    uint32_t v = clean_value(c, n);
    if (v != 0 && const_is_text(&c->pool, v)) {
        c->entries[e].kind = ENTRY_TEXT;
    } else if (v != 0 && c->pool.items[v].kind == CONST_NUMBER) {
        c->entries[e].kind = ENTRY_NUMBER;
    } else if (type == JS_MEMBER_EXPRESSION) {
        uint32_t other = clean_find_entry(c, n);
        if (other != 0 && (c->entries[other].kind == ENTRY_OPERATOR || c->entries[other].kind == ENTRY_CALL)) {
            c->entries[e].kind = c->entries[other].kind;
            c->entries[e].op = c->entries[other].op;
            c->entries[e].params = c->entries[other].params;
        }
    }
}

/*
 * Returns 1 when value n of an entry that is no operator, call or constant
 * does nothing when the object is made, and cannot reach the object through
 * this later, otherwise 0.
 */
static int is_quiet_value(clean_pass *c, uint32_t n)
{
    const js_names *names = &c->names;
    uint8_t type = c->nodes[n].type;
    int is_function = type == JS_FUNCTION_EXPRESSION || type == JS_ARROW_FUNCTION_EXPRESSION;
    if ((!is_function && !clean_is_inert(c, n)) || !clean_spend(c, names->rank[n] - names->low[n] + 1))
        return 0;
    for (uint32_t i = names->low[n]; i <= names->rank[n]; i++)
        if (c->nodes[names->order[i]].type == JS_THIS_EXPRESSION)
            return 0;
    return 1;
}

/*
 * Returns 1 when every use of binding b reads an entry of object that is
 * there by then, apart from handed, the one that hands the object on, and
 * the assignments that fill it, which *fills counts down. Otherwise returns
 * 0.
 */
static int uses_known(clean_pass *c, uint32_t b, uint32_t object, uint32_t handed, uint32_t *fills)
{
    const js_names *names = &c->names;
    uint32_t home = js_function_around(names, names->bindings[b].node);
    char key[KEY_BYTES];
    for (uint32_t u = names->bindings[b].first_use; u != 0; u = names->next_use[u]) {
        uint32_t m = names->parent[u];
        uint32_t around = names->parent[m];
        int crowded = 0;
        if (u == handed)
            continue;
        if (c->nodes[m].type != JS_MEMBER_EXPRESSION || c->nodes[m].first != u || names->use[u] != USE_READ)
            return 0;
        if (names->use[m] == USE_WRITE) {
            if (c->action[around] != ACT_DROP || *fills == 0)
                return 0;
            --*fills;
            continue;
        }
        if ((c->nodes[around].type == JS_UNARY_EXPRESSION && c->nodes[around].op == W_DELETE)
            || (c->nodes[around].type == JS_TAGGED_TEMPLATE_EXPRESSION && c->nodes[around].first == m)
            || !clean_key(c, m, key) || !clean_reaches(c, b, u))
            return 0;
        uint32_t e = find_key(c, object, key, &crowded);
        if (e == 0 || (c->nodes[c->entries[e].node].end > c->nodes[u].start && js_function_around(names, u) == home))
            return 0;
    }
    return 1;
}

/*
 * Returns 1 when the entries of the object being read are what the tool
 * writes: operators, calls and texts under keys of five letters, or the
 * numbers and keys its decoders are called with. Objects of texts or numbers alone
 * could be anybody's, so without the tool's kind of key they count only when
 * the tool shows elsewhere in the file.
 */
static int is_from_tool(clean_pass *c, const object_reader *r)
{
    const lookup_object *o = &c->objects[r->object];
    uint32_t functions = 0, texts = 0, numbers = 0;
    for (uint32_t e = o->first; e < o->first + o->count; e++) {
        uint8_t kind = c->entries[e].kind;
        functions += kind == ENTRY_OPERATOR || kind == ENTRY_CALL;
        texts += kind == ENTRY_TEXT;
        numbers += kind == ENTRY_NUMBER;
    }
    if (o->count == 0)
        return 0;
    if (r->tool_keys && (functions > 0 || (texts > 0 && (c->tool || c->shows_tool))))
        return 1;
    return numbers + texts == o->count && (r->offset_keys || (numbers > 0 && (c->tool || c->shows_tool)));
}

/* Takes back what reading an object that turned out to be none has marked. */
static void forget_object(clean_pass *c, const object_reader *r)
{
    for (uint32_t n = c->groups[r->group].first_node; n != 0;) {
        uint32_t next = c->link[n];
        c->action[n] = ACT_KEEP;
        c->value[n] = 0;
        c->link[n] = 0;
        n = next;
    }
    c->groups[r->group].first_node = 0;
}

/*
 * Reads the object that binding b holds: written as a literal, possibly
 * filled by assignments right after, or handed over from a variable that
 * has no other use, which is how transformObjectKeys writes it. Returns its
 * index, or 0 when it is no lookup object. A variable that could not be
 * handed over once is not looked at again for its next alias. An object
 * with anything else in it than the tool writes, a comment for example, is
 * read but stays.
 */
static uint32_t read_object(clean_pass *c, uint32_t b)
{
    object_reader r = {.source = b, .tool_keys = 1, .offset_keys = 1};
    uint32_t init = clean_initial(c, b);
    uint32_t handed = 0;
    if (init != 0 && c->nodes[init].type == JS_IDENTIFIER && c->names.binding[init] != 0
        && c->names.use[init] == USE_READ) {
        r.alias = b;
        r.source = c->names.binding[init];
        handed = init;
        init = clean_initial(c, r.source);
        if (init == 0 || c->info[r.source].object_state == KNOWN_BUSY || c->info[r.source].is_shared
            || !clean_reaches(c, r.source, handed))
            return 0;
    }
    if (init == 0 || c->nodes[init].type != JS_OBJECT_EXPRESSION)
        return 0;
    void *objects = c->objects;
    if (clean_grow(c, &objects, &c->object_cap, c->object_count, sizeof *c->objects) != 0)
        return 0;
    c->objects = objects;
    r.object = c->object_count++;
    r.group = clean_add_group(c);
    if (r.group == 0)
        return 0;
    c->objects[r.object] = (lookup_object){.first = c->entry_count};
    int ok = read_literal(c, &r, init);
    if (ok)
        read_fills(c, &r);
    uint32_t end = c->entry_count;
    uint32_t fills = r.fills;
    int stays = 0;
    ok = ok && end - c->objects[r.object].first == c->objects[r.object].count
         && uses_known(c, r.source, r.object, handed, &fills) && fills == 0
         && (r.alias == 0 || uses_known(c, r.alias, r.object, 0, &fills));
    for (uint32_t e = c->objects[r.object].first; ok && e < end; e++) {
        read_entry(c, e);
        stays |= c->entries[e].kind == ENTRY_UNKNOWN;
        ok = c->entries[e].kind != ENTRY_UNKNOWN || is_quiet_value(c, c->entries[e].node);
    }
    if (!ok || !is_from_tool(c, &r)) {
        forget_object(c, &r);
        c->info[r.source].is_shared = r.alias != 0;
        return 0;
    }
    c->objects[r.object].is_lookup = r.tool_keys;
    c->tool |= r.tool_keys;
    c->info[r.source].object = r.object;
    c->info[r.source].object_state = KNOWN_YES;
    uint32_t declared = clean_declaration(c, r.source);
    uint32_t passed = r.alias != 0 ? clean_declaration(c, r.alias) : declared;
    for (uint32_t n = c->groups[r.group].first_node; n != 0 && !stays; n = c->link[n])
        stays = !clean_is_tool_text(c, c->nodes[n].start, c->nodes[n].end, 1, 1);
    if (declared != 0 && passed != 0 && !stays)
        stays = !clean_is_tool_text(c, c->nodes[declared].start, c->nodes[declared].end, 1, 1)
                || !clean_is_tool_text(c, c->nodes[passed].start, c->nodes[passed].end, 1, 1);
    if (declared == 0 || passed == 0 || stays) {
        forget_object(c, &r);
        return r.object;
    }
    clean_drop(c, declared, r.group);
    c->objects[r.object].group = r.group;
    c->info[r.source].group = r.group;
    if (r.alias != 0) {
        clean_drop(c, passed, r.group);
        c->info[r.alias].group = r.group;
    }
    return r.object;
}

uint32_t clean_find_entry(clean_pass *c, uint32_t n)
{
    char key[KEY_BYTES];
    int crowded = 0;
    uint32_t object = c->nodes[n].first;
    uint32_t b = c->nodes[object].type == JS_IDENTIFIER ? c->names.binding[object] : 0;
    if (b == 0 || c->names.use[object] != USE_READ || (c->nodes[n].flags & JS_OPTIONAL))
        return 0;
    binding_info *info = &c->info[b];
    if (info->object_state == KNOWN_NOT_YET) {
        if (c->depth >= MAX_DEPTH)
            return 0;
        info->object_state = KNOWN_BUSY;
        c->depth++;
        info->object = read_object(c, b);
        c->depth--;
        info->object_state = info->object != 0 ? KNOWN_YES : KNOWN_NO;
    }
    if (info->object_state != KNOWN_YES || !clean_key(c, n, key))
        return 0;
    return find_key(c, info->object, key, &crowded);
}

int clean_lookup_call(clean_pass *c, uint32_t n)
{
    uint32_t callee = c->nodes[n].first;
    uint32_t first = c->nodes[callee].next;
    if (c->nodes[callee].type != JS_MEMBER_EXPRESSION || (c->nodes[n].flags & JS_OPTIONAL)
        || c->nodes[c->nodes[callee].first].type != JS_IDENTIFIER)
        return 0;
    uint32_t found = clean_find_entry(c, callee);
    if (found == 0)
        return 0;
    lookup_entry e = c->entries[found];
    uint32_t count = 0;
    for (uint32_t a = first; a != 0; a = c->nodes[a].next, count++)
        if (c->nodes[a].type == JS_SPREAD_ELEMENT)
            return 0;
    if (count != e.params || (e.kind != ENTRY_OPERATOR && e.kind != ENTRY_CALL))
        return 0;
    if (e.kind == ENTRY_CALL) {
        uint8_t type = c->nodes[first].type;
        if (type == JS_MEMBER_EXPRESSION || type == JS_CHAIN_EXPRESSION || type == JS_SUPER)
            return 0;
        c->action[n] = ACT_CALL;
        return 1;
    }
    uint32_t second = c->nodes[first].next;
    if ((e.op == P_AND || e.op == P_OR || e.op == P_NULLISH) && !(c->state[second] & NODE_PURE))
        return 0;
    c->action[n] = ACT_OPERATOR;
    c->op[n] = e.op;
    clean_operator(c, n, e.op, first, second);
    return 1;
}
