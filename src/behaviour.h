#ifndef PACKGUARD_BEHAVIOUR_H
#define PACKGUARD_BEHAVIOUR_H

#include <stddef.h>
#include <stdint.h>

#define BEHAVIOUR_ACTIONS 64
#define BEHAVIOUR_NEAR    5

/* What a package does, each a set of bits by action: all it does, what runs at load, and where the result of each goes. */
typedef struct {
    uint64_t actions;
    uint64_t at_load;
    uint64_t flows[BEHAVIOUR_ACTIONS];
} behaviour_map;

/* The maps of many packages, in memory of the list's own. */
typedef struct {
    behaviour_map *items;
    size_t count;
    size_t cap;
} behaviour_list;

/*
 * Adds to map what len bytes of JavaScript at code do. Nothing is run: the
 * actions are read from the syntax tree of js_parse().
 *
 * An action is something code does (reading a file, sending a request, starting
 * a program, decoding text) or a kind of text it holds (the path of a wallet, a
 * chat webhook, an address hidden in base64). behaviour_name() lists them all.
 * An action is in at_load when it runs as soon as the file is loaded, as far as
 * the calls in the file show. flows[a] holds the actions that the result of a
 * goes into: through variables, fields of this, arguments and results of the
 * functions of the file, and callbacks. So a file that reads a key in one place
 * and sends it in another gives the flow from reading to sending. Where a name
 * can mean several things, all of them count.
 *
 * code is best cleaned with clean_js() first. The time is linear in len.
 * Code that cannot be read adds what is found around it, and a file whose names
 * were chosen to collide in a hash table adds nothing.
 *
 * Returns 0 on success, -1 when memory runs out; map is then incomplete.
 */
int behaviour_add(behaviour_map *map, const unsigned char *code, size_t len);

/* Returns the name of action number i for reports and rules, such as "send" or "text.wallet", or NULL past the last one. */
const char *behaviour_name(int i);

/* Returns how many bits are set in map, which is 0 for a package that does nothing known. */
size_t behaviour_size(const behaviour_map *map);

/* Adds a copy of map to list. Returns 0, or -1 when memory runs out. */
int behaviour_push(behaviour_list *list, const behaviour_map *map);

/*
 * Returns how much more map is like the nearest maps in malware than like the
 * nearest ones in harmless, from -1 to 1. Two maps are as alike as the number of
 * bits they share, divided by the number they have together, and on each side
 * the mean of the BEHAVIOUR_NEAR most alike counts. Two empty maps are not
 * alike.
 */
double behaviour_likeness(const behaviour_map *map, const behaviour_list *malware, const behaviour_list *harmless);

/* Frees the maps in list and leaves it empty. */
void behaviour_free(behaviour_list *list);

#endif
