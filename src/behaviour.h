#ifndef PACKGUARD_BEHAVIOUR_H
#define PACKGUARD_BEHAVIOUR_H

#include <stddef.h>
#include <stdint.h>

#define BEHAVIOUR_ACTIONS 64
#define BEHAVIOUR_NEAR    5
#define BEHAVIOUR_STEPS   8
#define TRAILS_MOST       64
#define BEHAVIOUR_PART_BYTES ((size_t)8 << 20)

/* What a package does, as bits by action: all of it, what runs at load, where each result goes; and bits of package_facts(). */
typedef struct {
    uint64_t actions;
    uint64_t at_load;
    uint64_t facts;
    uint64_t flows[BEHAVIOUR_ACTIONS];
} behaviour_map;

/* Part of a map: an action or BEHAVIOUR_ACTIONS + a fact, what its result goes into (below 0: nothing), its bits for malware. */
typedef struct {
    int action;
    int into;
    double points;
} behaviour_step;

/* The maps of many packages, in memory of the list's own. */
typedef struct {
    behaviour_map *items;
    size_t count;
    size_t cap;
} behaviour_list;

/* Texts to follow through code: what says which of them a string holds, as bits, their number, where each goes, the work so far. */
typedef struct {
    uint64_t (*find)(void *context, const unsigned char *s, size_t len);
    void *context;
    size_t count;
    uint64_t into[TRAILS_MOST];
    uint64_t looks;
} text_trails;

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
 * Code that cannot be read adds what is found around it. A tree needs about 70
 * times as much memory as its code, so code of more than 1 MiB waits until no
 * other thread works on such a piece. More than BEHAVIOUR_PART_BYTES is looked at
 * in parts of that size, and a flow from one part to another is not seen.
 *
 * With trails, unless that is NULL or empty, every string of the code, and what
 * it hides in base64 or hex, is shown to trails->find(), and the texts found are
 * followed in the same way: into[t] gets the actions that a string with text t
 * goes into. So a text keeps its place: the address a request is sent to is told
 * apart from the same address in a message. trails also counts the work: one that
 * is used for many files, starting from zero, sets a limit on all of them
 * together, and the files behind it are looked at only once.
 *
 * Returns 0 on success, or 1 when a flow may be missing because data is handed on
 * through so many functions or names that it still moved after 32 looks at the
 * whole tree, or when that limit was reached. Returns -1 when memory runs out; map
 * is then incomplete.
 */
int behaviour_add(behaviour_map *map, const unsigned char *code, size_t len, text_trails *trails);

/* Returns the name of action number i for reports and rules, such as "send" or "text.wallet", or NULL past the last one. */
const char *behaviour_name(int i);

/* Returns how many bits are set in map, which is 0 for a package that does nothing known and has no facts. */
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

/*
 * Finds what in map speaks most for malware, so that a report can say why the
 * package is flagged: the actions, flows and facts that are more common among the
 * maps in malware than among those in harmless, the most telling one first. One that
 * fewer than five of all maps hold is left out. out has room for
 * BEHAVIOUR_STEPS. Returns how many were stored.
 */
size_t behaviour_steps(const behaviour_map *map, const behaviour_list *malware, const behaviour_list *harmless,
                       behaviour_step out[BEHAVIOUR_STEPS]);

/* Frees the maps in list and leaves it empty. */
void behaviour_free(behaviour_list *list);

#endif
