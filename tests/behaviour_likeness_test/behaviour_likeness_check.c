#include "behaviour.h"

#include <math.h>
#include <stdio.h>
#include <string.h>

/* Prints PASS or FAIL with what was checked. Returns 1 when it failed. */
static int check(int right, const char *what)
{
    printf("%s %s\n", right ? "PASS" : "FAIL", what);
    return !right;
}

/* Returns a list of count copies of map. */
static behaviour_list copies(const behaviour_map *map, size_t count)
{
    behaviour_list list = {0};
    for (size_t i = 0; i < count; i++)
        if (behaviour_push(&list, map) != 0)
            printf("FAIL out of memory\n");
    return list;
}

/* Returns 1 when map is as alike as wanted, worked out by hand, otherwise 0. */
static int is_like(const behaviour_map *map, const behaviour_list *malware, const behaviour_list *harmless, double wanted)
{
    double got = behaviour_likeness(map, malware, harmless);
    if (fabs(got - wanted) > 1e-12)
        printf("likeness %.12f, wanted %.12f\n", got, wanted);
    return fabs(got - wanted) <= 1e-12;
}

/*
 * behaviour_likeness_check: compares likeness with numbers worked out by hand.
 * steals has actions 5 and 8 and the flow between them, 3 bits; reads has
 * action 5 alone, 1 bit; other has nothing in common with either; bare has
 * action 5 and two facts.
 */
int main(void)
{
    behaviour_map steals = {.actions = 1u << 5 | 1u << 8}, reads = {.actions = 1u << 5}, other = {.actions = 1u << 20, .at_load = 1u << 20};
    behaviour_map nothing = {0};
    steals.flows[5] = 1u << 8;
    behaviour_list none = {0}, one = copies(&steals, 1), six = copies(&steals, 6), good = copies(&reads, 9);
    behaviour_step steps[BEHAVIOUR_STEPS];
    int failed = 0;
    failed += check(behaviour_size(&steals) == 3 && behaviour_size(&other) == 2 && behaviour_size(&nothing) == 0, "every bit counts once");
    failed += check(is_like(&steals, &six, &none, 1.0), "the five nearest of six equal maps make 1");
    failed += check(is_like(&steals, &one, &none, 0.2), "where only one map is near, four times 0 counts too");
    failed += check(is_like(&steals, &six, &good, 1.0 - 1.0 / 3.0), "likeness to harmless maps is taken away");
    failed += check(is_like(&reads, &six, &good, 1.0 / 3.0 - 1.0), "a harmless map is nearer to the harmless ones");
    failed += check(is_like(&other, &six, &good, 0.0) && is_like(&nothing, &six, &good, 0.0), "without anything in common it is 0");
    size_t count = behaviour_steps(&steals, &six, &good, steps);
    failed += check(count == 2 && steps[0].points >= steps[1].points && steps[0].points > 0.0, "what malware does more often is listed, the action both do is not");
    failed += check(count == 2 && ((steps[0].action == 8 && steps[1].into == 8) || (steps[1].action == 8 && steps[0].into == 8)), "the action and the flow into it are found");
    failed += check(behaviour_steps(&steals, &one, &none, steps) == 0, "what fewer than five maps do says nothing");
    behaviour_map bare = {.actions = 1u << 5, .facts = 1u << 3 | 1u << 9}, facts_alone = {.facts = 1u << 3};
    behaviour_list tiny = copies(&bare, 6);
    failed += check(behaviour_size(&bare) == 3 && is_like(&bare, &tiny, &good, 1.0 - 1.0 / 3.0), "facts count like actions");
    failed += check(is_like(&facts_alone, &tiny, &good, 1.0 / 3.0), "a map may have facts alone");
    count = behaviour_steps(&facts_alone, &tiny, &good, steps);
    failed += check(count == 1 && steps[0].action == BEHAVIOUR_ACTIONS + 3 && steps[0].into < 0, "a fact is listed behind the actions");
    behaviour_free(&tiny);
    behaviour_free(&one);
    behaviour_free(&six);
    behaviour_free(&good);
    failed += check(six.items == NULL && six.count == 0, "a freed list is empty");
    printf(failed ? "%d FAILED\n" : "ALL PASS\n", failed);
    return failed != 0;
}
