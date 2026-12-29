#ifndef PACKGUARD_FACTS_H
#define PACKGUARD_FACTS_H

#include "trace.h"

#include <stddef.h>
#include <stdint.h>

/*
 * Stores in *facts what the package.json in manifest[0..len) and the names and
 * sizes of the files of a package say about it without a look at its code, one
 * bit per fact: that it is tiny, has no readme or names no repository, that an
 * install script starts JavaScript. fact_name() lists them all. No fact alone
 * means harm; next to what the code does they tell a package that somebody made
 * for others from one that only has to be installed once.
 *
 * names may be in any order but holds each file once. Files in node_modules
 * folders are other packages and do not count, and neither does a
 * package_info-* file at the top, which the DataDog data set adds. Without a
 * package.json that is valid there are no facts, since npm would not install
 * such a package.
 *
 * Returns 0, or -1 when memory runs out.
 */
int package_facts(uint64_t *facts, const unsigned char *manifest, size_t len, const name_list *names);

/* Returns the name of fact number i for reports, such as "package.no_readme", or NULL past the last one. */
const char *fact_name(int i);

#endif
