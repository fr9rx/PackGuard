#include "../../src/chunker.h"
#include "../../src/jsloads.h"

#include <stdio.h>
#include <stdlib.h>

/*
 * Prints one line per file that the JavaScript at argv[1] loads: "file" or
 * "cwd" for where its path starts, a space and the path. Exits with 1 when
 * something fails.
 */
int main(int argc, char **argv)
{
    load_list loads = {0};
    size_t len = 0;
    unsigned char *code = argc > 1 ? read_file(argv[1], &len) : NULL;
    if (code == NULL || find_loads(code, len, &loads) != 0)
        return 1;
    for (size_t i = 0; i < loads.count; i++)
        printf("%s %s\n", loads.items[i].from_cwd ? "cwd" : "file", loads.items[i].path);
    if (loads.too_many)
        printf("too many\n");
    free_loads(&loads);
    free(code);
    return 0;
}
