#include "word_points.h"

#include "platform_names.h"

#include <string.h>

int is_point_word(const unsigned char *s, size_t n)
{
    static const char *const built_in[] = {"require", "module", "exports", "process", "console", "Buffer",
                                           "global", "window", "document"};
    if (n > 2 && s[0] == '"')
        return 1;
    for (size_t i = 0; i < sizeof built_in / sizeof built_in[0]; i++)
        if (strlen(built_in[i]) == n && memcmp(built_in[i], s, n) == 0)
            return 1;
    return is_platform_name(s, n);
}

/* Returns the place of the token s (n bytes) in the words of data, or data->count. */
static size_t find_word(const word_points_data *data, const unsigned char *s, size_t n)
{
    size_t low = 0, high = data->count;
    while (low < high) {
        size_t mid = low + (high - low) / 2;
        size_t len = strlen(data->words[mid]);
        int c = memcmp(s, data->words[mid], n < len ? n : len);
        if (c == 0 && len == n)
            return mid;
        if (c < 0 || (c == 0 && n < len))
            high = mid;
        else
            low = mid + 1;
    }
    return data->count;
}

void word_points_find(const word_points_data *data, const unsigned char *stream, size_t len, unsigned char *found)
{
    for (size_t i = 0; i < len;) {
        const unsigned char *space = memchr(stream + i, ' ', len - i);
        size_t n = space != NULL ? (size_t)(space - stream) - i : len - i;
        size_t at = n > 0 ? find_word(data, stream + i, n) : data->count;
        if (at < data->count)
            found[at] = 1;
        i += n + 1;
    }
}

double word_points_sum(const word_points_data *data, const unsigned char *found)
{
    double sum = 0;
    for (size_t i = 0; i < data->count; i++)
        if (found[i])
            sum += data->points[i];
    return sum;
}
