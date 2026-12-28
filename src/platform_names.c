#include "platform_names.h"

#include "jslex.h"
#include "normalise.h"

#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define TEXT_MAX    4096u
#define PROGRAM_MAX 64u

/* Returns 1 for an ASCII letter, otherwise 0. */
static int is_letter(unsigned char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

/* Returns 1 for a decimal digit, otherwise 0. */
static int is_digit(unsigned char c)
{
    return c >= '0' && c <= '9';
}

/* Returns 1 for a hexadecimal digit, otherwise 0. */
static int is_hex(unsigned char c)
{
    return is_digit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

/* Returns 1 for a byte that can be part of a name, otherwise 0. */
static int is_name_byte(unsigned char c)
{
    return is_letter(c) || is_digit(c) || c == '_' || c == '$';
}

/* Returns 1 for a blank, a tab or a line break, otherwise 0. */
static int is_blank(unsigned char c)
{
    return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

/* Returns c in lower case when it is an ASCII letter, otherwise c. */
static unsigned char lower(unsigned char c)
{
    return c >= 'A' && c <= 'Z' ? (unsigned char)(c + 32) : c;
}

/* Returns the word of the sorted list words that equals s (n bytes), or NULL. */
static const char *find_word(const char *const *words, size_t count, const unsigned char *s, size_t n)
{
    size_t low = 0, high = count;
    while (low < high) {
        size_t mid = low + (high - low) / 2;
        size_t len = strlen(words[mid]);
        int c = memcmp(s, words[mid], n < len ? n : len);
        if (c == 0 && len == n)
            return words[mid];
        if (c < 0 || (c == 0 && n < len))
            high = mid;
        else
            low = mid + 1;
    }
    return NULL;
}

int is_platform_name(const unsigned char *s, size_t n)
{
    return n >= 2 && n <= PLATFORM_NAME_MAX && find_word(platform_names, platform_name_count, s, n) != NULL;
}

int is_platform_global(const unsigned char *s, size_t n)
{
    return n >= 2 && n <= PLATFORM_NAME_MAX && find_word(platform_globals, platform_global_count, s, n) != NULL;
}

/*
 * Decodes the escapes of the string text s (n bytes) into text and returns how
 * many bytes it wrote, at most TEXT_MAX. Characters outside ASCII and zero
 * bytes become the byte 0x80, which no rule below accepts.
 */
static size_t read_text(const unsigned char *s, size_t n, unsigned char text[TEXT_MAX])
{
    size_t len = 0;
    for (size_t i = 0; i < n && len < TEXT_MAX;) {
        uint32_t code;
        i += js_read_char(s + i, n - i, &code);
        if (code != UINT32_MAX)
            text[len++] = code > 0 && code < 0x80 ? (unsigned char)code : 0x80;
    }
    return len;
}

/* Returns 1 when s (n bytes) starts with word, whatever the case of its letters; word is in lower case. */
static int starts_with(const unsigned char *s, size_t n, const char *word)
{
    size_t len = strlen(word);
    if (n < len)
        return 0;
    for (size_t i = 0; i < len; i++)
        if (lower(s[i]) != (unsigned char)word[i])
            return 0;
    return 1;
}

/* Returns the name of the built-in module that s (n bytes) names, or NULL. */
static const char *find_module(const unsigned char *s, size_t n)
{
    static const char scheme[] = "node:";
    size_t skip = sizeof scheme - 1;
    if (n > skip && memcmp(s, scheme, skip) == 0) {
        const char *name = find_word(platform_modules, platform_module_count, s + skip, n - skip);
        if (name != NULL)
            return name;
    }
    return n > 0 ? find_word(platform_modules, platform_module_count, s, n) : NULL;
}

/* Returns 1 when s (n bytes) is nothing, a port such as :80, or both followed by a path or a query, otherwise 0. */
static int is_address_end(const unsigned char *s, size_t n)
{
    size_t i = 0;
    if (n > 1 && s[0] == ':' && is_digit(s[1]))
        for (i = 1; i < n && is_digit(s[i]);)
            i++;
    return i == n || s[i] == '/' || s[i] == '?';
}

/* Returns 1 when s (n bytes) starts with a host name under one of the oldest general top-level domains, otherwise 0. */
static int is_host(const unsigned char *s, size_t n)
{
    static const char *const domains[] = {"com", "net", "org", "edu", "gov", "mil"};
    size_t end = 0, label = 0;
    for (; end < n && (is_letter(s[end]) || is_digit(s[end]) || s[end] == '-' || s[end] == '.'); end++) {
        if (s[end] != '.')
            continue;
        if (end == label || s[label] == '-' || s[end - 1] == '-')
            return 0;
        label = end + 1;
    }
    if (label == 0 || end - label != 3 || !is_address_end(s + end, n - end))
        return 0;
    for (size_t i = 0; i < sizeof domains / sizeof domains[0]; i++)
        if (starts_with(s + label, 3, domains[i]))
            return 1;
    return 0;
}

/* Returns 1 when s (n bytes) is a web address as string_token() describes it, otherwise 0. */
static int is_web_address(const unsigned char *s, size_t n)
{
    static const char *const schemes[] = {"http://", "https://", "ws://", "wss://", "ftp://"};
    for (size_t i = 0; i < sizeof schemes / sizeof schemes[0]; i++)
        if (starts_with(s, n, schemes[i]))
            return 1;
    return is_host(s, n);
}

/* Returns 1 when s (n bytes) is four numbers up to 255 with dots between them, then what an address may end in. */
static int is_ipv4(const unsigned char *s, size_t n)
{
    size_t i = 0;
    for (int part = 0; part < 4; part++) {
        unsigned value = 0;
        size_t first = i;
        while (i < n && is_digit(s[i]) && i - first < 3)
            value = value * 10 + (unsigned)(s[i++] - '0');
        if (i == first || value > 255)
            return 0;
        if (part < 3 && (i == n || s[i++] != '.'))
            return 0;
    }
    return is_address_end(s + i, n - i);
}

/* Returns 1 when s (n bytes) is an IPv6 address with a digit in it, with one gap (::) or all eight groups, otherwise 0. */
static int is_ipv6(const unsigned char *s, size_t n)
{
    size_t groups = 0, gaps = 0, digits = 0, i = 0;
    while (i < n) {
        size_t first = i;
        while (i < n && is_hex(s[i]) && i - first < 4)
            digits += is_digit(s[i++]);
        groups += i > first;
        if (i == n)
            break;
        if (s[i++] != ':')
            return 0;
        if (i < n && s[i] == ':') {
            gaps++;
            i++;
        } else if (i == n || i == first + 1) {
            return 0;
        }
    }
    return digits > 0 && ((gaps == 1 && groups < 8) || (gaps == 0 && groups == 8));
}

/* Returns 1 when the path part s (n bytes) is the name of a file or folder in which a tool keeps secrets, otherwise 0. */
static int is_secret_part(const unsigned char *s, size_t n)
{
    static const char *const names[] = {
        ".npmrc", ".yarnrc", ".yarnrc.yml", ".pypirc", ".netrc", "_netrc", ".git-credentials", ".ssh", "id_rsa",
        "id_dsa", "id_ecdsa", "id_ed25519", "authorized_keys", ".aws", ".azure", ".kube", ".docker", ".dockercfg",
        ".gnupg", ".pgpass", ".my.cnf", ".vault-token", ".terraformrc", ".bash_history", ".zsh_history",
        ".node_repl_history", ".env", "wallet.dat",
    };
    if (n > 5 && memcmp(s, ".env.", 5) == 0)
        return 1;
    for (size_t i = 0; i < sizeof names / sizeof names[0]; i++)
        if (strlen(names[i]) == n && memcmp(names[i], s, n) == 0)
            return 1;
    return 0;
}

/* Returns 1 when the path part s (n bytes) keeps secrets inside the folder that is the part before it, otherwise 0. */
static int is_secret_pair(const unsigned char *folder, size_t folder_len, const unsigned char *s, size_t n)
{
    static const char *const pairs[][2] = {
        {"etc", "passwd"}, {"etc", "shadow"}, {".config", "gcloud"}, {".config", "gh"}, {"Default", "Login"},
    };
    for (size_t i = 0; i < sizeof pairs / sizeof pairs[0]; i++)
        if (strlen(pairs[i][0]) == folder_len && memcmp(pairs[i][0], folder, folder_len) == 0
            && strlen(pairs[i][1]) == n && memcmp(pairs[i][1], s, n) == 0)
            return 1;
    return 0;
}

/* Returns 1 for a byte that ends a part of a path in running text, otherwise 0. */
static int ends_part(unsigned char c)
{
    return is_blank(c) || strchr("/\\'\"`=:,;()[]{}<>|&", c) != NULL;
}

/* Returns 1 when text (n bytes) holds the path of a secret, otherwise 0. */
static int has_secret_path(const unsigned char *text, size_t n)
{
    size_t folder = 0, folder_len = 0;
    for (size_t i = 0; i < n;) {
        size_t first = i;
        while (i < n && !ends_part(text[i]))
            i++;
        if (i > first && (is_secret_part(text + first, i - first)
                          || is_secret_pair(text + folder, folder_len, text + first, i - first)))
            return 1;
        folder = first;
        folder_len = i < n && (text[i] == '/' || text[i] == '\\') ? i - first : 0;
        i++;
    }
    return 0;
}

/*
 * Returns 1 when word (n bytes) names a known program, with or without .exe,
 * in any case and maybe after the path of its folder. *by_path is set when
 * the word cannot be anything else: when it ends in .exe, or its path starts
 * at the root and ends in a folder for programs.
 */
static int is_program(const unsigned char *word, size_t n, int *by_path)
{
    unsigned char name[PROGRAM_MAX];
    size_t start = n;
    while (start > 0 && word[start - 1] != '/' && word[start - 1] != '\\')
        start--;
    size_t len = n - start;
    int is_exe = len > 4 && starts_with(word + n - 4, 4, ".exe");
    if (is_exe)
        len -= 4;
    if (len == 0 || len > sizeof name)
        return 0;
    for (size_t i = 0; i < len; i++)
        name[i] = lower(word[start + i]);
    int in_folder = start > 1 && (word[0] == '/' || (n > 2 && is_letter(word[0]) && word[1] == ':'))
                    && ((start >= 5 && (starts_with(word + start - 5, 4, "/bin") || starts_with(word + start - 5, 4, "sbin")))
                        || (start >= 9 && starts_with(word + start - 9, 8, "system32")));
    *by_path = is_exe || in_folder;
    return (start == 0 || *by_path) && find_word(platform_programs, platform_program_count, name, len) != NULL;
}

/* Returns 1 when word (n bytes), found after a program, is what a command has and a sentence has not, otherwise 0. */
static int is_command_part(const unsigned char *word, size_t n)
{
    static const char *const operators[] = {"|", "||", "&", "&&", ";", ">", ">>", "<"};
    unsigned char next = n > 1 ? word[1] : 0;
    for (size_t i = 0; i < sizeof operators / sizeof operators[0]; i++)
        if (strlen(operators[i]) == n && memcmp(operators[i], word, n) == 0)
            return 1;
    switch (word[0]) {
    case '-':
        return is_letter(next) || (next == '-' && n > 2 && is_letter(word[2]));
    case '$':
        return is_letter(next) || next == '_' || next == '{' || next == '(';
    case '%':
        return n > 2 && word[n - 1] == '%';
    case '/':
    case '~':
        return n > 1;
    case '.':
        return next == '/' || next == '\\' || (next == '.' && n > 2 && (word[2] == '/' || word[2] == '\\'));
    default:
        return (n > 2 && is_letter(word[0]) && next == ':' && word[2] == '\\') || starts_with(word, n, "http://")
               || starts_with(word, n, "https://") || starts_with(word, n, "2>");
    }
}

/* Returns 1 when text (n bytes) is a shell command as string_token() describes it, otherwise 0. */
static int is_command(const unsigned char *text, size_t n)
{
    size_t i = 0;
    while (i < n && !is_blank(text[i]))
        i++;
    int by_path = 0;
    if (i == 0 || !is_program(text, i, &by_path))
        return 0;
    while (!by_path && i < n) {
        while (i < n && is_blank(text[i]))
            i++;
        size_t first = i;
        while (i < n && !is_blank(text[i]))
            i++;
        if (i > first && is_command_part(text + first, i - first))
            return 1;
    }
    return by_path;
}

const char *string_token(const unsigned char *s, size_t n, char buf[STRING_TOKEN_MAX])
{
    unsigned char room[TEXT_MAX];
    const unsigned char *text = room;
    size_t len = read_text(s, n, room);
    const char *module = find_module(text, len);
    if (module != NULL) {
        snprintf(buf, STRING_TOKEN_MAX, "\"%s\"", module);
        return buf;
    }
    while (len > 0 && is_blank(text[0])) {
        text++;
        len--;
    }
    while (len > 0 && is_blank(text[len - 1]))
        len--;
    if (is_web_address(text, len))
        return "\"WEB\"";
    if (has_secret_path(text, len))
        return "\"SECRET\"";
    if (is_ipv4(text, len) || is_ipv6(text, len))
        return "\"IP\"";
    return is_command(text, len) ? "\"CMD\"" : "S";
}

/*
 * Moves *at past one piece of a stream with fixed names: a label in quotes, a
 * whole name or another single byte. Returns the byte that stands for the
 * piece when names are hidden, or 0 when it stays as it is.
 */
static unsigned char next_piece(const unsigned char *stream, size_t len, size_t *at)
{
    size_t first = (*at)++;
    if (stream[first] == '"') {
        size_t end = *at;
        while (end < len && stream[end] != '"' && stream[end] != ' ')
            end++;
        if (end == *at || end == len || stream[end] != '"')
            return 0;
        *at = end + 1;
        return 'S';
    }
    if (!is_name_byte(stream[first]))
        return 0;
    while (*at < len && is_name_byte(stream[*at]))
        (*at)++;
    return is_platform_name(stream + first, *at - first) && !is_kept_name(stream + first, *at - first) ? 'I' : 0;
}

size_t plain_length(const unsigned char *stream, size_t len)
{
    size_t plain = 0;
    for (size_t i = 0; i < len;) {
        size_t first = i;
        plain += next_piece(stream, len, &i) != 0 ? 1 : i - first;
    }
    return plain;
}

size_t hide_fixed_names(unsigned char *stream, size_t len)
{
    size_t out = 0;
    for (size_t i = 0; i < len;) {
        size_t first = i;
        unsigned char hidden = next_piece(stream, len, &i);
        if (hidden != 0) {
            stream[out++] = hidden;
        } else {
            memmove(stream + out, stream + first, i - first);
            out += i - first;
        }
    }
    return out;
}
