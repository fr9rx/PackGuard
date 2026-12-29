#ifndef PACKGUARD_PLATFORM_NAMES_H
#define PACKGUARD_PLATFORM_NAMES_H

#include <stddef.h>

#define PLATFORM_NAME_MAX 40u
#define STRING_TOKEN_MAX  32u

extern const char *const platform_names[];
extern const size_t platform_name_count;
extern const char *const platform_globals[];
extern const size_t platform_global_count;
extern const char *const platform_modules[];
extern const size_t platform_module_count;
extern const char *const platform_programs[];
extern const size_t platform_program_count;

/*
 * Returns 1 when s (n bytes) is a name that Node or the browser fixes and that
 * tells what a program does: names from the network, files, processes and
 * commands, information about the computer, running code, and encoding and
 * decoding. Otherwise returns 0. The names come from
 * experiments/v20/scripts/choose_names.js, which reads them from Node and the
 * browser themselves. They mean this only where the author cannot choose the
 * name: as a property, a key or an imported name.
 */
int is_platform_name(const unsigned char *s, size_t n);

/*
 * Returns 1 when s (n bytes) is one of the names of is_platform_name() that
 * the platform defines as a global variable, such as fetch, so that it means
 * the same when it stands alone. Otherwise returns 0.
 */
int is_platform_global(const unsigned char *s, size_t n);

/*
 * Returns what the token streams write for a string literal whose source text
 * is s (n bytes, escapes not yet decoded) when platform names stay visible:
 *
 *   "child_process"  the name of a built-in module of Node, in double quotes
 *                    and without "node:" unless the module needs it
 *   "WEB"            a web address: http, https, ws, wss or ftp at the start,
 *                    or a bare host name under com, net, org, edu, gov or mil
 *   "SECRET"         text with the path of a file or folder in which a known
 *                    tool keeps keys, tokens or passwords, such as .npmrc
 *   "IP"             an IPv4 or IPv6 address
 *   "CMD"            a shell command: a program that Debian, Windows or Node
 *                    bring, with an option, path, variable, shell operator or
 *                    address after it, or a program given by its full path
 *   S                any other text
 *
 * The first that fits counts. Only the start of a long text is looked at. The
 * result is buf or a constant and holds nothing of the text but the name of a
 * module. No token stream has a double quote anywhere else.
 */
const char *string_token(const unsigned char *s, size_t n, char buf[STRING_TOKEN_MAX]);

/*
 * Returns how long the piece stream[0..len) of a token stream would be if
 * every platform name were hidden as I and every string written as S. Limits
 * on the length of a stream are meant for that length, because visible names
 * make the text longer but not the code.
 */
size_t plain_length(const unsigned char *stream, size_t len);

/*
 * Hides the visible names and strings of a stream in place, as plain_length()
 * describes, and returns its new length. A whole stream that ast_js_ex() wrote
 * with fixed names becomes exactly what ast_js() writes, so that code which
 * needs both reads the file only once.
 */
size_t hide_fixed_names(unsigned char *stream, size_t len);

#endif
