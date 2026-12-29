#include "archive.h"
#include "clean.h"
#include "jslex.h"
#include "jsparse.h"
#include "jsscope.h"
#include "normalise.h"
#include "package_text.h"
#include "platform.h"

#include <ctype.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define LINE_ROOM    4096u
#define FILE_MOST    ((size_t)3 << 20)
#define PACKAGE_MOST ((size_t)24 << 20)
#define TEXT_MOST    4096u
#define LONG_TEXT    200u
#define PASSES       5
#define DEEPEST      12
#define PROPS        1024u
#define BIT(a)       (UINT64_C(1) << (a))

#define ACTIONS(X)                                                                                                        \
    X(ENV_ALL) X(ENV_ONE) X(ENV_SECRET) X(HOST_ID) X(HOME) X(READ) X(LIST) X(GET) X(SEND) X(DNS) X(EXEC) X(EVAL)          \
    X(DYNLOAD) X(WRITE) X(CHMOD) X(DELETE) X(DECODE) X(ENCODE) X(CHARS) X(XOR) X(DECRYPT) X(ENCRYPT) X(TIMER)             \
    X(DETACHED) X(SOCKET) X(LISTEN) X(CLIPBOARD) X(KEYS) X(STORAGE) X(PAGE) X(REDIRECT) X(WALLET) X(SECRET_NAME)          \
    X(PLATFORM) X(SQLITE) X(CHAT) X(NO_CATCH) X(TEMP) X(SELF) X(SCREEN) X(T_CHAT) X(T_IP) X(T_CATCHER) X(T_FREE)          \
    X(T_PASTE) X(T_URL) X(T_BROWSER) X(T_WALLETS) X(T_SECRETS) X(T_CLOUD) X(T_AUTOSTART) X(T_SHELL) X(T_PROGRAM)          \
    X(T_LONG) X(T_WHOAMI) X(T_ADDRESS) X(T_CHAIN) X(T_LOCAL) X(T_NPM) X(T_HIDDEN)

#define AS_ENUM(name) name,
#define AS_TEXT(name) #name,

enum { ACTIONS(AS_ENUM) ACTION_COUNT };

static const char *const action_names[] = {ACTIONS(AS_TEXT)};

#define SINKS (BIT(SEND) | BIT(GET) | BIT(SOCKET) | BIT(WRITE) | BIT(EXEC) | BIT(CHAT) | BIT(DNS))

enum { M_NONE, M_GLOBAL, M_FS, M_CP, M_HTTP, M_WEB, M_OS, M_DNS, M_SOCKET, M_VM, M_CRYPTO, M_SQLITE, M_CHAT, M_CLIP, M_OTHER };

/* A module by name and what it is for. */
typedef struct {
    const char *name;
    int module;
} module_name;

static const module_name modules[] = {
    {"fs", M_FS}, {"fs/promises", M_FS}, {"fs-extra", M_FS}, {"graceful-fs", M_FS}, {"child_process", M_CP}, {"execa", M_CP},
    {"cross-spawn", M_CP}, {"shelljs", M_CP}, {"http", M_HTTP}, {"https", M_HTTP}, {"http2", M_HTTP},
    {"follow-redirects", M_HTTP}, {"axios", M_WEB}, {"node-fetch", M_WEB}, {"got", M_WEB}, {"request", M_WEB},
    {"request-promise", M_WEB}, {"request-promise-native", M_WEB}, {"superagent", M_WEB}, {"needle", M_WEB},
    {"undici", M_WEB}, {"cross-fetch", M_WEB}, {"isomorphic-fetch", M_WEB}, {"phin", M_WEB}, {"bent", M_WEB}, {"os", M_OS},
    {"dns", M_DNS}, {"dns/promises", M_DNS}, {"net", M_SOCKET}, {"tls", M_SOCKET}, {"dgram", M_SOCKET}, {"ws", M_SOCKET},
    {"socket.io-client", M_SOCKET}, {"vm", M_VM}, {"crypto", M_CRYPTO}, {"crypto-js", M_CRYPTO}, {"sqlite3", M_SQLITE},
    {"better-sqlite3", M_SQLITE}, {"sql.js", M_SQLITE}, {"discord.js", M_CHAT}, {"discord-webhook-node", M_CHAT},
    {"node-telegram-bot-api", M_CHAT}, {"telegraf", M_CHAT}, {"nodemailer", M_CHAT}, {"clipboardy", M_CLIP}};

/* A call by module and name, whether the name alone is enough, and the action it stands for. */
typedef struct {
    int module;
    const char *key;
    int any;
    int action;
} known_call;

static const known_call calls[] = {
    {M_FS, "readFile", 1, READ}, {M_FS, "readFileSync", 1, READ}, {M_FS, "createReadStream", 1, READ},
    {M_FS, "readJson", 0, READ}, {M_FS, "readJsonSync", 0, READ}, {M_FS, "readdir", 1, LIST}, {M_FS, "readdirSync", 1, LIST},
    {M_FS, "writeFile", 1, WRITE}, {M_FS, "writeFileSync", 1, WRITE}, {M_FS, "appendFile", 1, WRITE},
    {M_FS, "appendFileSync", 1, WRITE}, {M_FS, "createWriteStream", 1, WRITE}, {M_FS, "copyFile", 1, WRITE},
    {M_FS, "copyFileSync", 1, WRITE}, {M_FS, "chmod", 1, CHMOD}, {M_FS, "chmodSync", 1, CHMOD}, {M_FS, "unlink", 1, DELETE},
    {M_FS, "unlinkSync", 1, DELETE}, {M_FS, "rm", 0, DELETE}, {M_FS, "rmSync", 1, DELETE}, {M_FS, "rmdirSync", 1, DELETE},
    {M_CP, "", 0, EXEC}, {M_CP, "exec", 0, EXEC}, {M_CP, "execSync", 1, EXEC}, {M_CP, "spawn", 1, EXEC},
    {M_CP, "spawnSync", 1, EXEC}, {M_CP, "execFile", 1, EXEC}, {M_CP, "execFileSync", 1, EXEC}, {M_CP, "fork", 0, EXEC},
    {M_HTTP, "get", 0, GET}, {M_HTTP, "request", 0, SEND}, {M_WEB, "get", 0, GET}, {M_WEB, "post", 0, SEND},
    {M_WEB, "put", 0, SEND}, {M_WEB, "patch", 0, SEND}, {M_WEB, "request", 0, SEND}, {M_NONE, "sendBeacon", 1, SEND},
    {M_NONE, "ajax", 1, SEND}, {M_GLOBAL, "XMLHttpRequest", 0, SEND}, {M_GLOBAL, "WebSocket", 0, SOCKET},
    {M_OS, "hostname", 1, HOST_ID}, {M_OS, "userInfo", 1, HOST_ID}, {M_OS, "networkInterfaces", 1, HOST_ID},
    {M_OS, "homedir", 1, HOME}, {M_OS, "tmpdir", 1, TEMP}, {M_OS, "platform", 0, PLATFORM}, {M_OS, "arch", 0, PLATFORM},
    {M_OS, "release", 0, PLATFORM}, {M_OS, "type", 0, PLATFORM}, {M_OS, "cpus", 0, PLATFORM}, {M_OS, "totalmem", 0, PLATFORM},
    {M_GLOBAL, "eval", 0, EVAL}, {M_GLOBAL, "Function", 0, EVAL}, {M_NONE, "_compile", 1, EVAL},
    {M_NONE, "constructor", 1, EVAL}, {M_NONE, "runInThisContext", 1, EVAL}, {M_NONE, "runInNewContext", 1, EVAL},
    {M_GLOBAL, "setTimeout", 0, TIMER}, {M_GLOBAL, "setInterval", 0, TIMER}, {M_GLOBAL, "atob", 0, DECODE},
    {M_GLOBAL, "unescape", 0, DECODE}, {M_GLOBAL, "btoa", 0, ENCODE}, {M_NONE, "fromCharCode", 1, CHARS},
    {M_NONE, "fromCodePoint", 1, CHARS}, {M_NONE, "charCodeAt", 1, CHARS}, {M_CRYPTO, "createDecipheriv", 1, DECRYPT},
    {M_CRYPTO, "createDecipher", 1, DECRYPT}, {M_CRYPTO, "decrypt", 0, DECRYPT}, {M_CRYPTO, "createCipheriv", 1, ENCRYPT},
    {M_CRYPTO, "publicEncrypt", 1, ENCRYPT}, {M_CRYPTO, "encrypt", 0, ENCRYPT}, {M_NONE, "readText", 1, CLIPBOARD},
    {M_NONE, "writeText", 1, CLIPBOARD}, {M_NONE, "insertAdjacentHTML", 1, PAGE}, {M_NONE, "unref", 1, DETACHED},
    {M_NONE, "createServer", 1, LISTEN}, {M_NONE, "listen", 1, LISTEN}, {M_NONE, "signTransaction", 1, WALLET},
    {M_NONE, "sendTransaction", 1, WALLET}, {M_NONE, "signAllTransactions", 1, WALLET}, {M_NONE, "fromSecretKey", 1, WALLET},
    {M_NONE, "fromMnemonic", 1, WALLET}, {M_NONE, "mnemonicToSeedSync", 1, WALLET}, {M_NONE, "mnemonicToSeed", 1, WALLET}};

/* A piece of lower-case text and the action it stands for. */
typedef struct {
    const char *text;
    int action;
} known_text;

static const known_text texts[] = {
    {"discord.com/api/webhooks", T_CHAT}, {"discordapp.com/api/webhooks", T_CHAT}, {"api.telegram.org", T_CHAT},
    {"hooks.slack.com", T_CHAT}, {"trycloudflare.com", T_CATCHER}, {"ngrok", T_CATCHER}, {"webhook.site", T_CATCHER},
    {"requestbin", T_CATCHER}, {"pipedream.net", T_CATCHER}, {"oast.", T_CATCHER}, {"interact.sh", T_CATCHER},
    {"burpcollaborator", T_CATCHER}, {"requestcatcher", T_CATCHER}, {"beeceptor", T_CATCHER}, {"localtunnel", T_CATCHER},
    {"loca.lt", T_CATCHER}, {"serveo.net", T_CATCHER}, {"canarytokens", T_CATCHER}, {"mocky.io", T_CATCHER},
    {".vercel.app", T_FREE}, {".onrender.com", T_FREE}, {".railway.app", T_FREE}, {".workers.dev", T_FREE},
    {".herokuapp.com", T_FREE}, {".netlify.app", T_FREE}, {".glitch.me", T_FREE}, {".repl.co", T_FREE},
    {".firebaseio.com", T_FREE}, {".upstash.io", T_FREE}, {".supabase.co", T_FREE}, {".web.app", T_FREE},
    {".pages.dev", T_FREE}, {".fly.dev", T_FREE}, {".ts.net", T_FREE}, {".duckdns.org", T_FREE}, {".000webhostapp", T_FREE},
    {"script.google.com", T_FREE}, {"pastebin.com", T_PASTE}, {"raw.githubusercontent.com", T_PASTE},
    {"gist.github", T_PASTE}, {"rentry.co", T_PASTE}, {"jsonkeeper", T_PASTE}, {"npoint.io", T_PASTE},
    {"jsonbin", T_PASTE}, {"cdn.discordapp.com", T_PASTE}, {"transfer.sh", T_PASTE}, {"file.io", T_PASTE},
    {"gofile.io", T_PASTE}, {"dropbox", T_PASTE}, {"/ipfs/", T_PASTE}, {"hastebin", T_PASTE}, {"catbox.moe", T_PASTE},
    {"login data", T_BROWSER}, {"local extension settings", T_BROWSER}, {"local state", T_BROWSER},
    {"user data", T_BROWSER}, {"leveldb", T_BROWSER}, {"bravesoftware", T_BROWSER}, {"logins.json", T_BROWSER},
    {"key4.db", T_BROWSER}, {"library/keychains", T_BROWSER}, {"exodus", T_WALLETS}, {"metamask", T_WALLETS},
    {"nkbihfbeogaeaoehlefnkodbefgpgknn", T_WALLETS}, {"bfnaelmomeimhlpmgjnjophhpkkoljpa", T_WALLETS},
    {".config/solana", T_WALLETS}, {"wallet.dat", T_WALLETS}, {"electrum", T_WALLETS}, {"atomic/local storage", T_WALLETS},
    {"keystore", T_WALLETS}, {".ssh", T_SECRETS}, {"id_rsa", T_SECRETS}, {".aws", T_SECRETS}, {".npmrc", T_SECRETS},
    {"/etc/passwd", T_SECRETS}, {"/etc/shadow", T_SECRETS}, {".kube/config", T_SECRETS}, {".docker/config", T_SECRETS},
    {".git-credentials", T_SECRETS}, {".netrc", T_SECRETS}, {".bash_history", T_SECRETS}, {".zsh_history", T_SECRETS},
    {"npm_token", T_SECRETS}, {"github_token", T_SECRETS}, {"aws_secret", T_SECRETS}, {"169.254.169.254", T_CLOUD},
    {"169.254.170.2", T_CLOUD}, {"100.100.100.200", T_CLOUD}, {"metadata.google.internal", T_CLOUD},
    {"security-credentials", T_CLOUD}, {".bashrc", T_AUTOSTART}, {".zshrc", T_AUTOSTART}, {".profile", T_AUTOSTART},
    {"launchagents", T_AUTOSTART}, {"crontab", T_AUTOSTART}, {"currentversion\\run", T_AUTOSTART},
    {"start menu\\programs\\startup", T_AUTOSTART}, {"systemctl", T_AUTOSTART}, {"schtasks", T_AUTOSTART},
    {"/etc/systemd", T_AUTOSTART}, {"curl ", T_SHELL}, {"wget ", T_SHELL}, {"powershell", T_SHELL}, {"cmd.exe", T_SHELL},
    {"/bin/sh", T_SHELL}, {"/bin/bash", T_SHELL}, {"bash -c", T_SHELL}, {"chmod +x", T_SHELL}, {"node -e", T_SHELL},
    {"| sh", T_SHELL}, {"| bash", T_SHELL}, {"cmd /c", T_SHELL}, {"start /b", T_SHELL}, {"ipify", T_WHOAMI},
    {"ipinfo.io", T_WHOAMI}, {"ip-api.com", T_WHOAMI}, {"ifconfig.me", T_WHOAMI}, {"icanhazip", T_WHOAMI},
    {"ipapi.co", T_WHOAMI}, {"checkip.amazonaws", T_WHOAMI}, {"etherscan", T_CHAIN}, {"trongrid", T_CHAIN},
    {"bsc-dataseed", T_CHAIN}, {"mainnet-beta.solana", T_CHAIN}, {"infura.io", T_CHAIN}, {"aptoslabs", T_CHAIN},
    {"eth_call", T_CHAIN}, {"eth_sendtransaction", T_CHAIN}, {"eth_requestaccounts", T_CHAIN},
    {"registry.npmjs.org", T_NPM}, {"localhost", T_LOCAL}, {"127.0.0.1", T_LOCAL}, {"package.json", SELF}};

static const char *const endings[] = {".exe", ".bat", ".ps1", ".vbs", ".scr", ".dll", ".cmd", ".msi", ".sh", ".node", ".jar", ".hta", NULL};
static const char *const secret_words[] = {"token", "secret", "passw", "api_key", "apikey", "private", "credential", "mnemonic", "npm_config__auth", NULL};
static const char *const key_names[] = {"secretkey", "privatekey", "private_key", "mnemonic", "seedphrase", "seed_phrase", "passphrase", "keypair", "password", NULL};

/* What an expression names: a module and one of its members, or a global and a member of that. */
typedef struct {
    int module;
    const unsigned char *object;
    size_t object_len;
    const unsigned char *key;
    size_t key_len;
} thing;

/* The map of one file: its tree and names, what flows through nodes, names, functions and this.x, and what it does. */
typedef struct {
    const unsigned char *src;
    const js_node *nodes;
    js_names names;
    uint64_t *flow;
    uint64_t *texts;
    uint64_t *returned;
    uint8_t *loaded;
    uint64_t *held;
    thing *means;
    uint32_t *function;
    uint64_t props[PROPS];
    uint64_t actions;
    uint64_t at_load;
    uint64_t edges[ACTION_COUNT];
    int changed;
} file_map;

/* One package: its line and what came out of it, one part per file. */
typedef struct {
    char *line;
    char *out;
    size_t len;
    size_t cap;
    int failed;
} map_job;

/* All packages, which the threads work through one after another. */
typedef struct {
    map_job *jobs;
    size_t count;
    atomic_size_t next;
} map_batch;

/* Returns 1 when the len bytes at s are the word text, otherwise 0. */
static int is_word(const unsigned char *s, size_t len, const char *text)
{
    return s != NULL && strlen(text) == len && memcmp(s, text, len) == 0;
}

/* Returns 1 when one of the words of list stands in the len bytes at s, whatever their case, or equals them with whole set. */
static int has_word(const unsigned char *s, size_t len, const char *const *list, int whole)
{
    char low[64];
    if (len == 0 || len >= sizeof low)
        return 0;
    for (size_t i = 0; i < len; i++)
        low[i] = (char)tolower(s[i]);
    low[len] = '\0';
    for (; *list != NULL; list++)
        if (whole ? strcmp(low, *list) == 0 : strstr(low, *list) != NULL)
            return 1;
    return 0;
}

/* Returns the module that the name of len bytes at s stands for. */
static int module_of(const unsigned char *s, size_t len)
{
    if (len > 5 && memcmp(s, "node:", 5) == 0) {
        s += 5;
        len -= 5;
    }
    for (size_t i = 0; i < sizeof modules / sizeof *modules; i++)
        if (is_word(s, len, modules[i].name))
            return modules[i].module;
    return M_OTHER;
}

/* Returns 1 when host, a lower-case text, begins with a plain public IPv4 address, otherwise 0. */
static int is_public_ip(const char *host)
{
    unsigned a, b, c, d;
    int used = 0;
    if (sscanf(host, "%3u.%3u.%3u.%3u%n", &a, &b, &c, &d, &used) != 4 || used == 0 || a > 255 || b > 255 || c > 255 || d > 255)
        return 0;
    return a != 0 && a != 10 && a != 127 && !(a == 192 && b == 168) && !(a == 172 && b >= 16 && b < 32) && !(a == 169 && b == 254)
           && !(a == 100 && b == 100);
}

/* Returns the kinds of text that the len bytes at s, the content of a string, belong to. */
static uint64_t kinds_of_text(const unsigned char *s, size_t len)
{
    char low[TEXT_MOST + 1];
    uint64_t kinds = 0;
    size_t n = len < TEXT_MOST ? len : TEXT_MOST;
    if (len < 4)
        return 0;
    for (size_t i = 0; i < n; i++)
        low[i] = s[i] == '\0' ? ' ' : (char)tolower(s[i]);
    low[n] = '\0';
    for (size_t i = 0; i < sizeof texts / sizeof *texts; i++)
        if (strstr(low, texts[i].text) != NULL)
            kinds |= BIT(texts[i].action);
    const char *url = strstr(low, "://");
    if (url != NULL && url - low >= 2 && url - low < 200) {
        kinds |= is_public_ip(url + 3) ? BIT(T_IP) : 0;
        if (!(kinds & (BIT(T_IP) | BIT(T_CHAT) | BIT(T_CATCHER) | BIT(T_FREE) | BIT(T_PASTE) | BIT(T_LOCAL) | BIT(T_NPM) | BIT(T_CLOUD))))
            kinds |= BIT(T_URL);
    } else if (is_public_ip(low)) {
        kinds |= BIT(T_IP);
    }
    for (const char *const *end = endings; *end != NULL && n < 200; end++)
        if (n > strlen(*end) && strcmp(low + n - strlen(*end), *end) == 0)
            kinds |= BIT(T_PROGRAM);
    if (len == 42 && low[0] == '0' && low[1] == 'x' && strspn(low + 2, "0123456789abcdef") == 40)
        kinds |= BIT(T_ADDRESS);
    if ((len == 42 && memcmp(low, "bc1", 3) == 0) || (len == 34 && s[0] == 'T' && strspn(low, "0123456789abcdefghijklmnopqrstuvwxyz") == 34))
        kinds |= BIT(T_ADDRESS);
    if (len >= LONG_TEXT && strspn(low, "0123456789abcdefghijklmnopqrstuvwxyz+/=_-") == n)
        kinds |= BIT(T_LONG);
    return kinds;
}

/* Returns the kinds of text of the string or template piece at node n, also of what it hides in base64 or hex. */
static uint64_t text_at(const file_map *m, uint32_t n)
{
    const js_node *node = &m->nodes[n];
    size_t cut = node->type == JS_LITERAL ? 1 : 0, len = node->end - node->start;
    if (len < 2 * cut + 4)
        return 0;
    const unsigned char *s = m->src + node->start + cut;
    len -= 2 * cut;
    uint64_t kinds = kinds_of_text(s, len);
    unsigned char *hidden;
    size_t hidden_len;
    if (len >= 16 && decode_payload(s, len, 0, &hidden, &hidden_len)) {
        kinds |= BIT(T_HIDDEN) | kinds_of_text(hidden, hidden_len);
        free(hidden);
    }
    return kinds;
}

/* Stores the text of the name or fixed string at node n in *s and returns its length, or returns 0 when it is neither. */
static size_t name_at(const file_map *m, uint32_t n, const unsigned char **s)
{
    const js_node *node = &m->nodes[n];
    if (node->type == JS_IDENTIFIER) {
        *s = m->src + node->start;
        return node->end - node->start;
    }
    if (node->type == JS_LITERAL && node->op == JS_LIT_STRING && node->end - node->start > 2) {
        *s = m->src + node->start + 1;
        return node->end - node->start - 2;
    }
    return 0;
}

/* Returns child number i of node n, or 0 when it has fewer. */
static uint32_t child_at(const file_map *m, uint32_t n, int i)
{
    uint32_t child = m->nodes[n].first;
    while (child != 0 && i-- > 0)
        child = m->nodes[child].next;
    return child;
}

/* Returns 1 when node n is a function of any kind, otherwise 0. */
static int is_function(const file_map *m, uint32_t n)
{
    unsigned type = m->nodes[n].type;
    return type == JS_FUNCTION_DECLARATION || type == JS_FUNCTION_EXPRESSION || type == JS_ARROW_FUNCTION_EXPRESSION;
}

/* Returns the member key of what, a module or a global, as a thing of its own. */
static thing member_of(thing what, const unsigned char *key, size_t len)
{
    static const char *const same[] = {"default", "promises", "create", "extend", "defaults", NULL};
    static const char *const whole[] = {"globalthis", "window", "global", "self", NULL};
    if (what.module == M_NONE)
        return (thing){M_NONE, NULL, 0, key, len};
    if (what.module != M_GLOBAL)
        return has_word(key, len, same, 1) ? what : (thing){what.module, NULL, 0, key, len};
    if (what.object == NULL && has_word(what.key, what.key_len, whole, 1))
        return (thing){M_GLOBAL, NULL, 0, key, len};
    return (thing){M_GLOBAL, what.key, what.key_len, key, len};
}

/* Returns what the expression at node n names, looking at most depth steps deep. */
static thing thing_of(const file_map *m, uint32_t n, int depth)
{
    const js_node *node = &m->nodes[n];
    const unsigned char *s = NULL;
    size_t len;
    if (n == 0 || depth == 0)
        return (thing){0};
    switch (node->type) {
    case JS_IDENTIFIER:
        if (m->names.binding[n] != 0)
            return m->means[m->names.binding[n]];
        return (thing){M_GLOBAL, NULL, 0, m->src + node->start, node->end - node->start};
    case JS_MEMBER_EXPRESSION:
        if ((node->flags & JS_COMPUTED) && m->nodes[node->last].type != JS_LITERAL)
            return (thing){0};
        len = name_at(m, node->last, &s);
        return member_of(thing_of(m, node->first, depth - 1), s, len);
    case JS_SEQUENCE_EXPRESSION:
    case JS_ASSIGNMENT_EXPRESSION:
        return thing_of(m, node->last, depth - 1);
    case JS_AWAIT_EXPRESSION:
    case JS_CHAIN_EXPRESSION:
        return thing_of(m, node->first, depth - 1);
    case JS_IMPORT_EXPRESSION:
        len = name_at(m, node->first, &s);
        return len != 0 && m->nodes[node->first].type == JS_LITERAL ? (thing){.module = module_of(s, len)} : (thing){0};
    case JS_CALL_EXPRESSION: {
        uint32_t arg = child_at(m, n, 1);
        thing callee = thing_of(m, node->first, depth - 1);
        if (arg != 0 && callee.module == M_GLOBAL && is_word(callee.key, callee.key_len, "require") && m->nodes[arg].type == JS_LITERAL) {
            len = name_at(m, arg, &s);
            return (thing){.module = len != 0 ? module_of(s, len) : M_NONE};
        }
        if (callee.module == M_WEB && callee.key_len == 0)
            return callee;
        thing inner = arg != 0 && m->nodes[arg].type != JS_IDENTIFIER ? thing_of(m, arg, depth - 1) : (thing){0};
        return inner.module > M_GLOBAL && inner.key_len == 0 ? inner : (thing){0};
    }
    default:
        return (thing){0};
    }
}

/* Lets every name that the pattern at node n declares or writes mean its member of what. */
static void name_things(file_map *m, uint32_t n, thing what, int depth)
{
    const js_node *node = &m->nodes[n];
    if (n == 0 || depth == 0)
        return;
    if (node->type == JS_IDENTIFIER && m->names.binding[n] != 0) {
        if (what.module != M_NONE)
            m->means[m->names.binding[n]] = what;
    } else if (node->type == JS_ASSIGNMENT_PATTERN) {
        name_things(m, node->first, what, depth - 1);
    } else if (node->type == JS_OBJECT_PATTERN && what.module != M_NONE) {
        for (uint32_t c = node->first; c != 0; c = m->nodes[c].next) {
            const unsigned char *s;
            size_t len = m->nodes[c].type == JS_PROPERTY ? name_at(m, m->nodes[c].first, &s) : 0;
            if (len != 0)
                name_things(m, m->nodes[c].last, member_of(what, s, len), depth - 1);
        }
    }
}

/* Finds out what the names of the file mean: modules, their members, globals and functions of the file. */
static void find_meanings(file_map *m)
{
    for (int round = 0; round < 2; round++) {
        for (uint32_t i = 0; i < m->names.node_count; i++) {
            uint32_t n = m->names.order[i];
            const js_node *node = &m->nodes[n];
            if (n == 0)
                continue;
            if ((node->type == JS_VARIABLE_DECLARATOR || (node->type == JS_ASSIGNMENT_EXPRESSION && node->op == P_ASSIGN))
                && node->first != node->last) {
                uint32_t b = m->nodes[node->first].type == JS_IDENTIFIER ? m->names.binding[node->first] : 0;
                name_things(m, node->first, thing_of(m, node->last, DEEPEST), DEEPEST);
                if (b != 0 && is_function(m, node->last))
                    m->function[b] = node->last;
            } else if (node->type == JS_FUNCTION_DECLARATION && (node->flags & JS_HAS_NAME) && m->names.binding[node->first] != 0) {
                m->function[m->names.binding[node->first]] = n;
            } else if (node->type == JS_IMPORT_DECLARATION) {
                const unsigned char *s = NULL;
                size_t len = 0;
                for (uint32_t c = node->first; c != 0; c = m->nodes[c].next)
                    if (m->nodes[c].type == JS_LITERAL)
                        len = name_at(m, c, &s);
                thing what = {.module = len != 0 ? module_of(s, len) : M_OTHER};
                for (uint32_t c = node->first; c != 0; c = m->nodes[c].next) {
                    if (m->nodes[c].type == JS_IMPORT_DEFAULT_SPECIFIER || m->nodes[c].type == JS_IMPORT_NAMESPACE_SPECIFIER)
                        name_things(m, m->nodes[c].first, what, DEEPEST);
                    else if (m->nodes[c].type == JS_IMPORT_SPECIFIER && (len = name_at(m, m->nodes[c].first, &s)) != 0)
                        name_things(m, m->nodes[c].last, member_of(what, s, len), DEEPEST);
                }
            }
        }
    }
}

/* Adds flow to *into and notes when that changed it. */
static void pour(file_map *m, uint64_t *into, uint64_t flow)
{
    if (flow & ~*into) {
        *into |= flow;
        m->changed = 1;
    }
}

/* Adds flow to every name in the pattern at node n. */
static void pour_names(file_map *m, uint32_t n, uint64_t flow)
{
    if (n == 0 || flow == 0)
        return;
    for (uint32_t i = m->names.low[n]; i <= m->names.rank[n]; i++) {
        uint32_t x = m->names.order[i];
        if (m->nodes[x].type == JS_IDENTIFIER && m->names.binding[x] != 0)
            pour(m, &m->held[m->names.binding[x]], flow);
    }
}

/* Returns the function that the expression at node n is or names, or 0. */
static uint32_t function_at(const file_map *m, uint32_t n)
{
    if (is_function(m, n))
        return n;
    return m->nodes[n].type == JS_IDENTIFIER ? m->function[m->names.binding[n]] : 0;
}

/* Returns 1 when node n runs as soon as the file is loaded, as far as the calls in it show, otherwise 0. */
static int runs_at_load(const file_map *m, uint32_t n)
{
    uint32_t f = js_function_around(&m->names, n);
    return f == 0 || m->loaded[f];
}

/* Notes that node n does every action of what, and that everything in flow goes into it. */
static void act(file_map *m, uint32_t n, uint64_t what, uint64_t flow)
{
    if (what == 0)
        return;
    m->actions |= what;
    if (runs_at_load(m, n))
        m->at_load |= what;
    for (int a = 0; a < ACTION_COUNT; a++)
        if (flow & BIT(a))
            m->edges[a] |= what & ~BIT(a);
}

/* Returns the name node at the bottom of a chain of members such as a.b.c, or 0. */
static uint32_t bottom_of(const file_map *m, uint32_t n)
{
    while (n != 0 && (m->nodes[n].type == JS_MEMBER_EXPRESSION || m->nodes[n].type == JS_CHAIN_EXPRESSION))
        n = m->nodes[n].first;
    return n;
}

/* Returns the place of the property at node n of this.x among the properties of the file. */
static uint64_t *prop_at(file_map *m, uint32_t n)
{
    uint32_t h = 2166136261u;
    for (uint32_t i = m->nodes[n].start; i < m->nodes[n].end; i++)
        h = (h ^ m->src[i]) * 16777619u;
    return &m->props[h % PROPS];
}

/* Returns 1 when an argument from node arg on is an object with a property that makes a request send something. */
static int sends_data(const file_map *m, uint32_t arg)
{
    static const char *const words[] = {"method", "body", "data", "form", "formdata", "json", NULL};
    for (; arg != 0; arg = m->nodes[arg].next)
        for (uint32_t c = m->nodes[arg].type == JS_OBJECT_EXPRESSION ? m->nodes[arg].first : 0; c != 0; c = m->nodes[c].next) {
            const unsigned char *s;
            size_t len = m->nodes[c].type == JS_PROPERTY ? name_at(m, m->nodes[c].first, &s) : 0;
            if (len != 0 && has_word(s, len, words, 1))
                return 1;
        }
    return 0;
}

/* Returns 1 when one of the arguments from node arg on is one of the words of list as a string, otherwise 0. */
static int has_argument(const file_map *m, uint32_t arg, const char *const *list)
{
    for (; arg != 0; arg = m->nodes[arg].next) {
        const unsigned char *s;
        size_t len = m->nodes[arg].type == JS_LITERAL ? name_at(m, arg, &s) : 0;
        if (len != 0 && has_word(s, len, list, 1))
            return 1;
    }
    return 0;
}

/* Returns the actions that the call or new expression at node n stands for. */
static uint64_t actions_of_call(const file_map *m, uint32_t n)
{
    static const char *const codings[] = {"base64", "hex", "base64url", NULL};
    static const char *const typing[] = {"keydown", "keypress", "keyup", "input", "paste", NULL};
    static const char *const loaders[] = {"script", "iframe", NULL};
    uint32_t callee = m->nodes[n].first, arg = child_at(m, n, 1);
    const unsigned char *key = NULL;
    size_t len = 0;
    if (callee == 0)
        return 0;
    thing what = thing_of(m, callee, DEEPEST);
    if (m->nodes[callee].type == JS_MEMBER_EXPRESSION)
        len = name_at(m, m->nodes[callee].last, &key);
    if (what.module == M_WEB && what.key_len == 0)
        return sends_data(m, arg) ? BIT(SEND) : BIT(GET);
    if (what.module == M_GLOBAL && what.object == NULL && is_word(what.key, what.key_len, "fetch"))
        return sends_data(m, arg) ? BIT(SEND) : BIT(GET);
    if (what.module == M_DNS || what.module == M_SOCKET || what.module == M_SQLITE || what.module == M_CHAT || what.module == M_CLIP)
        return BIT(what.module == M_DNS ? DNS : what.module == M_SOCKET ? SOCKET : what.module == M_SQLITE ? SQLITE
                   : what.module == M_CHAT ? CHAT : CLIPBOARD);
    if (what.module == M_VM)
        return BIT(EVAL);
    if (what.module == M_GLOBAL && what.object == NULL && is_word(what.key, what.key_len, "require"))
        return arg != 0 && m->nodes[arg].type != JS_LITERAL ? BIT(DYNLOAD) : 0;
    if (is_word(what.object, what.object_len, "Buffer") || is_word(what.key, what.key_len, "Buffer"))
        return has_argument(m, arg, codings) ? BIT(DECODE) : 0;
    if (is_word(key, len, "toString"))
        return has_argument(m, arg, codings) ? BIT(ENCODE) : 0;
    if (is_word(key, len, "addEventListener") || is_word(key, len, "on"))
        return has_argument(m, arg, typing) ? BIT(KEYS) : 0;
    if (is_word(key, len, "createElement"))
        return has_argument(m, arg, loaders) ? BIT(PAGE) : 0;
    if (is_word(what.object, what.object_len, "document") && (is_word(key, len, "write") || is_word(key, len, "writeln")))
        return BIT(PAGE);
    if (is_word(what.object, what.object_len, "location") || (is_word(key, len, "open") && what.module == M_GLOBAL))
        return BIT(REDIRECT);
    for (size_t i = 0; i < sizeof calls / sizeof *calls; i++) {
        const known_call *c = &calls[i];
        if (c->module == what.module && what.object == NULL && c->module != M_NONE && is_word(what.key != NULL ? what.key : (const unsigned char *)"", what.key_len, c->key))
            return BIT(c->action);
        if (c->any && len != 0 && is_word(key, len, c->key) && (c->action != EVAL || arg != 0))
            return BIT(c->action);
    }
    return 0;
}

/* Returns the actions that reading the name or member at node n stands for. */
static uint64_t actions_of_name(const file_map *m, uint32_t n)
{
    const js_node *node = &m->nodes[n];
    uint32_t around = m->names.parent[n];
    const unsigned char *key = NULL;
    size_t len = name_at(m, node->type == JS_MEMBER_EXPRESSION ? node->last : n, &key);
    uint64_t found = has_word(key, len, key_names, 1) ? BIT(SECRET_NAME) : 0;
    if (node->type == JS_IDENTIFIER && m->names.binding[n] != 0 && m->means[m->names.binding[n]].module != M_GLOBAL)
        return found;
    thing what = thing_of(m, n, DEEPEST);
    if (what.module != M_GLOBAL)
        return found | (is_word(key, len, "userAgent") || is_word(key, len, "innerWidth") ? BIT(SCREEN) : 0);
    if (is_word(what.object, what.object_len, "process") && is_word(what.key, what.key_len, "env")) {
        if (m->nodes[around].type == JS_MEMBER_EXPRESSION && m->nodes[around].first == n) {
            const unsigned char *name;
            size_t size = (m->nodes[around].flags & JS_COMPUTED) && m->nodes[m->nodes[around].last].type != JS_LITERAL
                              ? 0 : name_at(m, m->nodes[around].last, &name);
            static const char *const homes[] = {"home", "userprofile", "appdata", "localappdata", NULL};
            if (size != 0 && has_word(name, size, homes, 1))
                return BIT(HOME);
            return size != 0 && has_word(name, size, secret_words, 0) ? BIT(ENV_SECRET) : BIT(ENV_ONE);
        }
        int taken_apart = m->nodes[around].type == JS_VARIABLE_DECLARATOR && m->nodes[m->nodes[around].first].type == JS_OBJECT_PATTERN;
        return m->nodes[around].type == JS_ASSIGNMENT_EXPRESSION || taken_apart ? BIT(ENV_ONE) : BIT(ENV_ALL);
    }
    if (is_word(what.object, what.object_len, "process") && (is_word(key, len, "platform") || is_word(key, len, "arch")))
        found |= BIT(PLATFORM);
    if (is_word(what.object, what.object_len, "document") && is_word(key, len, "cookie"))
        found |= BIT(STORAGE);
    if (what.object == NULL && (is_word(key, len, "localStorage") || is_word(key, len, "sessionStorage")))
        found |= BIT(STORAGE);
    if (what.object == NULL && (is_word(key, len, "ethereum") || is_word(key, len, "solana") || is_word(key, len, "tronWeb")))
        found |= BIT(WALLET);
    if (is_word(key, len, "userAgent") || is_word(key, len, "innerWidth"))
        found |= BIT(SCREEN);
    if (what.object == NULL && is_word(key, len, "__filename"))
        found |= BIT(SELF);
    return found;
}

/* Works out the call or new expression at node n: what it does, what goes into it, and what reaches the functions around it. */
static uint64_t flow_of_call(file_map *m, uint32_t n)
{
    static const char *const fillers[] = {"push", "append", "set", "write", "end", "send", "add", "unshift", "update", "emit", "assign", NULL};
    uint32_t callee = m->nodes[n].first;
    if (callee == 0)
        return 0;
    uint64_t own = actions_of_call(m, n), args = 0, object = m->flow[callee], back = 0;
    uint32_t f = function_at(m, callee);
    int now = runs_at_load(m, n), i = 0;
    for (uint32_t a = m->nodes[callee].next; a != 0; a = m->nodes[a].next)
        args |= m->flow[a];
    act(m, n, own, args | object);
    for (uint32_t a = m->nodes[callee].next; a != 0; a = m->nodes[a].next, i++) {
        uint32_t g = function_at(m, a);
        if (f != 0)
            pour_names(m, child_at(m, f, i + (m->nodes[f].flags & JS_HAS_NAME ? 1 : 0)), m->flow[a]);
        if (g == 0)
            continue;
        for (uint32_t p = m->nodes[g].first; p != 0 && m->nodes[p].next != 0; p = m->nodes[p].next)
            pour_names(m, p, own | args | object);
        if (now && !m->loaded[g])
            m->loaded[g] = m->changed = 1;
        back |= m->returned[g];
    }
    if (f != 0) {
        back |= m->returned[f];
        if (now && !m->loaded[f])
            m->loaded[f] = m->changed = 1;
    }
    if (m->nodes[callee].type == JS_MEMBER_EXPRESSION) {
        const unsigned char *key;
        size_t len = name_at(m, m->nodes[callee].last, &key);
        uint32_t bottom = bottom_of(m, callee);
        if (len != 0 && has_word(key, len, fillers, 1)) {
            for (int a = 0; a < ACTION_COUNT; a++)
                if (args & BIT(a))
                    m->edges[a] |= object & SINKS & ~BIT(a);
            if (m->nodes[bottom].type == JS_IDENTIFIER && m->names.binding[bottom] != 0)
                pour(m, &m->held[m->names.binding[bottom]], args);
        }
    }
    return own | args | object | back;
}

/* Works out the assignment at node n and returns what flows through it. */
static uint64_t flow_of_assignment(file_map *m, uint32_t n)
{
    uint32_t left = m->nodes[n].first, right = m->nodes[n].last;
    uint64_t flow = m->flow[right];
    if (m->nodes[n].op == P_BIT_XOR_ASSIGN) {
        act(m, n, BIT(XOR), flow | m->flow[left]);
        flow |= BIT(XOR);
    }
    if (m->nodes[left].type != JS_MEMBER_EXPRESSION) {
        pour_names(m, left, flow);
        return flow;
    }
    const unsigned char *key;
    size_t len = name_at(m, m->nodes[left].last, &key);
    uint32_t bottom = bottom_of(m, left);
    if (len != 0 && (is_word(key, len, "innerHTML") || is_word(key, len, "outerHTML") || is_word(key, len, "src")))
        act(m, n, BIT(PAGE), flow);
    if (len != 0 && (is_word(key, len, "location") || (is_word(key, len, "href") && m->nodes[m->nodes[left].first].type != JS_THIS_EXPRESSION)))
        act(m, n, BIT(REDIRECT), flow);
    if (m->nodes[bottom].type == JS_THIS_EXPRESSION)
        pour(m, prop_at(m, m->nodes[left].last), flow);
    else if (m->nodes[bottom].type == JS_IDENTIFIER && m->names.binding[bottom] != 0)
        pour(m, &m->held[m->names.binding[bottom]], flow);
    return flow;
}

/* Returns what flows out of node n, whose children are done, and notes what it does. */
static uint64_t flow_of(file_map *m, uint32_t n)
{
    const js_node *node = &m->nodes[n];
    uint64_t all = 0, own;
    for (uint32_t c = node->first; c != 0; c = m->nodes[c].next)
        all |= m->flow[c];
    switch (node->type) {
    case JS_LITERAL:
    case JS_TEMPLATE_ELEMENT:
        act(m, n, m->texts[n], 0);
        return m->texts[n];
    case JS_IDENTIFIER:
        if (m->names.use[n] != USE_READ)
            return 0;
        own = actions_of_name(m, n);
        act(m, n, own, 0);
        return own | m->held[m->names.binding[n]];
    case JS_MEMBER_EXPRESSION: {
        const unsigned char *key;
        size_t len = name_at(m, node->last, &key);
        own = actions_of_name(m, n);
        act(m, n, own, 0);
        if (is_word(key, len, "length"))
            return 0;
        if (m->nodes[node->first].type == JS_THIS_EXPRESSION)
            all |= *prop_at(m, node->last);
        return own | all;
    }
    case JS_CALL_EXPRESSION:
    case JS_NEW_EXPRESSION:
        return flow_of_call(m, n);
    case JS_IMPORT_EXPRESSION:
        own = node->first != 0 && m->nodes[node->first].type != JS_LITERAL ? BIT(DYNLOAD) : 0;
        act(m, n, own, all);
        return own | all;
    case JS_ASSIGNMENT_EXPRESSION:
        return flow_of_assignment(m, n);
    case JS_VARIABLE_DECLARATOR:
        if (node->first != node->last)
            pour_names(m, node->first, m->flow[node->last]);
        return 0;
    case JS_FOR_OF_STATEMENT:
    case JS_FOR_IN_STATEMENT:
        pour_names(m, node->first, m->flow[child_at(m, n, 1)]);
        return 0;
    case JS_BINARY_EXPRESSION:
        if (node->op == P_BIT_XOR) {
            act(m, n, BIT(XOR), all);
            return all | BIT(XOR);
        }
        return node->op == P_ADD ? all : 0;
    case JS_RETURN_STATEMENT:
        pour(m, &m->returned[js_function_around(&m->names, n)], all);
        return 0;
    case JS_ARROW_FUNCTION_EXPRESSION:
        if (node->flags & JS_EXPRESSION_BODY)
            pour(m, &m->returned[n], m->flow[node->last]);
        return 0;
    case JS_CATCH_CLAUSE:
        if (m->nodes[node->last].first == 0)
            act(m, n, BIT(NO_CATCH), 0);
        return 0;
    case JS_PROPERTY: {
        static const char *const quiet[] = {"detached", "windowshide", NULL};
        const unsigned char *key;
        size_t len = name_at(m, node->first, &key);
        if (len != 0 && has_word(key, len, quiet, 1) && m->nodes[node->last].type == JS_LITERAL && m->nodes[node->last].op == JS_LIT_TRUE)
            act(m, n, BIT(DETACHED), 0);
        return m->flow[node->last];
    }
    case JS_ARRAY_EXPRESSION:
    case JS_OBJECT_EXPRESSION:
    case JS_CONDITIONAL_EXPRESSION:
    case JS_LOGICAL_EXPRESSION:
    case JS_CHAIN_EXPRESSION:
    case JS_SEQUENCE_EXPRESSION:
    case JS_YIELD_EXPRESSION:
    case JS_AWAIT_EXPRESSION:
    case JS_TEMPLATE_LITERAL:
    case JS_TAGGED_TEMPLATE_EXPRESSION:
    case JS_SPREAD_ELEMENT:
        return all;
    default:
        return 0;
    }
}

/* Appends text to what job has to say. Returns 0, or -1 when memory runs out. */
static int say(map_job *job, const char *text)
{
    size_t n = strlen(text);
    if (job->len + n + 1 > job->cap) {
        size_t cap = (job->len + n + 1) * 2;
        char *more = realloc(job->out, cap);
        if (more == NULL)
            return -1;
        job->out = more;
        job->cap = cap;
    }
    memcpy(job->out + job->len, text, n + 1);
    job->len += n;
    return 0;
}

/*
 * Follows the data through len bytes of JavaScript at src and adds the map to
 * job: the actions, those that run at load, whether the code was hidden, and
 * which action's result goes into which. Returns 0, or -1 when memory runs out.
 */
static int map_code(map_job *job, const unsigned char *src, size_t len, int hidden)
{
    js_tree tree;
    file_map *m = calloc(1, sizeof *m);
    if (m == NULL || js_parse(src, len, &tree) != 0) {
        free(m);
        return -1;
    }
    m->src = src;
    m->nodes = tree.nodes;
    int rc = js_names_find(src, &tree, &m->names);
    int crowded = rc != 0 && m->names.collides;
    if (rc == 0) {
        size_t nodes = tree.count + 1u, names = m->names.binding_count + 1u;
        m->flow = calloc(nodes, sizeof *m->flow);
        m->texts = calloc(nodes, sizeof *m->texts);
        m->returned = calloc(nodes, sizeof *m->returned);
        m->loaded = calloc(nodes, 1);
        m->held = calloc(names, sizeof *m->held);
        m->means = calloc(names, sizeof *m->means);
        m->function = calloc(names, sizeof *m->function);
        if (m->flow == NULL || m->texts == NULL || m->returned == NULL || m->loaded == NULL || m->held == NULL || m->means == NULL || m->function == NULL)
            rc = -1;
    }
    if (rc == 0) {
        for (uint32_t n = 1; n < tree.count; n++)
            if (tree.nodes[n].type == JS_TEMPLATE_ELEMENT || (tree.nodes[n].type == JS_LITERAL && tree.nodes[n].op == JS_LIT_STRING))
                m->texts[n] = text_at(m, n);
        find_meanings(m);
        m->changed = 1;
        for (int pass = 0; pass < PASSES && m->changed; pass++) {
            m->changed = 0;
            for (uint32_t i = 0; i < m->names.node_count; i++) {
                uint32_t n = m->names.order[i];
                if (n != 0)
                    m->flow[n] = flow_of(m, n);
            }
        }
        char part[96];
        if (m->actions != 0) {
            snprintf(part, sizeof part, "\t%llx:%llx:%d:", (unsigned long long)m->actions, (unsigned long long)m->at_load, hidden);
            rc = say(job, part);
            for (int a = 0; a < ACTION_COUNT && rc == 0; a++)
                if (m->edges[a] != 0) {
                    snprintf(part, sizeof part, "%d>%llx,", a, (unsigned long long)m->edges[a]);
                    rc = say(job, part);
                }
        }
    }
    free(m->flow);
    free(m->texts);
    free(m->returned);
    free(m->loaded);
    free(m->held);
    free(m->means);
    free(m->function);
    js_names_free(&m->names);
    js_tree_free(&tree);
    free(m);
    return crowded ? 0 : rc;
}

/* Maps one file: the code without an obfuscator's work, and the code hidden in it. Returns 0, or -1 when memory runs out. */
static int map_file(map_job *job, const unsigned char *data, size_t len)
{
    clean_stats stats;
    size_t clean_len;
    payload_list hidden = {0};
    unsigned char *clean = clean_js(data, len, &stats, &clean_len);
    if (clean == NULL)
        return -1;
    int rc = map_code(job, clean, clean_len, 0);
    find_clean_payloads(clean, clean_len, &hidden);
    for (size_t i = 0; i < hidden.count && rc == 0; i++)
        rc = map_code(job, hidden.data[i], hidden.len[i], 1);
    free_payloads(&hidden);
    free(clean);
    return rc;
}

/* Says for archive_open_tgz() to keep the JavaScript files of a package that are not those of a package inside it. */
static int is_wanted(void *context, const char *name, uint64_t size)
{
    size_t *left = context;
    if (size > FILE_MOST || size > *left || strstr(name, "node_modules/") != NULL
        || !(ends_with(name, ".js") || ends_with(name, ".cjs") || ends_with(name, ".mjs")))
        return 0;
    *left -= (size_t)size;
    return 1;
}

/* Pool body: maps one package after another. */
static void worker(void *arg, size_t number)
{
    map_batch *batch = arg;
    (void)number;
    for (size_t i; (i = atomic_fetch_add(&batch->next, 1)) < batch->count;) {
        map_job *job = &batch->jobs[i];
        archive files = {0};
        size_t left = PACKAGE_MOST;
        job->failed = archive_open_tgz(&files, job->line + 2, is_wanted, &left) != 0;
        for (size_t f = 0; !job->failed && f < files.count; f++)
            job->failed = map_file(job, files.files[f].data, files.files[f].size) != 0;
        archive_free(&files);
    }
}

/*
 * behaviour_trial <threads>: reads lines "M path" and "H path" from standard input and prints for each package its side, its
 * file name and one field per JavaScript file and per piece of hidden code: the actions in it and those that run at load as
 * sets of bits, whether it was hidden, and for each action which others its result goes into. The first line names the
 * actions in the order of the bits.
 */
int main(int argc, char **argv)
{
    static char line[LINE_ROOM];
    map_batch batch = {0};
    if (argc != 2)
        return 1;
    while (fgets(line, sizeof line, stdin) != NULL) {
        line[strcspn(line, "\r\n")] = '\0';
        batch.jobs = realloc(batch.jobs, (batch.count + 1) * sizeof *batch.jobs);
        size_t len = strlen(line) + 1;
        char *copy = malloc(len);
        if (batch.jobs == NULL || copy == NULL || len < 4)
            return 1;
        memcpy(copy, line, len);
        batch.jobs[batch.count++] = (map_job){.line = copy};
    }
    atomic_init(&batch.next, 0);
    thread_pool *pool = pool_create((size_t)atoi(argv[1]));
    if (pool == NULL)
        return 1;
    pool_run(pool, worker, &batch);
    for (int a = 0; a < ACTION_COUNT; a++)
        printf("%s%s", a > 0 ? " " : "", action_names[a]);
    printf("\n");
    size_t failed = 0;
    for (size_t i = 0; i < batch.count; i++) {
        const map_job *job = &batch.jobs[i];
        const char *name = strrchr(job->line, '/');
        failed += (size_t)job->failed;
        printf("%c\t%s%s\n", job->line[0], name != NULL ? name + 1 : job->line + 2, job->out != NULL ? job->out : "");
    }
    fprintf(stderr, "%zu packages, %zu could not be read in full\n", batch.count, failed);
    return fflush(stdout) != 0;
}
