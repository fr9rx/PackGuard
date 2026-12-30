#include "behaviour.h"

#include "jslex.h"
#include "jsparse.h"
#include "jsscope.h"
#include "normalise.h"
#include "platform.h"

#include <ctype.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>

#define TEXT_MOST   4096u
#define NAME_MOST   64u
#define LONG_TEXT   200u
#define PASSES      32
#define MOST_LOOKS  (UINT64_C(1) << 28)
#define DEEPEST     12
#define PROPS       1024u
#define STEP_LEAST  5u
#define COUNT(list) (sizeof(list) / sizeof *(list))
#define BIT(a)      (UINT64_C(1) << (a))

#define ACTIONS(X)                                                                                                        \
    X(ENV_ALL, "env.all") X(ENV_ONE, "env.one") X(ENV_SECRET, "env.secret") X(HOST_ID, "machine.name")                    \
    X(HOME, "home.folder") X(READ, "file.read") X(LIST, "file.list") X(GET, "web.get") X(SEND, "web.send") X(DNS, "dns")  \
    X(EXEC, "program.start") X(EVAL, "code.run") X(DYNLOAD, "module.load") X(WRITE, "file.write") X(CHMOD, "file.mode")   \
    X(DELETE, "file.delete") X(DECODE, "decode") X(ENCODE, "encode") X(CHARS, "characters") X(XOR, "xor")                 \
    X(DECRYPT, "decrypt") X(ENCRYPT, "encrypt") X(TIMER, "timer") X(DETACHED, "program.hidden") X(SOCKET, "socket")       \
    X(LISTEN, "server") X(CLIPBOARD, "clipboard") X(KEYS, "keys") X(STORAGE, "browser.storage") X(PAGE, "page.change")    \
    X(REDIRECT, "page.redirect") X(WALLET, "wallet") X(SECRET_NAME, "secret.name") X(PLATFORM, "machine.system")          \
    X(SQLITE, "database") X(CHAT, "chat.send") X(NO_CATCH, "errors.hidden") X(TEMP, "temp.folder") X(SELF, "own.file")    \
    X(SCREEN, "browser.screen") X(T_CHAT, "text.chat") X(T_IP, "text.ip") X(T_CATCHER, "text.catcher")                    \
    X(T_FREE, "text.free_host") X(T_PASTE, "text.paste_site") X(T_URL, "text.address") X(T_BROWSER, "text.browser_files") \
    X(T_WALLETS, "text.wallet_files") X(T_SECRETS, "text.secret_files") X(T_CLOUD, "text.cloud_keys")                     \
    X(T_AUTOSTART, "text.autostart") X(T_SHELL, "text.shell") X(T_PROGRAM, "text.program") X(T_LONG, "text.long_code")    \
    X(T_WHOAMI, "text.own_address") X(T_ADDRESS, "text.wallet_address") X(T_CHAIN, "text.blockchain")                     \
    X(T_LOCAL, "text.this_machine") X(T_NPM, "text.npm") X(T_HIDDEN, "text.hidden") X(T_KNOWN, "text.known_address")      \
    X(HOOK, "hook") X(SPY, "spy.tool") X(PACK, "pack")

#define AS_ENUM(name, text) name,
#define AS_TEXT(name, text) text,

enum { ACTIONS(AS_ENUM) ACTION_COUNT };

_Static_assert(ACTION_COUNT == BEHAVIOUR_ACTIONS, "a map has one bit for every action");

static const char *const action_names[] = {ACTIONS(AS_TEXT)};

#define SINKS     (BIT(SEND) | BIT(GET) | BIT(SOCKET) | BIT(WRITE) | BIT(EXEC) | BIT(CHAT) | BIT(DNS))
#define OWN_HOSTS (BIT(T_IP) | BIT(T_CHAT) | BIT(T_CATCHER) | BIT(T_FREE) | BIT(T_PASTE) | BIT(T_LOCAL) | BIT(T_NPM) | BIT(T_CLOUD))
#define FAR_HOSTS (BIT(T_CHAT) | BIT(T_CATCHER) | BIT(T_PASTE))

enum {
    M_NONE, M_GLOBAL, M_FS, M_CP, M_HTTP, M_WEB, M_OS, M_DNS, M_SOCKET, M_VM, M_CRYPTO, M_SQLITE, M_CHAT, M_CLIP, M_SPY, M_PACK, M_OTHER
};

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
    {"undici", M_WEB}, {"cross-fetch", M_WEB}, {"isomorphic-fetch", M_WEB}, {"phin", M_WEB}, {"bent", M_WEB}, {"ky", M_WEB},
    {"ofetch", M_WEB}, {"sync-request", M_WEB}, {"sync-fetch", M_WEB}, {"wretch", M_WEB}, {"urllib", M_WEB}, {"os", M_OS},
    {"dns", M_DNS}, {"dns/promises", M_DNS}, {"net", M_SOCKET}, {"tls", M_SOCKET}, {"dgram", M_SOCKET}, {"ws", M_SOCKET},
    {"socket.io-client", M_SOCKET}, {"vm", M_VM}, {"crypto", M_CRYPTO}, {"crypto-js", M_CRYPTO}, {"sqlite3", M_SQLITE},
    {"better-sqlite3", M_SQLITE}, {"sql.js", M_SQLITE}, {"discord.js", M_CHAT}, {"discord-webhook-node", M_CHAT},
    {"node-telegram-bot-api", M_CHAT}, {"telegraf", M_CHAT}, {"nodemailer", M_CHAT}, {"clipboardy", M_CLIP},
    {"screenshot-desktop", M_SPY}, {"node-pty", M_SPY}, {"node-global-key-listener", M_SPY}, {"iohook", M_SPY},
    {"uiohook-napi", M_SPY}, {"robotjs", M_SPY}, {"@nut-tree/nut-js", M_SPY}, {"@nut-tree-fork/nut-js", M_SPY}, {"ssh2", M_SPY},
    {"node-powershell", M_SPY}, {"keytar", M_SPY}, {"node-webcam", M_SPY}, {"active-win", M_SPY}, {"koffi", M_SPY},
    {"ffi-napi", M_SPY}, {"form-data", M_PACK}, {"archiver", M_PACK}, {"adm-zip", M_PACK}, {"jszip", M_PACK}, {"zlib", M_PACK},
    {"tar", M_PACK}, {"extract-zip", M_PACK}, {"unzipper", M_PACK}, {"decompress", M_PACK}};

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
    {"hooks.slack.com", T_CHAT}, {"oapi.dingtalk.com/robot", T_CHAT}, {"open.feishu.cn/open-apis/bot", T_CHAT},
    {"qyapi.weixin.qq.com", T_CHAT}, {"ntfy.sh", T_CHAT}, {"trycloudflare.com", T_CATCHER}, {"ngrok", T_CATCHER},
    {"webhook.site", T_CATCHER}, {"requestbin", T_CATCHER}, {"pipedream.net", T_CATCHER}, {"oast.", T_CATCHER},
    {"oastify", T_CATCHER}, {"interact.sh", T_CATCHER}, {"interactsh", T_CATCHER}, {"burpcollaborator", T_CATCHER},
    {"requestcatcher", T_CATCHER}, {"requestrepo", T_CATCHER}, {"beeceptor", T_CATCHER}, {"localtunnel", T_CATCHER},
    {"loca.lt", T_CATCHER}, {"lhr.life", T_CATCHER}, {"localhost.run", T_CATCHER}, {"serveo.net", T_CATCHER},
    {"bore.pub", T_CATCHER}, {"pinggy", T_CATCHER}, {"playit.gg", T_CATCHER}, {"canarytokens", T_CATCHER}, {"mocky.io", T_CATCHER},
    {"dnslog", T_CATCHER}, {"ceye.io", T_CATCHER}, {"hookb.in", T_CATCHER}, {"postb.in", T_CATCHER}, {"putsreq", T_CATCHER},
    {"ptsv2.com", T_CATCHER}, {"ptsv3.com", T_CATCHER}, {"webhook-test.com", T_CATCHER}, {"smee.io", T_CATCHER},
    {".vercel.app", T_FREE}, {".onrender.com", T_FREE}, {".railway.app", T_FREE}, {".workers.dev", T_FREE},
    {".herokuapp.com", T_FREE}, {".netlify.app", T_FREE}, {".glitch.me", T_FREE}, {".repl.co", T_FREE}, {".replit.", T_FREE},
    {".firebaseio.com", T_FREE}, {".firebaseapp.com", T_FREE}, {".upstash.io", T_FREE}, {".supabase.co", T_FREE},
    {".web.app", T_FREE}, {".pages.dev", T_FREE}, {".r2.dev", T_FREE}, {".fly.dev", T_FREE}, {".deno.dev", T_FREE},
    {".koyeb.app", T_FREE}, {".cyclic.", T_FREE}, {".hf.space", T_FREE}, {".surge.sh", T_FREE}, {".ts.net", T_FREE},
    {".duckdns.org", T_FREE}, {".ddns.net", T_FREE}, {".no-ip.", T_FREE}, {".hopto.org", T_FREE}, {".zapto.org", T_FREE},
    {".onion", T_FREE}, {".000webhostapp", T_FREE}, {".infinityfreeapp", T_FREE}, {".rf.gd", T_FREE},
    {"script.google.com", T_FREE}, {"pastebin.com", T_PASTE}, {"paste.ee", T_PASTE}, {"dpaste", T_PASTE}, {"termbin", T_PASTE},
    {"0x0.st", T_PASTE}, {"temp.sh", T_PASTE}, {"bashupload", T_PASTE}, {"anonfiles", T_PASTE}, {"mega.nz", T_PASTE},
    {"mediafire", T_PASTE}, {"pixeldrain", T_PASTE}, {"tmpfiles.org", T_PASTE}, {"filebin", T_PASTE}, {"jsonblob", T_PASTE},
    {"jsonstorage", T_PASTE}, {"justpaste", T_PASTE}, {"textbin", T_PASTE}, {"arweave.net", T_PASTE},
    {"raw.githubusercontent.com", T_PASTE},
    {"gist.github", T_PASTE}, {"rentry.co", T_PASTE}, {"jsonkeeper", T_PASTE}, {"npoint.io", T_PASTE},
    {"jsonbin", T_PASTE}, {"cdn.discordapp.com", T_PASTE}, {"transfer.sh", T_PASTE}, {"file.io", T_PASTE},
    {"gofile.io", T_PASTE}, {"dropbox", T_PASTE}, {"/ipfs/", T_PASTE}, {"hastebin", T_PASTE}, {"catbox.moe", T_PASTE},
    {"login data", T_BROWSER}, {"local extension settings", T_BROWSER}, {"local state", T_BROWSER},
    {"user data", T_BROWSER}, {"leveldb", T_BROWSER}, {"bravesoftware", T_BROWSER}, {"logins.json", T_BROWSER},
    {"key4.db", T_BROWSER}, {"library/keychains", T_BROWSER}, {"exodus", T_WALLETS}, {"metamask", T_WALLETS},
    {"nkbihfbeogaeaoehlefnkodbefgpgknn", T_WALLETS}, {"bfnaelmomeimhlpmgjnjophhpkkoljpa", T_WALLETS},
    {"hnfanknocfeofbddgcijnmhnfnkdnaad", T_WALLETS}, {"ibnejdfjmmkpcnlpebklmnkoeoihofec", T_WALLETS},
    {"fhbohimaelbohpjbbldcngcnapndodjp", T_WALLETS}, {"egjidjbpglichdcondbcbdnbeeppgdph", T_WALLETS},
    {".config/solana", T_WALLETS}, {"wallet.dat", T_WALLETS}, {"electrum", T_WALLETS}, {"atomic/local storage", T_WALLETS},
    {"atomic\\local storage", T_WALLETS}, {"ledger live", T_WALLETS}, {"trezor suite", T_WALLETS}, {"coinomi", T_WALLETS},
    {"keystore", T_WALLETS}, {".ssh", T_SECRETS}, {"id_rsa", T_SECRETS}, {"id_ed25519", T_SECRETS}, {".aws", T_SECRETS},
    {".npmrc", T_SECRETS}, {".pypirc", T_SECRETS}, {".pgpass", T_SECRETS}, {".config/gcloud", T_SECRETS},
    {"application_default_credentials", T_SECRETS}, {".config/gh", T_SECRETS}, {".vault-token", T_SECRETS},
    {"/proc/self/environ", T_SECRETS}, {"aws_access_key_id", T_SECRETS},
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
    {"ipapi.co", T_WHOAMI}, {"checkip.amazonaws", T_WHOAMI}, {"ident.me", T_WHOAMI}, {"ipwho.is", T_WHOAMI},
    {"ipecho", T_WHOAMI}, {"ifconfig.co", T_WHOAMI}, {"myip", T_WHOAMI}, {"my-ip.io", T_WHOAMI}, {"geojs.io", T_WHOAMI},
    {"freegeoip", T_WHOAMI}, {"httpbin.org/ip", T_WHOAMI}, {"etherscan", T_CHAIN}, {"bscscan", T_CHAIN}, {"trongrid", T_CHAIN},
    {"bsc-dataseed", T_CHAIN}, {"mainnet-beta.solana", T_CHAIN}, {"infura.io", T_CHAIN}, {"aptoslabs", T_CHAIN},
    {"publicnode.com", T_CHAIN}, {"llamarpc", T_CHAIN}, {"alchemy.com", T_CHAIN}, {"ankr.com", T_CHAIN},
    {"getsignaturesforaddress", T_CHAIN},
    {"eth_call", T_CHAIN}, {"eth_sendtransaction", T_CHAIN}, {"eth_requestaccounts", T_CHAIN},
    {"registry.npmjs.org", T_NPM}, {"localhost", T_LOCAL}, {"127.0.0.1", T_LOCAL}, {"package.json", SELF}};

_Static_assert(COUNT(texts) < 256, "the lists of texts by first letter hold numbers of one byte");

static const char *const known_hosts[] = {
    "w3.org", "github.com", "github.io", "npmjs.com", "npmjs.org", "nodejs.org", "reactjs.org", "react.dev", "mozilla.org", "google.com",
    "googleapis.com", "gstatic.com", "googletagmanager.com", "google-analytics.com", "example.com", "example.org", "json-schema.org",
    "wikipedia.org", "stackoverflow.com", "apache.org", "opensource.org", "microsoft.com", "azure.com", "windows.net", "jsdelivr.net",
    "unpkg.com", "cloudflare.com", "facebook.com", "twitter.com", "x.com", "youtube.com", "instagram.com", "linkedin.com", "gravatar.com",
    "sentry.io", "amazonaws.com", "aws.amazon.com", "stripe.com", "slack.com", "openai.com", "anthropic.com", "vuejs.org", "angular.io",
    "angular.dev", "jquery.com", "getbootstrap.com", "babeljs.io", "webpack.js.org", "eslint.org", "typescriptlang.org", "schema.org",
    "ietf.org", "unicode.org", "whatwg.org", "ecma-international.org", "chromium.org", "webkit.org", "mui.com", "tailwindcss.com",
    "nextjs.org", "vercel.com", "vitejs.dev", "docker.com", "gitlab.com", "bitbucket.org", "adobe.com", "apple.com", "paypal.com",
    "shopify.com", "discord.com", "telegram.org", "mapbox.com", "openstreetmap.org", "polyfill.io", "fb.me", "goo.gl", "git.io", NULL};
static const char *const hooks[] = {
    "XMLHttpRequest.prototype.", "window.XMLHttpRequest", "window.fetch", "globalThis.fetch", "global.fetch", "self.fetch", "console.log",
    "console.error", "console.warn", "window.ethereum", "Module.prototype.", "Module._load", "http.request", "https.request",
    "window.alert", "WebSocket.prototype.", "window.WebSocket", "Function.prototype.", "process.exit", "process.stdout.write", NULL};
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

/* One file: tree, names, what flows through nodes, names, functions and this.x, methods called at load, its map, if more would flow. */
typedef struct {
    const unsigned char *src;
    const js_node *nodes;
    js_names names;
    uint64_t *flow;
    uint64_t *first_flow;
    text_trails *trails;
    uint64_t *texts;
    uint64_t *returned;
    uint64_t *poured;
    uint32_t *around;
    uint8_t *loaded;
    uint64_t *held;
    thing *means;
    uint32_t *function;
    uint64_t props[PROPS];
    uint8_t called[PROPS];
    uint8_t text_first[256];
    uint8_t text_next[COUNT(texts) + 1];
    behaviour_map *map;
    int changed;
    int is_cut;
} file_state;

/* Returns 1 when the len bytes at s are the word text, otherwise 0. */
static int is_word(const unsigned char *s, size_t len, const char *text)
{
    return s != NULL && strlen(text) == len && memcmp(s, text, len) == 0;
}

/* Returns 1 when one of the words of list stands in the len bytes at s, whatever their case, or equals them with whole set. */
static int has_word(const unsigned char *s, size_t len, const char *const *list, int whole)
{
    char low[NAME_MOST];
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
    for (size_t i = 0; i < COUNT(modules); i++)
        if (is_word(s, len, modules[i].name))
            return modules[i].module;
    return M_OTHER;
}

/* Returns 1 when text begins with a public IPv4 address, also one that a name such as 1.2.3.4.nip.io stands for, otherwise 0. */
static int is_public_ip(const char *text)
{
    unsigned part[4];
    for (int i = 0; i < 4; i++) {
        int digits = 0;
        for (part[i] = 0; *text >= '0' && *text <= '9' && digits < 4; text++, digits++)
            part[i] = part[i] * 10 + (unsigned)(*text - '0');
        if (digits == 0 || digits > 3 || part[i] > 255 || (i < 3 && *text++ != '.'))
            return 0;
    }
    if (*text >= '0' && *text <= '9')
        return 0;
    unsigned a = part[0], b = part[1];
    return a != 0 && a != 10 && a != 127 && !(a == 192 && b == 168) && !(a == 172 && b >= 16 && b < 32) && !(a == 169 && b == 254)
           && !(a == 100 && b == 100);
}

/* Returns 1 when url, a lower-case text behind "://", begins with a host that is one of known_hosts or stands below one. */
static int is_known_host(const char *url)
{
    size_t len = strcspn(url, "/:?#\"'` ");
    for (const char *const *host = known_hosts; *host != NULL; host++) {
        size_t n = strlen(*host);
        if (len >= n && memcmp(url + len - n, *host, n) == 0 && (len == n || url[len - n - 1] == '.'))
            return 1;
    }
    return 0;
}

/* Lists the known texts by their first letter, so that a string is looked through only once. */
static void index_texts(file_state *m)
{
    for (size_t i = 0; i < COUNT(texts); i++) {
        unsigned char c = (unsigned char)texts[i].text[0];
        m->text_next[i + 1] = m->text_first[c];
        m->text_first[c] = (uint8_t)(i + 1);
    }
}

/* Returns 1 when text, in lower case, stands at the start of the len bytes at s, whatever their case, otherwise 0. */
static int starts_with(const unsigned char *s, size_t len, const char *text)
{
    size_t i = 0;
    while (i < len && text[i] != '\0' && tolower(s[i]) == text[i])
        i++;
    return text[i] == '\0';
}

/* Returns how many of the len bytes at s, the content of a string, are blanks in front of its text, written plainly or as escapes. */
static size_t blanks_before(const unsigned char *s, size_t len)
{
    size_t i = 0;
    while (i < len) {
        uint32_t code = s[i];
        size_t n = s[i] == '\\' ? js_read_char(s + i, len - i, &code) : 1;
        if (code > ' ' && code != UINT32_MAX)
            break;
        i += n;
    }
    return i;
}

/* Returns 1 when the host of the address whose len bytes behind "://" are at s is a public IPv4 address, otherwise 0. */
static int is_ip_address(const unsigned char *s, size_t len)
{
    char host[NAME_MOST];
    size_t i = 0, start, n = 0;
    while (i < len && (s[i] == '/' || s[i] == '\\'))
        i++;
    for (start = i; i < len && s[i] != '/' && s[i] != '\\' && s[i] != '?' && s[i] != '#'; i++)
        if (s[i] == '@')
            start = i + 1;
    for (; start + n < len && n < sizeof host - 1; n++)
        host[n] = (char)s[start + n];
    host[n] = '\0';
    return is_public_ip(host);
}

/*
 * Returns the kinds of text that the len bytes at s, the content of a string,
 * belong to. Of a long one only the start is looked at, except for blanks, which
 * are passed over, IP addresses, and the hosts of chats, catchers and paste
 * sites: an address works with any number of blanks, slashes or letters of a
 * user name in front of its host.
 */
static uint64_t kinds_of_text(const file_state *m, const unsigned char *s, size_t len)
{
    static const char letters[] = "0123456789abcdefghijklmnopqrstuvwxyz";
    char low[TEXT_MOST + 1];
    uint64_t kinds = 0;
    size_t blanks = blanks_before(s, len);
    s += blanks;
    len -= blanks;
    size_t n = len < TEXT_MOST ? len : TEXT_MOST;
    if (len < 4)
        return 0;
    for (size_t i = 0; i < n; i++)
        low[i] = s[i] == '\0' ? ' ' : (char)tolower(s[i]);
    low[n] = '\0';
    for (size_t i = 0; i < n; i++)
        for (size_t k = m->text_first[(unsigned char)low[i]]; k != 0; k = m->text_next[k])
            if (strncmp(low + i, texts[k - 1].text, strlen(texts[k - 1].text)) == 0)
                kinds |= BIT(texts[k - 1].action);
    for (size_t i = n - (n < NAME_MOST ? n : NAME_MOST); n < len && i < len; i++)
        for (size_t k = m->text_first[tolower(s[i])]; k != 0; k = m->text_next[k])
            if ((BIT(texts[k - 1].action) & FAR_HOSTS) && starts_with(s + i, len - i, texts[k - 1].text))
                kinds |= BIT(texts[k - 1].action);
    const char *url = strstr(low, "://");
    if (url != NULL && url - low >= 2 && url - low < 200) {
        size_t host = (size_t)(url - low) + 3;
        kinds |= is_ip_address(s + host, len - host) ? BIT(T_IP) : 0;
        if (!(kinds & OWN_HOSTS))
            kinds |= is_known_host(url + 3) ? BIT(T_KNOWN) : BIT(T_URL);
    } else if (is_public_ip(low)) {
        kinds |= BIT(T_IP);
    }
    for (const char *const *end = endings; *end != NULL && n < LONG_TEXT; end++)
        if (n > strlen(*end) && strcmp(low + n - strlen(*end), *end) == 0)
            kinds |= BIT(T_PROGRAM);
    if (len == 42 && ((low[0] == '0' && low[1] == 'x' && strspn(low + 2, "0123456789abcdef") == 40) || memcmp(low, "bc1", 3) == 0))
        kinds |= BIT(T_ADDRESS);
    if (len == 34 && s[0] == 'T' && strspn(low, letters) == 34)
        kinds |= BIT(T_ADDRESS);
    if (len >= LONG_TEXT && strspn(low, "0123456789abcdefghijklmnopqrstuvwxyz+/=_-") == n)
        kinds |= BIT(T_LONG);
    return kinds;
}

/* Returns the kinds of text, or the followed texts, of the string or template piece at node n and of what it hides in it. */
static uint64_t text_at(const file_state *m, uint32_t n)
{
    const js_node *node = &m->nodes[n];
    size_t cut = node->type == JS_LITERAL ? 1 : 0, len = node->end - node->start;
    if (len < 2 * cut + 4)
        return 0;
    const unsigned char *s = m->src + node->start + cut;
    len -= 2 * cut;
    int is_trail = m->first_flow != NULL;
    uint64_t kinds = is_trail ? m->trails->find(m->trails->context, s, len) : kinds_of_text(m, s, len);
    unsigned char *hidden;
    size_t hidden_len;
    if (len >= 16 && decode_payload(s, len, 0, &hidden, &hidden_len)) {
        kinds |= is_trail ? m->trails->find(m->trails->context, hidden, hidden_len)
                          : BIT(T_HIDDEN) | kinds_of_text(m, hidden, hidden_len);
        free(hidden);
    }
    return kinds;
}

/* Stores where the text of the name or fixed string at node n starts in *s and returns its length, or 0 when it is neither. */
static size_t name_at(const file_state *m, uint32_t n, const unsigned char **s)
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

/* Returns the child behind the first one of node n, or 0 when it has fewer than two. */
static uint32_t second_child(const file_state *m, uint32_t n)
{
    return m->nodes[n].first != 0 ? m->nodes[m->nodes[n].first].next : 0;
}

/* Returns 1 when node n is a function of any kind, otherwise 0. */
static int is_function(const file_state *m, uint32_t n)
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
static thing thing_of(const file_state *m, uint32_t n, int depth)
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
        uint32_t arg = second_child(m, n);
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
static void name_things(file_state *m, uint32_t n, thing what, int depth)
{
    const js_node *node = &m->nodes[n];
    if (n == 0 || depth == 0 || what.module == M_NONE)
        return;
    if (node->type == JS_IDENTIFIER && m->names.binding[n] != 0) {
        m->means[m->names.binding[n]] = what;
    } else if (node->type == JS_ASSIGNMENT_PATTERN) {
        name_things(m, node->first, what, depth - 1);
    } else if (node->type == JS_OBJECT_PATTERN) {
        for (uint32_t c = node->first; c != 0; c = m->nodes[c].next) {
            const unsigned char *s;
            size_t len = m->nodes[c].type == JS_PROPERTY ? name_at(m, m->nodes[c].first, &s) : 0;
            if (len != 0)
                name_things(m, m->nodes[c].last, member_of(what, s, len), depth - 1);
        }
    }
}

/* Lets the names that the import at node n declares mean the module it names or members of that. */
static void name_import(file_state *m, uint32_t n)
{
    const unsigned char *s = NULL;
    size_t len = 0;
    for (uint32_t c = m->nodes[n].first; c != 0; c = m->nodes[c].next)
        if (m->nodes[c].type == JS_LITERAL)
            len = name_at(m, c, &s);
    thing what = {.module = len != 0 ? module_of(s, len) : M_OTHER};
    for (uint32_t c = m->nodes[n].first; c != 0; c = m->nodes[c].next) {
        if (m->nodes[c].type == JS_IMPORT_DEFAULT_SPECIFIER || m->nodes[c].type == JS_IMPORT_NAMESPACE_SPECIFIER)
            name_things(m, m->nodes[c].first, what, DEEPEST);
        else if (m->nodes[c].type == JS_IMPORT_SPECIFIER && (len = name_at(m, m->nodes[c].first, &s)) != 0)
            name_things(m, m->nodes[c].last, member_of(what, s, len), DEEPEST);
    }
}

/* Returns 1 when node n is a class, otherwise 0. */
static int is_class(const file_state *m, uint32_t n)
{
    return m->nodes[n].type == JS_CLASS_DECLARATION || m->nodes[n].type == JS_CLASS_EXPRESSION;
}

/* Returns 1 when node n is a constructor of a class, name and function, otherwise 0. */
static int is_constructor(const file_state *m, uint32_t n)
{
    const unsigned char *key = NULL;
    size_t len = m->nodes[n].type == JS_METHOD_DEFINITION ? name_at(m, m->nodes[n].first, &key) : 0;
    return is_word(key, len, "constructor") && is_function(m, m->nodes[n].last);
}

/* Returns the constructor that the class at node n inherits, or 0 when it extends none that is known by a name. */
static uint32_t constructor_above(const file_state *m, uint32_t n)
{
    const js_node *node = &m->nodes[n];
    uint32_t above = node->flags & JS_HAS_NAME ? m->nodes[node->first].next : node->first;
    int is_named = (node->flags & JS_HAS_SUPER) && above != 0 && m->nodes[above].type == JS_IDENTIFIER;
    return is_named ? m->function[m->names.binding[above]] : 0;
}

/* Returns the function that runs when the class at node n is used with new: its constructor or that of the one it extends, or 0. */
static uint32_t constructor_of(const file_state *m, uint32_t n)
{
    for (uint32_t c = m->nodes[m->nodes[n].last].first; c != 0; c = m->nodes[c].next)
        if (is_constructor(m, c))
            return m->nodes[c].last;
    return constructor_above(m, n);
}

/*
 * Returns the function that the expression at node n is or names, or 0. A class
 * stands for its constructor, (0, f) and f.bind() for f.
 */
static uint32_t function_at(const file_state *m, uint32_t n)
{
    for (int depth = 0; depth < DEEPEST; depth++) {
        const js_node *node = &m->nodes[n];
        const unsigned char *key = NULL;
        if (node->type == JS_SEQUENCE_EXPRESSION) {
            n = node->last;
        } else if (node->type == JS_CALL_EXPRESSION && m->nodes[node->first].type == JS_MEMBER_EXPRESSION) {
            size_t len = name_at(m, m->nodes[node->first].last, &key);
            if (!is_word(key, len, "bind"))
                return 0;
            n = m->nodes[node->first].first;
        } else {
            break;
        }
    }
    if (is_function(m, n))
        return n;
    if (is_class(m, n))
        return constructor_of(m, n);
    return m->nodes[n].type == JS_IDENTIFIER ? m->function[m->names.binding[n]] : 0;
}

/* Finds out what the names of the file mean: modules, their members, globals, functions of the file and constructors of classes. */
static void find_meanings(file_state *m)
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
                uint32_t f = b != 0 ? function_at(m, node->last) : 0;
                name_things(m, node->first, thing_of(m, node->last, DEEPEST), DEEPEST);
                if (f != 0)
                    m->function[b] = f;
            } else if (node->type == JS_FUNCTION_DECLARATION && (node->flags & JS_HAS_NAME) && m->names.binding[node->first] != 0) {
                m->function[m->names.binding[node->first]] = n;
            } else if (is_class(m, n) && (node->flags & JS_HAS_NAME) && m->names.binding[node->first] != 0) {
                m->function[m->names.binding[node->first]] = constructor_of(m, n);
            } else if (node->type == JS_IMPORT_DECLARATION) {
                name_import(m, n);
            }
        }
    }
}

/* Notes for every node the innermost function around it, 0 for code that runs when the file is loaded. */
static void find_functions(file_state *m)
{
    for (uint32_t i = m->names.node_count; i-- > 0;) {
        uint32_t n = m->names.order[i], up = m->names.parent[n];
        if (n != 0 && up != 0)
            m->around[n] = is_function(m, up) ? up : m->around[up];
    }
}

/* Adds flow to *into and notes when that changed it. */
static void pour(file_state *m, uint64_t *into, uint64_t flow)
{
    if (flow & ~*into) {
        *into |= flow;
        m->changed = 1;
    }
}

/* Adds flow to every name in the pattern at node n, unless all of it was added there before. */
static void pour_names(file_state *m, uint32_t n, uint64_t flow)
{
    if (n == 0 || !(flow & ~m->poured[n]))
        return;
    m->poured[n] |= flow;
    for (uint32_t i = m->names.low[n]; i <= m->names.rank[n]; i++) {
        uint32_t x = m->names.order[i];
        if (m->nodes[x].type == JS_IDENTIFIER && m->names.binding[x] != 0)
            pour(m, &m->held[m->names.binding[x]], flow);
    }
}

/* Adds flow to every parameter of function f, unless all of it was added there before. */
static void pour_all(file_state *m, uint32_t f, uint64_t flow)
{
    if (!(flow & ~m->poured[f]))
        return;
    m->poured[f] |= flow;
    for (uint32_t p = m->nodes[f].first; p != 0 && m->nodes[p].next != 0; p = m->nodes[p].next)
        pour_names(m, p, flow);
}

/* Returns 1 when node n runs as soon as the file is loaded, as far as the calls in it show, otherwise 0. */
static int runs_at_load(const file_state *m, uint32_t n)
{
    return m->around[n] == 0 || m->loaded[m->around[n]];
}

/* Notes that every action in from, or every followed text in it, has a result that goes into all of what. */
static void add_flows(file_state *m, uint64_t from, uint64_t what)
{
    for (int a = 0; from != 0; a++, from >>= 1) {
        if (!(from & 1))
            continue;
        if (m->first_flow != NULL)
            m->trails->into[a] |= what;
        else
            m->map->flows[a] |= what & ~BIT(a);
    }
}

/* Returns what flows on from actions: the actions themselves, or nothing when texts are followed. */
static uint64_t carried(const file_state *m, uint64_t actions)
{
    return m->first_flow != NULL ? 0 : actions;
}

/* Notes that node n does every action of what, and that everything in flow goes into it. */
static void act(file_state *m, uint32_t n, uint64_t what, uint64_t flow)
{
    if (what == 0)
        return;
    m->map->actions |= carried(m, what);
    if (runs_at_load(m, n))
        m->map->at_load |= carried(m, what);
    add_flows(m, flow, what);
}

/* Returns the node at the bottom of a chain of members such as a.b.c, or 0. */
static uint32_t bottom_of(const file_state *m, uint32_t n)
{
    while (n != 0 && (m->nodes[n].type == JS_MEMBER_EXPRESSION || m->nodes[n].type == JS_CHAIN_EXPRESSION))
        n = m->nodes[n].first;
    return n;
}

/* Returns the number that the property named at node n has among all properties of the file. Two may share one. */
static uint32_t prop_at(const file_state *m, uint32_t n)
{
    const unsigned char *s = NULL;
    size_t len = name_at(m, n, &s);
    uint32_t h = 2166136261u;
    if (len == 0) {
        s = m->src + m->nodes[n].start;
        len = m->nodes[n].end - m->nodes[n].start;
    }
    for (size_t i = 0; i < len; i++)
        h = (h ^ s[i]) * 16777619u;
    return h % PROPS;
}

/* Returns 1 when an argument from node arg on is an object with a property that makes a request send something. */
static int sends_data(const file_state *m, uint32_t arg)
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
static int has_argument(const file_state *m, uint32_t arg, const char *const *list)
{
    for (; arg != 0; arg = m->nodes[arg].next) {
        const unsigned char *s;
        size_t len = m->nodes[arg].type == JS_LITERAL ? name_at(m, arg, &s) : 0;
        if (len != 0 && has_word(s, len, list, 1))
            return 1;
    }
    return 0;
}

/* Returns the action that any use of this module stands for, or 0 when it depends on what is called. */
static uint64_t action_of_module(int module)
{
    switch (module) {
    case M_DNS:
        return BIT(DNS);
    case M_SOCKET:
        return BIT(SOCKET);
    case M_SQLITE:
        return BIT(SQLITE);
    case M_CHAT:
        return BIT(CHAT);
    case M_CLIP:
        return BIT(CLIPBOARD);
    case M_VM:
        return BIT(EVAL);
    case M_SPY:
        return BIT(SPY);
    case M_PACK:
        return BIT(PACK);
    default:
        return 0;
    }
}

/* Returns the action of require() with the argument at node arg: a name put together by code, or a tool for spying. */
static uint64_t action_of_require(const file_state *m, uint32_t arg)
{
    const unsigned char *s;
    if (arg == 0)
        return 0;
    if (m->nodes[arg].type != JS_LITERAL)
        return BIT(DYNLOAD);
    size_t len = name_at(m, arg, &s);
    return len != 0 && module_of(s, len) == M_SPY ? BIT(SPY) : 0;
}

/* Returns the actions that the call or new expression at node n stands for. */
static uint64_t actions_of_call(const file_state *m, uint32_t n)
{
    static const char *const codings[] = {"base64", "hex", "base64url", NULL};
    static const char *const typing[] = {"keydown", "keypress", "keyup", "input", "paste", NULL};
    static const char *const loaders[] = {"script", "iframe", NULL};
    uint32_t callee = m->nodes[n].first, arg = second_child(m, n);
    const unsigned char *key = NULL;
    size_t len = 0;
    thing what = thing_of(m, callee, DEEPEST);
    int is_global = what.module == M_GLOBAL && what.object == NULL;
    if (m->nodes[callee].type == JS_MEMBER_EXPRESSION)
        len = name_at(m, m->nodes[callee].last, &key);
    if ((what.module == M_WEB && what.key_len == 0) || (is_global && is_word(what.key, what.key_len, "fetch")))
        return sends_data(m, arg) ? BIT(SEND) : BIT(GET);
    if (action_of_module(what.module) != 0)
        return action_of_module(what.module);
    if (is_global && is_word(what.key, what.key_len, "FormData"))
        return BIT(PACK);
    if (is_global && is_word(what.key, what.key_len, "require"))
        return action_of_require(m, arg);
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
    const unsigned char *called = what.key != NULL ? what.key : (const unsigned char *)"";
    for (size_t i = 0; i < COUNT(calls); i++) {
        const known_call *c = &calls[i];
        if (c->module == what.module && what.object == NULL && c->module != M_NONE && is_word(called, what.key_len, c->key))
            return BIT(c->action);
        if (c->any && len != 0 && is_word(key, len, c->key) && (c->action != EVAL || arg != 0))
            return BIT(c->action);
    }
    return 0;
}

/* Returns the action of reading process.env at node n: all of it, one ordinary variable, a secret, or the home folder. */
static uint64_t action_of_env(const file_state *m, uint32_t n)
{
    static const char *const homes[] = {"home", "userprofile", "appdata", "localappdata", NULL};
    const js_node *around = &m->nodes[m->names.parent[n]];
    if (around->type == JS_MEMBER_EXPRESSION && around->first == n) {
        const unsigned char *name;
        int is_open = (around->flags & JS_COMPUTED) && m->nodes[around->last].type != JS_LITERAL;
        size_t len = is_open ? 0 : name_at(m, around->last, &name);
        if (len != 0 && has_word(name, len, homes, 1))
            return BIT(HOME);
        return len != 0 && has_word(name, len, secret_words, 0) ? BIT(ENV_SECRET) : BIT(ENV_ONE);
    }
    int is_set = around->type == JS_ASSIGNMENT_EXPRESSION || around->type == JS_VARIABLE_DECLARATOR;
    int is_apart = is_set && m->nodes[around->first].type == JS_OBJECT_PATTERN;
    int is_written = around->type == JS_ASSIGNMENT_EXPRESSION && around->first == n;
    return is_written || is_apart ? BIT(ENV_ONE) : BIT(ENV_ALL);
}

/* Returns the actions that reading the name or member at node n stands for. */
static uint64_t actions_of_name(const file_state *m, uint32_t n)
{
    const js_node *node = &m->nodes[n];
    const unsigned char *key = NULL;
    size_t len = name_at(m, node->type == JS_MEMBER_EXPRESSION ? node->last : n, &key);
    uint64_t found = has_word(key, len, key_names, 1) ? BIT(SECRET_NAME) : 0;
    if (node->type == JS_IDENTIFIER && m->names.binding[n] != 0 && m->means[m->names.binding[n]].module != M_GLOBAL)
        return found;
    if (is_word(key, len, "userAgent") || is_word(key, len, "innerWidth"))
        found |= BIT(SCREEN);
    thing what = thing_of(m, n, DEEPEST);
    if (what.module != M_GLOBAL)
        return found;
    if (is_word(what.object, what.object_len, "process") && is_word(what.key, what.key_len, "env"))
        return action_of_env(m, n);
    if (is_word(what.object, what.object_len, "process") && (is_word(key, len, "platform") || is_word(key, len, "arch")))
        found |= BIT(PLATFORM);
    if (is_word(what.object, what.object_len, "document") && is_word(key, len, "cookie"))
        found |= BIT(STORAGE);
    if (what.object != NULL)
        return found;
    if (is_word(key, len, "localStorage") || is_word(key, len, "sessionStorage"))
        found |= BIT(STORAGE);
    if (is_word(key, len, "ethereum") || is_word(key, len, "solana") || is_word(key, len, "tronWeb"))
        found |= BIT(WALLET);
    if (is_word(key, len, "__filename"))
        found |= BIT(SELF);
    return found;
}

/* Notes that function f is called, at load with now set. A constructor calls the one of the class above. */
static void call_function(file_state *m, uint32_t f, int now)
{
    while (now && f != 0 && !m->loaded[f]) {
        uint32_t method = m->names.parent[f];
        m->loaded[f] = m->changed = 1;
        f = is_constructor(m, method) ? constructor_above(m, m->names.parent[m->names.parent[method]]) : 0;
    }
}

/* Notes that value, what the property named at node key stands for, runs at load when it is a function and such a method does. */
static void call_method(file_state *m, uint32_t key, uint32_t value)
{
    uint32_t f = value != 0 ? function_at(m, value) : 0;
    if (f != 0)
        call_function(m, f, m->called[prop_at(m, key)]);
}

/* Notes that a method with the name of the member at node n is called at load. Which object it belongs to is not worked out. */
static void note_method(file_state *m, uint32_t n)
{
    const js_node *node = &m->nodes[n];
    if (node->type != JS_MEMBER_EXPRESSION || ((node->flags & JS_COMPUTED) && m->nodes[node->last].type != JS_LITERAL))
        return;
    uint8_t *called = &m->called[prop_at(m, node->last)];
    m->changed |= !*called;
    *called = 1;
}

/* Works out the call or new expression at node n: what it does, what goes into it, and what reaches the functions around it. */
static uint64_t flow_of_call(file_state *m, uint32_t n)
{
    static const char *const fillers[] = {"push", "append", "set", "write", "end", "send", "add", "unshift", "update", "emit", "assign", NULL};
    uint32_t callee = m->nodes[n].first;
    if (callee == 0)
        return 0;
    const unsigned char *key = NULL;
    size_t len = m->nodes[callee].type == JS_MEMBER_EXPRESSION ? name_at(m, m->nodes[callee].last, &key) : 0;
    uint64_t own = actions_of_call(m, n), args = 0, object = m->flow[callee], back = 0;
    uint32_t f = function_at(m, callee), param = 0, skipped = 0;
    int now = runs_at_load(m, n), is_apply = is_word(key, len, "apply");
    for (uint32_t a = m->nodes[callee].next; a != 0; a = m->nodes[a].next)
        args |= m->flow[a];
    act(m, n, own, args | object);
    uint64_t all = carried(m, own) | args | object, object_actions = m->first_flow != NULL ? m->first_flow[callee] : object;
    if (is_apply || is_word(key, len, "call")) {
        f = function_at(m, m->nodes[callee].first);
        skipped = m->nodes[callee].next;
    } else if (now && own == 0) {
        note_method(m, callee);
    }
    if (f != 0) {
        param = m->nodes[f].flags & JS_HAS_NAME ? m->nodes[m->nodes[f].first].next : m->nodes[f].first;
        back = m->returned[f];
        call_function(m, f, now);
    }
    if (is_apply && f != 0) {
        pour_all(m, f, args);
        param = 0;
    }
    for (uint32_t a = m->nodes[callee].next; a != 0; a = m->nodes[a].next) {
        uint32_t g = function_at(m, a);
        if (a != skipped && param != 0 && m->nodes[param].next != 0) {
            pour_names(m, param, m->flow[a]);
            param = m->nodes[param].type != JS_REST_ELEMENT ? m->nodes[param].next : param;
        }
        if (g == 0 || m->nodes[m->names.parent[g]].type == JS_METHOD_DEFINITION)
            continue;
        pour_all(m, g, all);
        call_function(m, g, now);
        back |= m->returned[g];
    }
    if (len != 0 && has_word(key, len, fillers, 1)) {
        uint32_t bottom = bottom_of(m, callee);
        add_flows(m, args, object_actions & SINKS);
        if (m->nodes[bottom].type == JS_IDENTIFIER && m->names.binding[bottom] != 0)
            pour(m, &m->held[m->names.binding[bottom]], args);
    }
    return all | back;
}

/* Works out the assignment at node n and returns what flows through it. */
static uint64_t flow_of_assignment(file_state *m, uint32_t n)
{
    uint32_t left = m->nodes[n].first, right = m->nodes[n].last;
    uint64_t flow = m->flow[right];
    if (m->nodes[n].op == P_BIT_XOR_ASSIGN) {
        act(m, n, BIT(XOR), flow | m->flow[left]);
        flow |= carried(m, BIT(XOR));
    }
    if (m->nodes[left].type != JS_MEMBER_EXPRESSION) {
        pour_names(m, left, flow);
        return flow;
    }
    const unsigned char *key = NULL;
    size_t len = name_at(m, m->nodes[left].last, &key), size = m->nodes[left].end - m->nodes[left].start;
    uint32_t bottom = bottom_of(m, left);
    for (const char *const *hook = hooks; *hook != NULL; hook++)
        if (size >= strlen(*hook) && memcmp(m->src + m->nodes[left].start, *hook, strlen(*hook)) == 0)
            act(m, n, BIT(HOOK), flow);
    if (is_word(key, len, "innerHTML") || is_word(key, len, "outerHTML") || is_word(key, len, "src"))
        act(m, n, BIT(PAGE), flow);
    if (is_word(key, len, "location") || (is_word(key, len, "href") && m->nodes[m->nodes[left].first].type != JS_THIS_EXPRESSION))
        act(m, n, BIT(REDIRECT), flow);
    call_method(m, m->nodes[left].last, right);
    if (m->nodes[bottom].type == JS_THIS_EXPRESSION)
        pour(m, &m->props[prop_at(m, m->nodes[left].last)], flow);
    else if (m->nodes[bottom].type == JS_IDENTIFIER && m->names.binding[bottom] != 0)
        pour(m, &m->held[m->names.binding[bottom]], flow);
    return flow;
}

/* Works out the property at node n of an object and returns what flows out of its value. */
static uint64_t flow_of_property(file_state *m, uint32_t n)
{
    static const char *const quiet[] = {"detached", "windowshide", NULL};
    const js_node *value = &m->nodes[m->nodes[n].last];
    const unsigned char *key;
    size_t len = name_at(m, m->nodes[n].first, &key);
    if (len != 0 && has_word(key, len, quiet, 1) && value->type == JS_LITERAL && value->op == JS_LIT_TRUE)
        act(m, n, BIT(DETACHED), 0);
    call_method(m, m->nodes[n].first, m->nodes[n].last);
    return m->flow[m->nodes[n].last];
}

/* Works out the member expression at node n, whose children give all, and returns what flows out of it. */
static uint64_t flow_of_member(file_state *m, uint32_t n, uint64_t all)
{
    const js_node *node = &m->nodes[n];
    const unsigned char *key = NULL;
    size_t len = name_at(m, node->last, &key);
    uint64_t own = actions_of_name(m, n);
    act(m, n, own, 0);
    if (is_word(key, len, "length"))
        return 0;
    if (m->nodes[node->first].type == JS_THIS_EXPRESSION)
        all |= m->props[prop_at(m, node->last)];
    return carried(m, own) | all;
}

/* Returns what flows out of node n, whose children are done, and notes what it does. */
static uint64_t flow_of(file_state *m, uint32_t n)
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
        return carried(m, own) | m->held[m->names.binding[n]];
    case JS_MEMBER_EXPRESSION:
        return flow_of_member(m, n, all);
    case JS_CALL_EXPRESSION:
    case JS_NEW_EXPRESSION:
        return flow_of_call(m, n);
    case JS_IMPORT_EXPRESSION:
        own = action_of_require(m, node->first);
        act(m, n, own, all);
        return carried(m, own) | all;
    case JS_ASSIGNMENT_EXPRESSION:
        return node->first != node->last ? flow_of_assignment(m, n) : 0;
    case JS_VARIABLE_DECLARATOR:
        if (node->first != node->last)
            pour_names(m, node->first, m->flow[node->last]);
        return 0;
    case JS_FOR_OF_STATEMENT:
    case JS_FOR_IN_STATEMENT:
        pour_names(m, node->first, m->flow[second_child(m, n)]);
        return 0;
    case JS_BINARY_EXPRESSION:
        if (node->op == P_BIT_XOR) {
            act(m, n, BIT(XOR), all);
            return all | carried(m, BIT(XOR));
        }
        return node->op == P_ADD ? all : 0;
    case JS_RETURN_STATEMENT:
        pour(m, &m->returned[m->around[n]], all);
        return 0;
    case JS_ARROW_FUNCTION_EXPRESSION:
        if (node->flags & JS_EXPRESSION_BODY)
            pour(m, &m->returned[n], m->flow[node->last]);
        return 0;
    case JS_CATCH_CLAUSE:
        if (m->nodes[node->last].first == 0)
            act(m, n, BIT(NO_CATCH), 0);
        return 0;
    case JS_PROPERTY:
        return flow_of_property(m, n);
    case JS_METHOD_DEFINITION:
    case JS_PROPERTY_DEFINITION:
        call_method(m, node->first, node->last);
        return 0;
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

/* Looks at every string of the tree in m, which has so many nodes. Returns 1 when there is something in one, otherwise 0. */
static int look_at_texts(file_state *m, uint32_t nodes)
{
    uint64_t found = 0;
    for (uint32_t n = 1; n < nodes; n++)
        if (m->nodes[n].type == JS_TEMPLATE_ELEMENT || (m->nodes[n].type == JS_LITERAL && m->nodes[n].op == JS_LIT_STRING)) {
            m->texts[n] = text_at(m, n);
            found |= m->texts[n];
        }
    return found != 0;
}

/*
 * Follows the data through the tree in m until nothing new flows, at most PASSES
 * times, and only once when the work counted in work, unless that is NULL, has
 * reached MOST_LOOKS. Notes in m when something may still flow.
 */
static void follow_data(file_state *m, text_trails *work)
{
    m->changed = 1;
    for (int pass = 0; pass < PASSES && m->changed; pass++) {
        if (work != NULL && pass > 0 && work->looks > MOST_LOOKS)
            break;
        if (work != NULL)
            work->looks += m->names.node_count;
        m->changed = 0;
        for (uint32_t i = 0; i < m->names.node_count; i++) {
            uint32_t n = m->names.order[i];
            if (n != 0)
                m->flow[n] = flow_of(m, n);
        }
    }
    m->is_cut |= m->changed;
}

/* Follows the texts of trails through the tree in m, whose actions are known by now. Returns 0, or -1 when memory runs out. */
static int follow_texts(file_state *m, uint32_t nodes, text_trails *trails)
{
    m->trails = trails;
    m->first_flow = m->flow;
    if (!look_at_texts(m, nodes))
        return 0;
    m->flow = calloc((size_t)nodes + 1, sizeof *m->flow);
    if (m->flow == NULL)
        return -1;
    memset(m->returned, 0, ((size_t)nodes + 1) * sizeof *m->returned);
    memset(m->poured, 0, ((size_t)nodes + 1) * sizeof *m->poured);
    memset(m->held, 0, ((size_t)m->names.binding_count + 1) * sizeof *m->held);
    memset(m->props, 0, sizeof m->props);
    follow_data(m, trails);
    free(m->flow);
    m->flow = m->first_flow;
    return 0;
}

/* Adds what len bytes of code do to map and trails, looking at all of them together. Returns 0, 1 if more would flow, or -1. */
static int add_slice(behaviour_map *map, const unsigned char *code, size_t len, text_trails *trails)
{
    js_tree tree;
    if (js_parse(code, len, &tree) != 0)
        return -1;
    file_state *m = calloc(1, sizeof *m);
    int rc = m == NULL ? -1 : 0;
    if (rc == 0) {
        m->src = code;
        m->nodes = tree.nodes;
        m->map = map;
        rc = js_names_find(code, &tree, &m->names);
    }
    if (rc == 0) {
        size_t nodes = (size_t)tree.count + 1, names = (size_t)m->names.binding_count + 1;
        m->flow = calloc(nodes, sizeof *m->flow);
        m->texts = calloc(nodes, sizeof *m->texts);
        m->returned = calloc(nodes, sizeof *m->returned);
        m->poured = calloc(nodes, sizeof *m->poured);
        m->around = calloc(nodes, sizeof *m->around);
        m->loaded = calloc(nodes, sizeof *m->loaded);
        m->held = calloc(names, sizeof *m->held);
        m->means = calloc(names, sizeof *m->means);
        m->function = calloc(names, sizeof *m->function);
        if (m->flow == NULL || m->texts == NULL || m->returned == NULL || m->poured == NULL || m->around == NULL || m->loaded == NULL
            || m->held == NULL || m->means == NULL || m->function == NULL)
            rc = -1;
    }
    if (rc == 0) {
        index_texts(m);
        look_at_texts(m, tree.count);
        find_functions(m);
        find_meanings(m);
        follow_data(m, trails);
        if (trails != NULL && trails->count > 0)
            rc = follow_texts(m, tree.count, trails);
    }
    int is_cut = rc == 0 && m->is_cut;
    if (m != NULL) {
        free(rc == 0 || m->first_flow == NULL ? m->flow : m->first_flow);
        free(m->texts);
        free(m->returned);
        free(m->poured);
        free(m->around);
        free(m->loaded);
        free(m->held);
        free(m->means);
        free(m->function);
        js_names_free(&m->names);
    }
    js_tree_free(&tree);
    free(m);
    return rc == 0 ? is_cut : rc;
}

int behaviour_add(behaviour_map *map, const unsigned char *code, size_t len, text_trails *trails)
{
    int rc = 0, is_cut = 0;
    for (size_t at = 0; at < len && rc >= 0; at += BEHAVIOUR_PART_BYTES) {
        size_t n = len - at < BEHAVIOUR_PART_BYTES ? len - at : BEHAVIOUR_PART_BYTES;
        if (n > BIG_WORK_BYTES)
            big_work_begin();
        rc = add_slice(map, code + at, n, trails);
        is_cut |= rc > 0;
        if (n > BIG_WORK_BYTES)
            big_work_end();
    }
    return rc < 0 ? rc : is_cut;
}

const char *behaviour_name(int i)
{
    return i >= 0 && i < ACTION_COUNT ? action_names[i] : NULL;
}

/* Returns how many bits are set in x. */
static unsigned bits_in(uint64_t x)
{
    x -= x >> 1 & UINT64_C(0x5555555555555555);
    x = (x & UINT64_C(0x3333333333333333)) + (x >> 2 & UINT64_C(0x3333333333333333));
    x = (x + (x >> 4)) & UINT64_C(0x0F0F0F0F0F0F0F0F);
    return (unsigned)(x * UINT64_C(0x0101010101010101) >> 56);
}

size_t behaviour_size(const behaviour_map *map)
{
    size_t size = bits_in(map->actions) + bits_in(map->at_load) + bits_in(map->facts);
    for (int a = 0; a < ACTION_COUNT; a++)
        size += bits_in(map->flows[a]);
    return size;
}

int behaviour_push(behaviour_list *list, const behaviour_map *map)
{
    if (list->count == list->cap) {
        size_t cap = list->cap ? list->cap * 2 : 64;
        behaviour_map *more = realloc(list->items, cap * sizeof *more);
        if (more == NULL)
            return -1;
        list->items = more;
        list->cap = cap;
    }
    list->items[list->count++] = *map;
    return 0;
}

/* Returns how many bits two maps share. */
static size_t shared_bits(const behaviour_map *a, const behaviour_map *b)
{
    size_t n = bits_in(a->actions & b->actions) + bits_in(a->at_load & b->at_load) + bits_in(a->facts & b->facts);
    for (uint64_t left = a->actions; left != 0; left &= left - 1) {
        unsigned i = bits_in((left & (0 - left)) - 1);
        n += bits_in(a->flows[i] & b->flows[i]);
    }
    return n;
}

/* Returns how alike map, which has size bits, is to the BEHAVIOUR_NEAR maps of list that are most like it, on average. */
static double nearest_in(const behaviour_map *map, size_t size, const behaviour_list *list)
{
    double best[BEHAVIOUR_NEAR] = {0}, sum = 0;
    for (size_t i = 0; i < list->count; i++) {
        size_t shared = shared_bits(map, &list->items[i]);
        size_t together = size + behaviour_size(&list->items[i]) - shared;
        double like = together > 0 ? (double)shared / (double)together : 0.0;
        for (int k = 0; k < BEHAVIOUR_NEAR; k++)
            if (like > best[k]) {
                double lower = best[k];
                best[k] = like;
                like = lower;
            }
    }
    for (int k = 0; k < BEHAVIOUR_NEAR; k++)
        sum += best[k];
    return sum / BEHAVIOUR_NEAR;
}

double behaviour_likeness(const behaviour_map *map, const behaviour_list *malware, const behaviour_list *harmless)
{
    size_t size = behaviour_size(map);
    return nearest_in(map, size, malware) - nearest_in(map, size, harmless);
}

/* Returns 1 when map holds the step: a fact, an action alone, or with into the flow of its result into that one. */
static int has_step(const behaviour_map *map, const behaviour_step *step)
{
    if (step->action >= BEHAVIOUR_ACTIONS)
        return (map->facts >> (step->action - BEHAVIOUR_ACTIONS) & 1) != 0;
    uint64_t bits = step->into >= 0 ? map->flows[step->action] : map->actions;
    return (bits >> (step->into >= 0 ? step->into : step->action) & 1) != 0;
}

/* Returns the points of step: log2 of how many times as common it is among the malware maps as among the harmless ones. */
static double step_points(const behaviour_step *step, const behaviour_list *malware, const behaviour_list *harmless)
{
    size_t bad = 0, good = 0;
    for (size_t i = 0; i < malware->count; i++)
        bad += (size_t)has_step(&malware->items[i], step);
    for (size_t i = 0; i < harmless->count; i++)
        good += (size_t)has_step(&harmless->items[i], step);
    if (bad + good < STEP_LEAST)
        return 0.0;
    return log2(((double)bad + 0.5) / ((double)malware->count + 1.0)) - log2(((double)good + 0.5) / ((double)harmless->count + 1.0));
}

size_t behaviour_steps(const behaviour_map *map, const behaviour_list *malware, const behaviour_list *harmless,
                       behaviour_step out[BEHAVIOUR_STEPS])
{
    size_t count = 0;
    for (int a = 0; a < BEHAVIOUR_ACTIONS + 64; a++)
        for (int into = -1; into < (a < BEHAVIOUR_ACTIONS ? ACTION_COUNT : 0); into++) {
            behaviour_step step = {.action = a, .into = into};
            if (!has_step(map, &step))
                continue;
            step.points = step_points(&step, malware, harmless);
            if (step.points <= 0.0)
                continue;
            size_t at = count < BEHAVIOUR_STEPS ? count++ : BEHAVIOUR_STEPS;
            for (; at > 0 && out[at - 1].points < step.points; at--)
                if (at < BEHAVIOUR_STEPS)
                    out[at] = out[at - 1];
            if (at < BEHAVIOUR_STEPS)
                out[at] = step;
        }
    return count;
}

void behaviour_free(behaviour_list *list)
{
    free(list->items);
    *list = (behaviour_list){0};
}
