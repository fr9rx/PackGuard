//! The actions that the scanner's maps of a package are made of, in words for people.

/// Every action by the name the scanner gives it, in the scanner's order, and what it is.
pub const ACTIONS: [(&str, &str); 64] = [
    ("env.all", "reads all environment variables"),
    ("env.one", "reads an environment variable"),
    ("env.secret", "reads a secret from the environment"),
    ("machine.name", "reads the machine or user name"),
    ("home.folder", "looks up the home folder"),
    ("file.read", "reads a file"),
    ("file.list", "lists a folder"),
    ("web.get", "fetches from the web"),
    ("web.send", "sends to the web"),
    ("dns", "looks up a host name"),
    ("program.start", "starts a program"),
    ("code.run", "runs text as code"),
    ("module.load", "loads a module chosen while running"),
    ("file.write", "writes a file"),
    ("file.mode", "changes file permissions"),
    ("file.delete", "deletes a file"),
    ("decode", "decodes text"),
    ("encode", "encodes text"),
    ("characters", "builds text from character codes"),
    ("xor", "mixes bits with a key"),
    ("decrypt", "decrypts data"),
    ("encrypt", "encrypts data"),
    ("timer", "waits or repeats"),
    ("program.hidden", "hides a program it starts"),
    ("socket", "opens a direct connection"),
    ("server", "waits for connections"),
    ("clipboard", "uses the clipboard"),
    ("keys", "watches typing"),
    ("browser.storage", "reads cookies or browser storage"),
    ("page.change", "adds code to a web page"),
    ("page.redirect", "sends the browser elsewhere"),
    ("wallet", "uses a crypto wallet"),
    ("secret.name", "handles a password or key"),
    ("machine.system", "checks the operating system"),
    ("database", "opens a local database"),
    ("chat.send", "sends a chat message or mail"),
    ("errors.hidden", "hides errors"),
    ("temp.folder", "uses the folder for temporary files"),
    ("own.file", "reads its own files"),
    ("browser.screen", "identifies the browser"),
    ("text.chat", "holds the address of a chat hook"),
    ("text.ip", "holds a bare IP address"),
    (
        "text.catcher",
        "holds the address of a request catcher or tunnel",
    ),
    ("text.free_host", "holds an address at a free host"),
    (
        "text.paste_site",
        "holds an address at a paste or file site",
    ),
    ("text.address", "holds an unknown web address"),
    (
        "text.browser_files",
        "names files where browsers keep logins",
    ),
    ("text.wallet_files", "names files of crypto wallets"),
    ("text.secret_files", "names files with keys or tokens"),
    (
        "text.cloud_keys",
        "names the address where clouds hand out keys",
    ),
    (
        "text.autostart",
        "names a place that starts programs at login",
    ),
    ("text.shell", "holds a shell command"),
    ("text.program", "names a program file"),
    ("text.long_code", "holds a long encoded text"),
    (
        "text.own_address",
        "names a service that tells one's own address",
    ),
    ("text.wallet_address", "holds a crypto address"),
    ("text.blockchain", "names a blockchain service"),
    ("text.this_machine", "names this machine as an address"),
    ("text.npm", "names the npm registry"),
    ("text.hidden", "holds text hidden in an encoding"),
    (
        "text.known_address",
        "holds the address of a well-known site",
    ),
    ("hook", "replaces a built-in function"),
    ("spy.tool", "uses a tool for remote control or recording"),
    ("pack", "packs or unpacks files"),
];

/// Returns what the action called `name` is, or `None` when this version of the app does not know it.
pub fn text(name: &str) -> Option<&'static str> {
    ACTIONS
        .iter()
        .find(|(known, _)| *known == name)
        .map(|(_, text)| *text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn every_action_of_the_scanner_has_words_of_its_own() {
        let source = concat!(env!("CARGO_MANIFEST_DIR"), "/../../../src/behaviour.c");
        let code = std::fs::read_to_string(source).unwrap();
        let list = code.split("#define ACTIONS(X)").nth(1).unwrap();
        let list = list.split("#define AS_ENUM").next().unwrap();
        let names: Vec<&str> = list.split('"').skip(1).step_by(2).collect();
        let known: Vec<&str> = ACTIONS.iter().map(|(name, _)| *name).collect();
        assert_eq!(names, known);
        let texts: HashSet<&str> = ACTIONS.iter().map(|(_, text)| *text).collect();
        assert_eq!(texts.len(), ACTIONS.len());
        assert_eq!(text("file.read"), Some("reads a file"));
        assert_eq!(text("file.reads"), None);
    }
}
