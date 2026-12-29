//! The actions and facts that the scanner's maps of a package are made of, in words for people.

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

/// Every fact about a package that the maps hold next to its actions, by the name the scanner gives it, in the scanner's
/// order, and what it says. Rules cannot ask for facts.
pub const FACTS: [(&str, &str); 29] = [
    (
        "package.install_runs_code",
        "runs JavaScript when it is installed",
    ),
    (
        "package.install_runs_command",
        "runs a command when it is installed",
    ),
    ("package.no_repository", "names no repository"),
    ("package.no_description", "has no description"),
    ("package.no_license", "names no license"),
    ("package.no_readme", "has no readme"),
    ("package.up_to_3_files", "has at most 3 files"),
    ("package.up_to_8_files", "has at most 8 files"),
    ("package.under_5_kb", "is smaller than 5 KB"),
    ("package.under_50_kb", "is smaller than 50 KB"),
    ("package.over_1_mb", "is larger than 1 MB"),
    ("package.no_dependencies", "needs no other packages"),
    ("package.version_over_90", "has a version of 90 or more"),
    ("package.version_1.0.0", "has version 1.0.0"),
    ("package.version_0", "has a version below 1"),
    ("package.has_program", "brings a command"),
    ("package.no_main_file", "names no main file"),
    ("package.empty_test", "has npm's empty test script"),
    ("package.has_build", "has a build script"),
    (
        "package.has_dev_dependencies",
        "lists packages for its development",
    ),
    ("package.no_author", "names no author"),
    ("package.has_types", "brings TypeScript types"),
    ("package.has_tests", "brings its tests"),
    ("package.no_keywords", "has no keywords"),
    ("package.has_native_file", "brings a compiled program"),
    ("package.has_shell_file", "brings a shell file"),
    ("package.has_built_folder", "has a folder of built files"),
    ("package.scoped", "belongs to a scope"),
    ("package.one_js_file", "has a single JavaScript file"),
];

/// Returns what the name `name` has in `list`.
fn find(list: &[(&str, &'static str)], name: &str) -> Option<&'static str> {
    let entry = list.iter().find(|(known, _)| *known == name);
    entry.map(|(_, text)| *text)
}

/// Returns what the action called `name` is, or `None` when this version of the app does not know it.
pub fn text(name: &str) -> Option<&'static str> {
    find(&ACTIONS, name)
}

/// Returns what the fact called `name` says about a package, or `None` when this version of the app does not know it.
pub fn fact_text(name: &str) -> Option<&'static str> {
    find(&FACTS, name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    /// Returns the names in the list that `start` begins in the source file `name` of the scanner.
    fn scanner_names(name: &str, start: &str) -> Vec<String> {
        let source = format!("{}/../../../src/{name}", env!("CARGO_MANIFEST_DIR"));
        let code = std::fs::read_to_string(source).unwrap();
        let list = code.split(start).nth(1).unwrap();
        let list = list.split("#define AS_ENUM").next().unwrap();
        let names = list.split('"').skip(1).step_by(2);
        names.map(String::from).collect()
    }

    #[test]
    fn every_action_and_fact_of_the_scanner_has_words_of_its_own() {
        let names = |list: &[(&str, &str)]| -> Vec<String> {
            list.iter().map(|(name, _)| name.to_string()).collect()
        };
        let actions = scanner_names("behaviour.c", "#define ACTIONS(X)");
        assert_eq!(actions, names(&ACTIONS));
        let facts = scanner_names("facts.c", "#define FACTS(X)");
        assert_eq!(facts, names(&FACTS));
        let all = ACTIONS.iter().chain(&FACTS);
        let texts: HashSet<&str> = all.map(|(_, text)| *text).collect();
        assert_eq!(texts.len(), ACTIONS.len() + FACTS.len());
        assert_eq!(text("file.read"), Some("reads a file"));
        assert_eq!(text("file.reads"), None);
        assert_eq!(fact_text("package.no_readme"), Some("has no readme"));
        assert_eq!(fact_text("file.read"), None);
    }
}
