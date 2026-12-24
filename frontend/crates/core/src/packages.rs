use serde::Deserialize;
use std::collections::BTreeSet;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

const MAX_DEPTH: usize = 64;

/// One package to scan.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Found {
    pub name: String,
    pub version: String,
    pub path: PathBuf,
    pub claims: Option<String>,
}

/// What a dropped folder holds: its packages, what was not judged and why, how many links were not followed and how many folders held nothing to judge.
#[derive(Debug, Default)]
pub struct Discovery {
    pub packages: Vec<Found>,
    pub unreadable: Vec<(Found, String)>,
    pub skipped_links: usize,
    pub plain_folders: usize,
}

/// The two fields of package.json that name a package.
#[derive(Deserialize, Default)]
#[serde(default)]
struct Manifest {
    name: Option<serde_json::Value>,
    version: Option<serde_json::Value>,
}

/// Splits `name@version` at the last `@` that is not the first character.
fn split_id(text: &str) -> (&str, &str) {
    match text.rfind('@') {
        Some(at) if at > 0 => (&text[..at], &text[at + 1..]),
        _ => (text, ""),
    }
}

/// Text fit to be shown: control, bidirectional and zero-width characters,
/// which could hide or reorder what is read, become U+FFFD.
pub(crate) fn clean(text: &str) -> String {
    text.chars()
        .map(|c| match c {
            '\u{ad}'
            | '\u{61c}'
            | '\u{180e}'
            | '\u{200b}'..='\u{200f}'
            | '\u{2028}'..='\u{202e}'
            | '\u{2060}'..='\u{206f}'
            | '\u{feff}'
            | '\u{e0000}'..='\u{e007f}' => '\u{fffd}',
            c if c.is_control() => '\u{fffd}',
            c => c,
        })
        .collect()
}

/// The install path below the last `node_modules` of `path`, such as `react` or
/// `@scope/x`; `None` for a path that is not below one.
fn installed_name(path: &Path) -> Option<String> {
    let parts: Vec<String> = path
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    let at = parts.iter().rposition(|p| is_modules(p))?;
    let below = &parts[at + 1..];
    (!below.is_empty()).then(|| below.join("/"))
}

/// The name and version the `package.json` in `folder` claims, each at most 256 characters.
fn manifest(folder: &Path) -> (Option<String>, Option<String>) {
    let manifest = folder.join("package.json");
    let is_plain = fs::symlink_metadata(&manifest).is_ok_and(|m| m.is_file());
    let mut bytes = Vec::new();
    if is_plain
        && let Ok(f) = fs::File::open(&manifest)
        && f.take(2 << 20).read_to_end(&mut bytes).is_ok()
    {
        let bytes = bytes.strip_prefix(b"\xef\xbb\xbf").unwrap_or(&bytes);
        let read: Manifest = serde_json::from_slice(bytes).unwrap_or_default();
        let text = |v: &Option<serde_json::Value>| {
            v.as_ref()
                .and_then(|v| v.as_str())
                .filter(|s| !s.is_empty())
                .map(|s| clean(&s.chars().take(256).collect::<String>()))
        };
        return (text(&read.name), text(&read.version));
    }
    (None, None)
}

/// Who the package file or folder at `path` is shown as. The name is never
/// taken from `package.json`: it is the install path below the last
/// `node_modules`, else the file or folder name (with its scope folder, and
/// without an ending `@<version>` that the manifest confirms). A manifest name
/// that differs is kept apart in `claims`.
pub fn identify(path: &Path) -> Found {
    let file = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.display().to_string());
    if is_tarball(path) {
        let lower = file.to_ascii_lowercase();
        let cut = if lower.ends_with(".tgz") { 4 } else { 7 };
        let (name, version) = split_id(&file[..file.len() - cut]);
        return Found {
            name: clean(&name.replace("__", "/")),
            version: clean(version),
            path: path.into(),
            claims: None,
        };
    }
    let (claimed, version) = manifest(path);
    let version = version.unwrap_or_default();
    let name = match installed_name(path) {
        Some(installed) => clean(&installed),
        None => {
            let leaf = clean(&file);
            let (before, after) = split_id(&leaf);
            let own = if !version.is_empty() && after == version {
                before.to_string()
            } else {
                leaf
            };
            match path.parent().map(leaf_of) {
                Some(scope) if scope.starts_with('@') => format!("{}/{own}", clean(&scope)),
                _ => own,
            }
        }
    };
    Found {
        claims: claimed.filter(|c| *c != name),
        name,
        version,
        path: path.into(),
    }
}

/// Whether `path` is named like an npm package file.
fn is_tarball(path: &Path) -> bool {
    let name = path.to_string_lossy().to_ascii_lowercase();
    (name.ends_with(".tgz") || name.ends_with(".tar.gz")) && path.is_file()
}

/// A folder's direct entries, split into real folders, real files and links, in name order.
struct Listing {
    dirs: BTreeSet<PathBuf>,
    files: BTreeSet<PathBuf>,
    links: usize,
}

/// Lists `dir` without following any link; symbolic links and junctions are
/// only counted. Fails when the folder or one of its entries cannot be read.
fn list(dir: &Path) -> Result<Listing, String> {
    let fail = |e: std::io::Error| format!("{} cannot be listed: {e}", dir.display());
    let mut listing = Listing {
        dirs: BTreeSet::new(),
        files: BTreeSet::new(),
        links: 0,
    };
    for entry in fs::read_dir(dir).map_err(fail)? {
        let entry = entry.map_err(fail)?;
        let kind = entry.file_type().map_err(fail)?;
        if kind.is_symlink() {
            listing.links += 1;
        } else if kind.is_dir() {
            listing.dirs.insert(entry.path());
        } else if kind.is_file() {
            listing.files.insert(entry.path());
        }
    }
    Ok(listing)
}

/// The last part of a path as text.
fn leaf_of(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default()
}

/// Whether a folder of this name is a `node_modules`, as Windows compares names.
fn is_modules(name: &str) -> bool {
    name.eq_ignore_ascii_case("node_modules")
}

/// Whether `file` is named like a JavaScript file.
fn is_script(file: &Path) -> bool {
    let name = leaf_of(file).to_ascii_lowercase();
    name.ends_with(".js") || name.ends_with(".cjs") || name.ends_with(".mjs")
}

/// Whether `dir` is a real folder and not a link to one.
fn is_real_dir(dir: &Path) -> bool {
    fs::symlink_metadata(dir).is_ok_and(|m| m.is_dir())
}

/// The state of one walk.
struct Walk<'a> {
    out: Discovery,
    cancel: &'a AtomicBool,
}

impl Walk<'_> {
    /// Lists a folder; one that cannot be listed is recorded so that it shows as not judged.
    fn list(&mut self, dir: &Path) -> Option<Listing> {
        match list(dir) {
            Ok(listing) => Some(listing),
            Err(reason) => {
                self.out.unreadable.push((identify(dir), reason));
                None
            }
        }
    }

    /// Records a folder that is left unjudged, and why.
    fn unjudged(&mut self, dir: &Path, reason: &str) {
        self.out.unreadable.push((identify(dir), reason.into()));
    }

    /// Whether to leave a folder alone: the walk was cancelled, or the folder is
    /// too deep, which is recorded.
    fn stops(&mut self, dir: &Path, depth: usize) -> bool {
        if depth > MAX_DEPTH {
            self.unjudged(dir, "Folders nested this deeply are not searched");
        }
        depth > MAX_DEPTH || self.cancel.load(Ordering::Relaxed)
    }

    /// Records JavaScript that lies loose where only package folders belong.
    fn loose_scripts(&mut self, dir: &Path, listing: &Listing) {
        if listing.files.iter().any(|f| is_script(f)) {
            let mut found = identify(dir);
            let parent = dir.parent().map(leaf_of).unwrap_or_default();
            found.name = clean(&format!("{parent}/{}", leaf_of(dir)));
            found.claims = None;
            self.out.unreadable.push((
                found,
                "JavaScript directly in node_modules is not judged".into(),
            ));
        }
    }

    /// Adds every package of a node_modules folder, its scopes and what its
    /// hidden folders (such as pnpm's `.pnpm`) hold.
    fn modules(&mut self, dir: &Path, depth: usize, count_links: bool) {
        if self.stops(dir, depth) {
            return;
        }
        let Some(listing) = self.list(dir) else {
            return;
        };
        if count_links {
            self.out.skipped_links += listing.links;
        }
        self.loose_scripts(dir, &listing);
        for child in listing.dirs {
            let name = leaf_of(&child);
            if is_modules(&name) {
                self.modules(&child, depth + 1, count_links);
            } else if name.starts_with('.') {
                self.search(&child, depth + 1, false);
                if self.holds_code(&child, depth + 1) {
                    self.unjudged(&child, "JavaScript in a hidden folder is not judged");
                }
            } else if name.starts_with('@') {
                let Some(scope) = self.list(&child) else {
                    continue;
                };
                if count_links {
                    self.out.skipped_links += scope.links;
                }
                self.loose_scripts(&child, &scope);
                for package in scope.dirs {
                    if is_modules(&leaf_of(&package)) {
                        self.modules(&package, depth + 1, count_links);
                    } else {
                        self.package(&package, depth + 1);
                    }
                }
            } else {
                self.package(&child, depth + 1);
            }
        }
    }

    /// Looks for node_modules folders at any depth below the folders of `listing`.
    fn inside(&mut self, listing: Listing, depth: usize, count_links: bool) {
        if count_links {
            self.out.skipped_links += listing.links;
        }
        for dir in listing.dirs {
            if is_modules(&leaf_of(&dir)) {
                self.modules(&dir, depth + 1, count_links);
            } else {
                self.search(&dir, depth + 1, count_links);
            }
        }
    }

    /// Looks for node_modules folders at any depth below `dir`.
    fn search(&mut self, dir: &Path, depth: usize, count_links: bool) {
        if self.stops(dir, depth) {
            return;
        }
        if let Some(listing) = self.list(dir) {
            self.inside(listing, depth, count_links);
        }
    }

    /// Adds one package folder and every package bundled at any depth inside it.
    fn package(&mut self, dir: &Path, depth: usize) {
        if self.stops(dir, depth) {
            return;
        }
        let Some(listing) = self.list(dir) else {
            return;
        };
        let empty =
            listing.files.is_empty() && listing.dirs.iter().all(|d| is_modules(&leaf_of(d)));
        if !empty {
            self.out.packages.push(identify(dir));
        }
        self.inside(listing, depth, true);
    }

    /// Takes a chosen folder of package folders and package files apart.
    fn collection(&mut self, path: &Path, listing: Listing, depth: usize) {
        let mut scope_links = 0;
        let mut children = Vec::new();
        for dir in &listing.dirs {
            if leaf_of(dir).starts_with('@') {
                if let Some(scope) = self.list(dir) {
                    scope_links += scope.links;
                    if scope.files.iter().any(|f| is_script(f)) {
                        self.unjudged(dir, "JavaScript directly in a scope folder is not judged");
                    }
                    children.extend(scope.dirs);
                }
            } else {
                children.push(dir.clone());
            }
        }
        let (packages, others): (Vec<PathBuf>, Vec<PathBuf>) =
            children.into_iter().partition(|dir| {
                list(dir).map_or(true, |inside| {
                    looks_like_package(&inside) || is_real_dir(&dir.join("node_modules"))
                })
            });
        let tarballs: Vec<&PathBuf> = listing.files.iter().filter(|f| is_tarball(f)).collect();
        let own_code = looks_like_package(&listing);
        let whole = packages.is_empty() && tarballs.is_empty() && !listing.dirs.is_empty();
        for tarball in &tarballs {
            self.out.packages.push(identify(tarball));
        }
        if own_code || whole {
            self.package(path, depth);
            return;
        }
        self.out.skipped_links += listing.links + scope_links;
        for child in packages {
            self.package(&child, depth + 1);
        }
        for child in others {
            let before = self.out.packages.len() + self.out.unreadable.len();
            self.search(&child, depth + 1, true);
            if self.holds_code(&child, depth + 1) {
                self.unjudged(
                    &child,
                    "It holds JavaScript or a package.json further down but is not a package folder, so it was not judged",
                );
            } else if before == self.out.packages.len() + self.out.unreadable.len()
                && !leaf_of(&child).starts_with('.')
            {
                self.out.plain_folders += 1;
            }
        }
    }

    /// Whether there is JavaScript or a `package.json` anywhere below `dir`
    /// outside its node_modules, or a folder that cannot be looked into.
    fn holds_code(&self, dir: &Path, depth: usize) -> bool {
        if depth > MAX_DEPTH {
            return true;
        }
        if self.cancel.load(Ordering::Relaxed) {
            return false;
        }
        list(dir).map_or(true, |listing| {
            looks_like_package(&listing)
                || listing
                    .dirs
                    .iter()
                    .filter(|d| !is_modules(&leaf_of(d)))
                    .any(|d| self.holds_code(d, depth + 1))
        })
    }
}

/// Whether a folder's own files make it a package.
fn looks_like_package(listing: &Listing) -> bool {
    listing
        .files
        .iter()
        .any(|f| is_script(f) || leaf_of(f).eq_ignore_ascii_case("package.json"))
}

/// Finds what to scan at `path`: a package file or script, a project (every
/// package of its node_modules folders), one package folder, or a folder of
/// package folders. A node_modules at any depth is searched. Links below `path`
/// are never followed. Blocks; run it on a thread.
pub fn discover(path: &Path, cancel: &AtomicBool) -> Result<Discovery, String> {
    let meta = fs::metadata(path).map_err(|e| format!("{} cannot be read: {e}", path.display()))?;
    let mut walk = Walk {
        out: Discovery::default(),
        cancel,
    };
    if meta.is_file() {
        walk.out.packages.push(identify(path));
        return Ok(walk.out);
    }
    let parent = path.parent().map(leaf_of).unwrap_or_default();
    let grandparent = path
        .parent()
        .and_then(Path::parent)
        .map(leaf_of)
        .unwrap_or_default();
    let installed = is_modules(&parent) || (parent.starts_with('@') && is_modules(&grandparent));
    let is_scope = leaf_of(path).starts_with('@') && !path.join("package.json").is_file();
    if is_modules(&leaf_of(path)) {
        walk.modules(path, 0, true);
    } else if installed && !is_scope {
        walk.package(path, 0);
    } else if is_real_dir(&path.join("node_modules")) {
        walk.search(path, 0, true);
    } else {
        let Some(listing) = walk.list(path) else {
            return Ok(walk.out);
        };
        if listing
            .files
            .iter()
            .any(|f| leaf_of(f).eq_ignore_ascii_case("package.json"))
        {
            walk.package(path, 0);
        } else {
            walk.collection(path, listing, 0);
        }
    }
    Ok(walk.out)
}

/// An npm package the user typed: its name and, when given, a version, range or tag.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NpmSpec {
    pub name: String,
    pub spec: Option<String>,
}

/// Whether one part of a package name holds only characters npm allows.
fn valid_part(part: &str) -> bool {
    !part.is_empty()
        && !part.starts_with(['.', '_'])
        && part
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"-._~".contains(&b))
}

/// Reads `name`, `name@version`, `@scope/name@range` or `name@tag`, or says in plain words what is wrong.
pub fn parse_npm_spec(text: &str) -> Result<NpmSpec, String> {
    let text = text.trim();
    if text.is_empty() {
        return Err("Type the name of an npm package.".into());
    }
    let (name, spec) = match text.char_indices().skip(1).find(|&(_, c)| c == '@') {
        Some((at, _)) => (&text[..at], Some(text[at + 1..].trim())),
        None => (text, None),
    };
    let bad_name = || {
        format!(
            "\"{name}\" is not an npm package name. Names use letters, digits, - . _ ~, \
             such as left-pad or @babel/core."
        )
    };
    let valid = match name.strip_prefix('@') {
        Some(scoped) => scoped
            .split_once('/')
            .is_some_and(|(scope, rest)| valid_part(scope) && valid_part(rest)),
        None => valid_part(name),
    };
    if !valid || name.len() > 214 || name == "node_modules" {
        return Err(bad_name());
    }
    let spec = match spec {
        None => None,
        Some(s)
            if !s.is_empty()
                && s.len() <= 100
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b" .^~<>=*|+-_".contains(&b)) =>
        {
            Some(s.to_string())
        }
        Some(s) => {
            return Err(format!(
                "\"{s}\" is not a version, range or tag. Try 1.2.3, ^1.2 or latest."
            ));
        }
    };
    Ok(NpmSpec {
        name: name.into(),
        spec,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn npm_specs_are_read_and_refused() {
        let ok = |text: &str, name: &str, spec: Option<&str>| {
            let parsed = parse_npm_spec(text).unwrap();
            assert_eq!(
                (parsed.name.as_str(), parsed.spec.as_deref()),
                (name, spec),
                "{text}"
            );
        };
        ok("left-pad", "left-pad", None);
        ok("@babel/core@7", "@babel/core", Some("7"));
        ok("@babel/core", "@babel/core", None);
        ok("foo@latest", "foo", Some("latest"));
        ok(" JSONStream@>= 1.0 <2 ", "JSONStream", Some(">= 1.0 <2"));
        for bad in [
            "",
            "@",
            "@babel",
            "a/b",
            "../x",
            ".x",
            "a b",
            "foo@",
            "foo@file:../x",
            "foo@https://x/y.tgz",
            "é",
            "é@1",
            "@a/b/c",
            "x?y",
        ] {
            assert!(parse_npm_spec(bad).is_err(), "{bad} was accepted");
        }
    }

    /// Writes one small package folder for a test.
    fn package(dir: &Path, name: &str, version: &str) {
        fs::create_dir_all(dir).unwrap();
        let text = format!(r#"{{"name":"{name}","version":"{version}"}}"#);
        fs::write(dir.join("package.json"), text).unwrap();
    }

    /// Opens a folder so that nobody else can list it while the handle lives.
    #[cfg(windows)]
    fn lock_folder(dir: &Path) -> fs::File {
        use std::os::windows::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .custom_flags(0x0200_0000)
            .open(dir)
            .unwrap()
    }

    #[cfg(windows)]
    #[test]
    fn a_folder_that_cannot_be_listed_is_kept_as_not_judged() {
        let root = crate::scratch("discover_locked");
        let modules = root.join("node_modules");
        package(&modules.join("open"), "open", "1.0.0");
        package(&modules.join("shut"), "shut", "2.0.0");
        package(&modules.join("@s").join("inner"), "@s/inner", "1.0.0");
        let many = crate::scratch("discover_locked_many");
        package(&many.join("x"), "x", "1.0.0");
        package(&many.join("y"), "y", "1.0.0");
        let _locks = [
            lock_folder(&modules.join("shut")),
            lock_folder(&modules.join("@s")),
            lock_folder(&many.join("y")),
        ];
        let stop = AtomicBool::new(false);
        let names = |found: &Discovery| {
            let mut names: Vec<String> = found
                .unreadable
                .iter()
                .map(|(f, reason)| {
                    assert!(reason.contains("cannot be listed"), "{reason}");
                    f.path.file_name().unwrap().to_string_lossy().into_owned()
                })
                .collect();
            names.sort();
            names
        };
        let found = discover(&root, &stop).unwrap();
        assert_eq!(names(&found), ["@s", "shut"]);
        assert_eq!(found.packages.len(), 1);
        let found = discover(&many, &stop).unwrap();
        assert_eq!(names(&found), ["y"]);
        assert_eq!(found.packages.len(), 1);
        let found = discover(&modules.join("shut"), &stop).unwrap();
        assert_eq!(names(&found), ["shut"]);
    }

    #[test]
    fn a_project_gives_nested_and_scoped_packages_and_no_links() {
        let root = crate::scratch("discover_project");
        package(&root, "project", "1.0.0");
        let modules = root.join("node_modules");
        package(&modules.join("a"), "a", "1.0.0");
        package(
            &modules.join("a").join("node_modules").join("b"),
            "b",
            "2.0.0",
        );
        package(&modules.join("@s").join("c"), "@s/c", "3.0.0");
        package(&modules.join(".bin"), "hidden", "0.0.0");
        fs::create_dir_all(modules.join("folder-only@4.5.6")).unwrap();
        fs::write(modules.join("folder-only@4.5.6").join("index.js"), "1").unwrap();
        let linked = std::process::Command::new("cmd")
            .args(["/c", "mklink", "/J"])
            .arg(modules.join("loop"))
            .arg(&root)
            .stdout(std::process::Stdio::null())
            .status()
            .is_ok_and(|s| s.success());
        let found = discover(&root, &AtomicBool::new(false)).unwrap();
        let mut names: Vec<String> = found
            .packages
            .iter()
            .map(|p| format!("{}@{}", p.name, p.version))
            .collect();
        names.sort();
        assert_eq!(
            names,
            ["@s/c@3.0.0", "a@1.0.0", "b@2.0.0", "folder-only@4.5.6@"]
        );
        assert_eq!(found.skipped_links, usize::from(linked));
        let one = discover(&modules.join("@s").join("c"), &AtomicBool::new(false)).unwrap();
        assert_eq!(one.packages.len(), 1);
        if linked {
            fs::remove_dir(modules.join("loop")).unwrap();
        }
        let many = root.join("many");
        package(&many.join("x"), "x", "1.0.0");
        package(&many.join("@s").join("y"), "@s/y", "1.0.0");
        let found = discover(&many, &AtomicBool::new(false)).unwrap();
        assert_eq!(found.packages.len(), 2);
    }

    /// The names of the packages and of the unjudged entries, each list sorted.
    fn found_names(found: &Discovery) -> (Vec<&str>, Vec<&str>) {
        let mut packages: Vec<&str> = found.packages.iter().map(|f| f.name.as_str()).collect();
        let mut unjudged: Vec<&str> = found
            .unreadable
            .iter()
            .map(|(f, _)| f.name.as_str())
            .collect();
        packages.sort();
        unjudged.sort();
        (packages, unjudged)
    }

    #[test]
    fn bundled_packages_are_found_at_any_depth_and_loose_scripts_are_reported() {
        let root = crate::scratch("discover_bundled");
        let modules = root.join("node_modules");
        let outer = modules.join("outer");
        package(&outer, "outer", "1.0.0");
        package(&outer.join("lib/node_modules/deep"), "deep", "1.0.0");
        package(
            &outer.join(".hidden/x/node_modules/dotted"),
            "dotted",
            "1.0.0",
        );
        package(&modules.join(".store/a@1/node_modules/a"), "a", "1.0.0");
        package(&modules.join(".pnpm/b@1/node_modules/b"), "b", "1.0.0");
        package(
            &root.join("apps/web/node_modules/web-dep"),
            "web-dep",
            "1.0.0",
        );
        fs::write(modules.join("loose.js"), "1").unwrap();
        fs::write(modules.join("other.mjs"), "1").unwrap();
        fs::create_dir_all(modules.join(".cache/x")).unwrap();
        fs::write(modules.join(".cache/x/y.js"), "1").unwrap();
        let stop = AtomicBool::new(false);
        let found = discover(&root, &stop).unwrap();
        let (packages, unjudged) = found_names(&found);
        assert_eq!(packages, ["a", "b", "deep", "dotted", "outer", "web-dep"]);
        assert_eq!(unjudged, [".cache", "discover_bundled/node_modules"]);
        assert_eq!(
            found.unreadable[0].1,
            "JavaScript directly in node_modules is not judged"
        );
        let found = discover(&outer, &stop).unwrap();
        assert_eq!(found_names(&found).0, ["deep", "dotted", "outer"]);
        package(&modules.join("@s/one"), "@s/one", "1.0.0");
        package(&modules.join("@s/two"), "@s/two", "1.0.0");
        let found = discover(&modules.join("@s"), &stop).unwrap();
        assert_eq!(found_names(&found).0, ["@s/one", "@s/two"]);
        let alone = crate::scratch("discover_alone");
        package(&alone, "alone", "1.0.0");
        package(&alone.join("lib/node_modules/inner"), "inner", "1.0.0");
        let found = discover(&alone, &stop).unwrap();
        assert_eq!(found_names(&found).0, ["discover_alone", "inner"]);
    }

    #[test]
    fn a_manifest_does_not_choose_the_shown_name() {
        let root = crate::scratch("discover_names");
        let modules = root.join("node_modules");
        package(&modules.join("evil"), "react", "1.0.0");
        package(&modules.join("@s/x"), "@s/x", "1.0.0");
        package(&modules.join("hid"), "a\\u202eb\\u200bc\\nd", "1\\u0007");
        let found = identify(&modules.join("evil"));
        assert_eq!(
            (found.name.as_str(), found.claims.as_deref()),
            ("evil", Some("react"))
        );
        let found = identify(&modules.join("@s/x"));
        assert_eq!((found.name.as_str(), found.claims), ("@s/x", None));
        let found = identify(&modules.join("hid"));
        assert_eq!(
            found.claims.as_deref(),
            Some("a\u{fffd}b\u{fffd}c\u{fffd}d")
        );
        assert_eq!(found.version, "1\u{fffd}");
        assert_eq!(clean("a\u{202e}\u{feff}\tz"), "a\u{fffd}\u{fffd}\u{fffd}z");
        package(&root.join("lodash@4.0.0"), "lodash", "4.0.0");
        let found = identify(&root.join("lodash@4.0.0"));
        assert_eq!((found.name.as_str(), found.claims), ("lodash", None));
        package(&root.join("lodash@9.9.9"), "other", "4.0.0");
        let found = identify(&root.join("lodash@9.9.9"));
        assert_eq!(
            (found.name.as_str(), found.claims.as_deref()),
            ("lodash@9.9.9", Some("other"))
        );
    }

    #[test]
    fn a_folder_of_packages_reports_what_it_does_not_judge() {
        let root = crate::scratch("discover_collection");
        package(&root.join("good"), "good", "1.0.0");
        for dir in ["code/src", "manifest/package", "empty", "text", ".git"] {
            fs::create_dir_all(root.join(dir)).unwrap();
        }
        fs::write(root.join("code/src/a.js"), "1").unwrap();
        fs::write(root.join("manifest/package/package.json"), "{}").unwrap();
        fs::write(root.join("text/readme.txt"), "1").unwrap();
        package(&root.join(".store/k/node_modules/kept"), "kept", "1.0.0");
        let found = discover(&root, &AtomicBool::new(false)).unwrap();
        let (packages, unjudged) = found_names(&found);
        assert_eq!(packages, ["good", "kept"]);
        assert_eq!(unjudged, ["code", "manifest"]);
        assert_eq!(found.plain_folders, 2);
    }
}
