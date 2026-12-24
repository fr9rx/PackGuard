use crate::http;
use crate::packages::NpmSpec;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use serde::Deserialize;
use sha1::Sha1;
use sha2::{Digest, Sha512};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

const REGISTRY: &str = "https://registry.npmjs.org/";
const MAX_PACKAGE: u64 = 512 << 20;
const LOCK: &str = "in-use";

/// The registry's hashes and address of one version.
#[derive(Deserialize, Default, Clone)]
#[serde(default)]
pub struct Dist {
    pub tarball: String,
    pub integrity: Option<String>,
    pub shasum: Option<String>,
}

/// One version of the registry's document.
#[derive(Deserialize, Default)]
#[serde(default)]
struct Version {
    dist: Dist,
}

/// The registry's abbreviated document about a package.
#[derive(Deserialize, Default)]
#[serde(default)]
pub struct Packument {
    #[serde(rename = "dist-tags")]
    tags: HashMap<String, String>,
    versions: HashMap<String, Version>,
}

/// Rewrites one npm range without `||` into the comma form of the semver crate.
fn requirement(range: &str) -> Option<semver::VersionReq> {
    let range = range.trim();
    if range.is_empty() {
        return Some(semver::VersionReq::STAR);
    }
    let strip = |v: &str| v.trim_start_matches('v').to_string();
    let parts: Vec<String> = if let Some((from, to)) = range.split_once(" - ") {
        vec![
            format!(">={}", strip(from.trim())),
            format!("<={}", strip(to.trim())),
        ]
    } else {
        let mut parts: Vec<String> = Vec::new();
        let mut operator = String::new();
        for word in range.split_whitespace() {
            let at = word
                .find(|c: char| c.is_ascii_digit() || "xX*v".contains(c))
                .unwrap_or(word.len());
            let (op, version) = word.split_at(at);
            operator.push_str(op);
            if version.is_empty() {
                continue;
            }
            let mut version = strip(version);
            let op = std::mem::take(&mut operator).replace("~>", "~");
            let core = version.split(['-', '+']).next().unwrap_or("");
            let wild = core.split('.').any(|p| matches!(p, "x" | "X" | "*"));
            if wild {
                version = core
                    .split('.')
                    .take_while(|p| !matches!(*p, "x" | "X" | "*"))
                    .collect::<Vec<_>>()
                    .join(".");
                if version.is_empty() {
                    version = "*".into();
                }
            }
            let dots = version
                .split(['-', '+'])
                .next()
                .unwrap_or("")
                .matches('.')
                .count();
            parts.push(match (op.as_str(), version.as_str()) {
                (_, "*") => "*".into(),
                ("", v) if dots == 2 => format!("={v}"),
                ("", v) if dots == 1 => format!("~{v}"),
                ("", v) => format!("^{v}"),
                (op, v) => format!("{op}{v}"),
            });
        }
        parts
    };
    semver::VersionReq::parse(&parts.join(", ")).ok()
}

/// Picks the version `spec` means: an exact version, a dist-tag, or the highest
/// version of a range (the `latest` one when it fits). No spec means `latest`.
pub fn resolve(document: &Packument, spec: &NpmSpec) -> Result<(String, Dist), String> {
    let name = &spec.name;
    let wanted = spec.spec.as_deref().unwrap_or("latest");
    let exact = wanted.trim_start_matches(['=', 'v']);
    let chosen = if document.versions.contains_key(exact) {
        Some(exact.to_string())
    } else if let Some(tagged) = document.tags.get(wanted) {
        Some(tagged.clone())
    } else {
        let ranges: Vec<semver::VersionReq> = wanted.split("||").filter_map(requirement).collect();
        let fits = |text: &str| {
            semver::Version::parse(text)
                .ok()
                .filter(|v| ranges.iter().any(|r| r.matches(v)))
        };
        let latest = document.tags.get("latest").filter(|v| fits(v).is_some());
        latest.cloned().or_else(|| {
            document
                .versions
                .keys()
                .filter_map(|k| Some((fits(k)?, k)))
                .max_by(|a, b| a.0.cmp(&b.0))
                .map(|(_, k)| k.clone())
        })
    };
    let version = chosen.ok_or_else(|| format!("{name} has no version or tag \"{wanted}\"."))?;
    if semver::Version::parse(&version).is_err() {
        return Err(format!(
            "{name}: the registry names a version that is not valid."
        ));
    }
    let dist = document
        .versions
        .get(&version)
        .map(|v| v.dist.clone())
        .ok_or_else(|| format!("{name}@{version} is not in the registry."))?;
    Ok((version, dist))
}

/// Whether a tarball address is https on the registry's own host.
pub fn on_registry(url: &str) -> bool {
    url.starts_with(REGISTRY)
}

/// Fetches the registry's document about `name`.
fn document(agent: &ureq::Agent, name: &str) -> Result<Packument, String> {
    let url = format!("{REGISTRY}{}", name.replace('/', "%2f"));
    let mut response = agent
        .get(&url)
        .header("Accept", "application/vnd.npm.install-v1+json")
        .call()
        .map_err(|e| match e {
            ureq::Error::StatusCode(404) => format!("There is no npm package named {name}."),
            e => format!("The npm registry cannot be reached: {e}"),
        })?;
    let bytes = response
        .body_mut()
        .with_config()
        .limit(128 << 20)
        .read_to_vec()
        .map_err(|e| format!("The registry's answer about {name} broke off: {e}"))?;
    serde_json::from_slice(&bytes)
        .map_err(|e| format!("The registry's answer about {name} cannot be read: {e}"))
}

/// Which hash a download must have.
enum Expected {
    Sha512(Vec<u8>),
    Sha1(String),
}

/// The hash to check against: sha512 of `integrity`, else `shasum`.
fn expected(dist: &Dist) -> Option<Expected> {
    let sha512 = dist.integrity.as_deref().and_then(|all| {
        all.split_whitespace()
            .find_map(|one| STANDARD.decode(one.strip_prefix("sha512-")?).ok())
    });
    match sha512 {
        Some(bytes) => Some(Expected::Sha512(bytes)),
        None => dist
            .shasum
            .as_ref()
            .map(|s| Expected::Sha1(s.to_ascii_lowercase())),
    }
}

/// Lower-case hex of `bytes`.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

type Leftovers = Arc<Mutex<Vec<PathBuf>>>;

/// A downloaded package file, deleted when dropped, or by `Downloads::sweep` if still held open.
#[derive(Debug)]
pub struct Download {
    pub name: String,
    pub version: String,
    pub path: PathBuf,
    left: Leftovers,
}

impl Drop for Download {
    /// Deletes the file, remembering it when that fails.
    fn drop(&mut self) {
        if fs::remove_file(&self.path).is_err()
            && self.path.exists()
            && let Ok(mut left) = self.left.lock()
        {
            left.push(std::mem::take(&mut self.path));
        }
    }
}

/// This run's private folder for downloads.
pub struct Downloads {
    dir: PathBuf,
    lock: Option<fs::File>,
    fetches: AtomicU64,
    left: Leftovers,
}

impl Downloads {
    /// Deletes the leftovers of earlier runs under `data_dir` and makes a folder
    /// for this one. A folder another running app holds open is left alone.
    pub fn new(data_dir: &Path) -> Result<Downloads, String> {
        let root = data_dir.join("downloads");
        for entry in fs::read_dir(&root).into_iter().flatten().flatten() {
            let lock = entry.path().join(LOCK);
            if !lock.exists() || fs::remove_file(&lock).is_ok() {
                let _ = fs::remove_dir_all(entry.path());
            }
        }
        let time = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = root.join(format!("{}-{time}", std::process::id()));
        let fail = |e: std::io::Error| format!("No folder for downloads can be made: {e}");
        fs::create_dir_all(&dir).map_err(fail)?;
        let mut options = fs::OpenOptions::new();
        options.write(true).create(true).truncate(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            options.share_mode(0);
        }
        let lock = options.open(dir.join(LOCK)).map_err(fail)?;
        Ok(Downloads {
            dir,
            lock: Some(lock),
            fetches: AtomicU64::new(0),
            left: Leftovers::default(),
        })
    }

    /// Tries again to delete the files whose deletion failed.
    pub fn sweep(&self) {
        if let Ok(mut left) = self.left.lock() {
            left.retain(|path| fs::remove_file(path).is_err() && path.exists());
        }
    }

    /// The file for one fetch, with a name that no other fetch gets.
    fn slot(&self, id: &str, name: &str, version: String) -> Download {
        let number = self.fetches.fetch_add(1, Ordering::Relaxed);
        let file = format!("{number}-{}.tgz", id.replace('/', "__"));
        Download {
            path: self.dir.join(file),
            name: name.into(),
            version,
            left: self.left.clone(),
        }
    }

    /// Resolves `spec` and downloads its `.tgz`, which is only kept when its hash
    /// matches the registry's. The file is never opened or unpacked. Blocks; run
    /// it on a thread. `progress` gets bytes done and total (0 when unknown).
    pub fn fetch(
        &self,
        spec: &NpmSpec,
        cancel: &AtomicBool,
        progress: impl FnMut(u64, u64),
    ) -> Result<Download, String> {
        self.sweep();
        let agent = http::agent(0);
        let (version, dist) = resolve(&document(&agent, &spec.name)?, spec)?;
        let id = format!("{}@{version}", spec.name);
        if !on_registry(&dist.tarball) {
            return Err(format!(
                "{id}: the download address is not on registry.npmjs.org, so it was refused."
            ));
        }
        let hash = expected(&dist)
            .ok_or_else(|| format!("{id}: the registry gives no hash, so it was refused."))?;
        let download = self.slot(&id, &spec.name, version);
        let mut file = fs::File::create(&download.path)
            .map_err(|e| format!("{id} could not be saved: {e}"))?;
        let mut sha512 = Sha512::new();
        let mut sha1 = Sha1::new();
        http::download(
            &agent,
            &dist.tarball,
            &mut file,
            MAX_PACKAGE,
            cancel,
            |block| {
                sha512.update(block);
                sha1.update(block);
            },
            progress,
        )?;
        drop(file);
        let same = match hash {
            Expected::Sha512(want) => sha512.finalize().as_slice() == want,
            Expected::Sha1(want) => hex(&sha1.finalize()) == want,
        };
        if !same {
            return Err(format!(
                "{id}: the download does not match the registry's hash and was deleted."
            ));
        }
        Ok(download)
    }
}

impl Drop for Downloads {
    /// Removes this run's folder, trying for a moment while a file is still held.
    fn drop(&mut self) {
        self.lock = None;
        for _ in 0..10 {
            if fs::remove_dir_all(&self.dir).is_ok() || !self.dir.exists() {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packages::parse_npm_spec;

    #[test]
    fn versions_resolve_as_npm_does() {
        let versions = [
            "0.9.0",
            "1.0.0",
            "1.2.0",
            "1.2.5",
            "1.3.0",
            "2.0.0",
            "2.1.0-beta.1",
            "7.0.1",
            "7.5.0",
        ];
        let mut document = Packument::default();
        for v in versions {
            document.versions.insert(v.into(), Version::default());
        }
        document.tags.insert("latest".into(), "7.0.1".into());
        document.tags.insert("next".into(), "2.1.0-beta.1".into());
        let pick = |spec: &str| {
            let spec = parse_npm_spec(spec).unwrap();
            resolve(&document, &spec).map(|r| r.0)
        };
        for (spec, version) in [
            ("p", "7.0.1"),
            ("p@latest", "7.0.1"),
            ("p@next", "2.1.0-beta.1"),
            ("p@1.2.0", "1.2.0"),
            ("p@v1.2.0", "1.2.0"),
            ("p@1", "1.3.0"),
            ("p@1.2", "1.2.5"),
            ("p@1.2.x", "1.2.5"),
            ("p@^1.0.0", "1.3.0"),
            ("p@~1.2.0", "1.2.5"),
            ("p@7", "7.0.1"),
            ("p@*", "7.0.1"),
            ("p@>=1.0.0 <2", "1.3.0"),
            ("p@>= 1.0 < 1.3", "1.2.5"),
            ("p@1.0.0 - 1.2", "1.2.5"),
            ("p@^0.9 || ^2", "2.0.0"),
        ] {
            assert_eq!(pick(spec).as_deref(), Ok(version), "{spec}");
        }
        assert!(pick("p@9").is_err());
        assert!(pick("p@nightly").is_err());
    }

    #[test]
    fn only_the_registry_is_downloaded_from() {
        assert!(on_registry("https://registry.npmjs.org/a/-/a-1.0.0.tgz"));
        for bad in [
            "http://registry.npmjs.org/a.tgz",
            "https://registry.npmjs.org.evil.example/a.tgz",
            "https://registry.npmjs.org@evil.example/a.tgz",
            "https://evil.example/a.tgz",
        ] {
            assert!(!on_registry(bad), "{bad}");
        }
    }

    #[test]
    fn leftovers_go_and_a_running_folder_stays() {
        let data = crate::scratch("npm_leftovers");
        let old = data.join("downloads").join("crashed");
        fs::create_dir_all(&old).unwrap();
        fs::write(old.join(LOCK), "").unwrap();
        fs::write(old.join("x@1.0.0.tgz"), "x").unwrap();
        let first = Downloads::new(&data).unwrap();
        assert!(!old.exists());
        let second = Downloads::new(&data).unwrap();
        assert!(first.dir.exists() && second.dir.exists());
        let file = first.dir.join("y@1.0.0.tgz");
        fs::write(&file, "y").unwrap();
        drop(Download {
            name: "y".into(),
            version: "1.0.0".into(),
            path: file.clone(),
            left: Leftovers::default(),
        });
        assert!(!file.exists());
    }

    #[cfg(windows)]
    #[test]
    fn every_fetch_has_its_own_file_and_a_failed_deletion_is_retried() {
        use std::os::windows::fs::OpenOptionsExt;
        let downloads = Downloads::new(&crate::scratch("npm_slots")).unwrap();
        let first = downloads.slot("@s/y@1.0.0", "@s/y", "1.0.0".into());
        let second = downloads.slot("@s/y@1.0.0", "@s/y", "1.0.0".into());
        assert_ne!(first.path, second.path);
        fs::write(&first.path, "a").unwrap();
        fs::write(&second.path, "b").unwrap();
        let (one, two) = (first.path.clone(), second.path.clone());
        let held = fs::OpenOptions::new()
            .read(true)
            .share_mode(0)
            .open(&one)
            .unwrap();
        drop(first);
        assert!(one.exists() && two.exists());
        downloads.sweep();
        assert!(one.exists());
        drop(held);
        downloads.sweep();
        assert!(!one.exists() && two.exists());
        drop(second);
        assert!(!two.exists());
    }

    #[test]
    #[ignore = "network: downloads from registry.npmjs.org"]
    fn network_download_and_check_a_package() {
        let data = crate::scratch("npm_network");
        let downloads = Downloads::new(&data).unwrap();
        let cancel = AtomicBool::new(false);
        for spec in ["left-pad", "@babel/parser@7", "left-pad@^1.1"] {
            let got = downloads
                .fetch(&parse_npm_spec(spec).unwrap(), &cancel, |_, _| {})
                .unwrap();
            println!("{spec} -> {}", got.path.display());
            assert!(got.path.is_file());
            let path = got.path.clone();
            drop(got);
            assert!(!path.exists());
        }
        let missing = parse_npm_spec("packguard-no-such-package-zz9").unwrap();
        let error = downloads.fetch(&missing, &cancel, |_, _| {}).unwrap_err();
        assert!(error.contains("no npm package"), "{error}");
    }
}
