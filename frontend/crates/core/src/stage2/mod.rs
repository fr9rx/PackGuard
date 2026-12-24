mod bridge;
mod setup;

pub use bridge::{Bridge, BridgeEvent};
pub use setup::{Setup, SetupEvent, SetupStep};

use crate::npm::hex;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;

const MODEL_URL: &str = "https://github.com/asembarhoush-dotcom/PackGuard/releases/download/v2.0-model/packguard-stage2-v8-onnx.tar.gz";
const MODEL_SHA256: &str = "1dc6d847a864628dfdc4415d770601a6f6213feea019414b49bd538d31745ea7";
const PACKAGES: [(&str, &str); 3] = [
    ("onnxruntime", "1.23.2"),
    ("tokenizers", "0.22.1"),
    ("numpy", "2.2.6"),
];

const FILES: [(&str, &[u8]); 5] = [
    (
        "stage2_filter.py",
        include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../stage 2 LLM Model/v8/stage2_filter.py"
        )),
    ),
    (
        "metrics_v8.py",
        include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../stage 2 LLM Model/v8/metrics_v8.py"
        )),
    ),
    (
        "record_builder.py",
        include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../stage 2 LLM Model/v8/record_builder.py"
        )),
    ),
    (
        "ast_deobfuscator.py",
        include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../../stage 2 LLM Model/v8/ast_deobfuscator.py"
        )),
    ),
    (
        "bridge.py",
        include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../stage2/bridge.py"
        )),
    ),
];

/// Where Stage 2 lives inside the data folder.
#[derive(Clone, Debug)]
pub struct Stage2Paths {
    pub root: PathBuf,
}

impl Stage2Paths {
    /// The layout under `data_dir`.
    pub fn new(data_dir: &Path) -> Self {
        Stage2Paths {
            root: data_dir.join("stage2"),
        }
    }

    /// The private Python environment.
    pub fn venv(&self) -> PathBuf {
        self.root.join("venv")
    }

    /// The environment's Python.
    pub fn python(&self) -> PathBuf {
        self.venv().join("Scripts").join("python.exe")
    }

    /// The copies of the Python files.
    pub fn app(&self) -> PathBuf {
        self.root.join("app")
    }

    /// The unpacked model.
    pub fn model(&self) -> PathBuf {
        self.root.join("model")
    }

    /// The list of the model's files with their sizes, written when unpacking succeeded.
    fn marker(&self) -> PathBuf {
        self.model().join("installed.txt")
    }

    /// Whether the model of the expected checksum is unpacked and whole.
    pub fn model_installed(&self) -> bool {
        let Ok(text) = fs::read_to_string(self.marker()) else {
            return false;
        };
        let mut lines = text.lines();
        lines.next() == Some(MODEL_SHA256)
            && lines.all(|line| {
                line.split_once('\t').is_some_and(|(size, name)| {
                    fs::metadata(self.model().join(name)).is_ok_and(|m| size.parse() == Ok(m.len()))
                })
            })
    }

    /// Fails with a message when a copied Python file is missing or differs from the one built into the app.
    pub fn verify_files(&self) -> Result<(), String> {
        for (name, bytes) in FILES {
            let path = self.app().join(name);
            let found = sha256_file(&path)
                .map_err(|_| format!("Stage 2 is not set up: {name} is missing."))?;
            if found != hex(&Sha256::digest(bytes)) {
                return Err(format!(
                    "Stage 2 will not run: {name} was changed after it was installed. Run the setup again."
                ));
            }
        }
        Ok(())
    }

    /// Writes the Python files into the app folder, replacing what differs, and removes compiled caches.
    fn write_files(&self) -> Result<(), String> {
        let fail = |e: std::io::Error| format!("The Stage 2 files could not be written: {e}");
        fs::create_dir_all(self.app()).map_err(fail)?;
        let _ = fs::remove_dir_all(self.app().join("__pycache__"));
        for (name, bytes) in FILES {
            fs::write(self.app().join(name), bytes).map_err(fail)?;
        }
        Ok(())
    }

    /// The record of a passed self-test.
    fn self_test_marker(&self) -> PathBuf {
        self.root.join("self-test.txt")
    }

    /// Records a self-test, but only one in which every case passed. The record
    /// names the hashes of the model and of the files this app copies.
    fn record_self_test(&self, passed: u32, total: u32) -> Result<(), String> {
        if passed != total || total == 0 {
            return Ok(());
        }
        fs::write(self.self_test_marker(), tested())
            .map_err(|e| format!("The self-test result could not be saved: {e}"))
    }

    /// Removes the record of the self-test, before a setup changes anything.
    fn forget_self_test(&self) -> Result<(), String> {
        match fs::remove_file(self.self_test_marker()) {
            Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
                Err(format!("The old self-test result cannot be removed: {e}"))
            }
            _ => Ok(()),
        }
    }

    /// Whether the setup has been completed, its files are unchanged and the
    /// self-test passed with exactly these files and this model.
    pub fn ready(&self) -> Result<(), String> {
        if !self.python().is_file() || !self.model_installed() {
            return Err("Stage 2 is not set up.".into());
        }
        self.verify_files()?;
        if fs::read_to_string(self.self_test_marker()).ok() != Some(tested()) {
            return Err("Stage 2 has not passed its self-test. Run the setup again.".into());
        }
        Ok(())
    }
}

/// What a passed self-test vouches for: the model and every copied file, by hash.
fn tested() -> String {
    let mut text = format!("{MODEL_SHA256}\n");
    for (name, bytes) in FILES {
        text.push_str(&format!("{}\t{name}\n", hex(&Sha256::digest(bytes))));
    }
    text
}

/// The SHA-256 of a file in lower-case hex.
fn sha256_file(path: &Path) -> std::io::Result<String> {
    let mut file = fs::File::open(path)?;
    let mut hash = Sha256::new();
    let mut block = vec![0; 64 * 1024];
    loop {
        let n = file.read(&mut block)?;
        if n == 0 {
            return Ok(hex(&hash.finalize()));
        }
        hash.update(&block[..n]);
    }
}

/// A command for the environment's Python, isolated from the user's Python settings
/// and reading no compiled caches from beside the sources.
fn python(paths: &Stage2Paths) -> Command {
    let mut command = crate::proc::command(paths.python());
    command
        .args(["-I", "-B", "-X", "utf8", "-X"])
        .arg({
            let mut prefix = std::ffi::OsString::from("pycache_prefix=");
            prefix.push(paths.root.join("no-cache"));
            prefix
        })
        .current_dir(paths.app());
    command
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_files_are_the_repository_files_and_changes_are_refused() {
        let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
        for (name, bytes) in FILES {
            let source = if name == "bridge.py" {
                repo.join("frontend/stage2").join(name)
            } else {
                repo.join("stage 2 LLM Model/v8").join(name)
            };
            assert_eq!(fs::read(source).unwrap(), bytes, "{name}");
        }
        let data = crate::scratch("stage2_files");
        let paths = Stage2Paths::new(&data);
        paths.write_files().unwrap();
        paths.verify_files().unwrap();
        for (name, bytes) in FILES {
            let mut changed = bytes.to_vec();
            changed.push(b'\n');
            fs::write(paths.app().join(name), changed).unwrap();
            let error = paths.verify_files().unwrap_err();
            assert!(error.contains(name), "{error}");
            paths.write_files().unwrap();
        }
        let error = Bridge::start(&paths, |_| {}).err();
        assert_eq!(error.as_deref(), Some("Stage 2 is not set up."));
    }

    #[test]
    fn only_a_fully_passed_self_test_makes_stage2_ready() {
        let paths = Stage2Paths::new(&crate::scratch("stage2_self_test"));
        paths.write_files().unwrap();
        fs::create_dir_all(paths.python().parent().unwrap()).unwrap();
        fs::write(paths.python(), "").unwrap();
        fs::create_dir_all(paths.model()).unwrap();
        fs::write(paths.marker(), format!("{MODEL_SHA256}\n")).unwrap();
        let refused = |paths: &Stage2Paths| paths.ready().unwrap_err();
        assert!(refused(&paths).contains("self-test"));
        paths.record_self_test(34, 35).unwrap();
        paths.record_self_test(0, 0).unwrap();
        assert!(refused(&paths).contains("self-test"));
        paths.record_self_test(35, 35).unwrap();
        paths.ready().unwrap();
        let old = fs::read_to_string(paths.self_test_marker()).unwrap();
        fs::write(paths.self_test_marker(), old.replacen('\t', " ", 1)).unwrap();
        assert!(refused(&paths).contains("self-test"));
        paths.record_self_test(35, 35).unwrap();
        paths.forget_self_test().unwrap();
        paths.forget_self_test().unwrap();
        assert!(refused(&paths).contains("self-test"));
    }

    #[test]
    fn the_model_address_is_that_of_the_installer() {
        let script = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../../stage 2 LLM Model/v8/install_model.ps1");
        let text = fs::read_to_string(script).unwrap();
        assert!(text.contains(MODEL_URL));
        assert!(text.to_ascii_lowercase().contains(MODEL_SHA256));
    }
}
