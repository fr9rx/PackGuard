use super::{MODEL_SHA256, MODEL_URL, PACKAGES, Stage2Paths, python, sha256_file};
use crate::{http, proc};
use std::collections::HashMap;
use std::fs;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::thread;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SetupStep {
    Python,
    Environment,
    Libraries,
    Files,
    Download,
    Unpack,
    SelfTest,
}

#[derive(Debug)]
pub enum SetupEvent {
    Step {
        step: SetupStep,
        fraction: f32,
        message: String,
    },
    Done {
        passed: u32,
        total: u32,
    },
    Failed {
        step: SetupStep,
        message: String,
    },
    Cancelled,
}

const NO_PYTHON: &str = "Python 3.10 to 3.13 (64-bit) was not found. Install Python 3.12 from \
    https://www.python.org/downloads/windows/ with \"Add python.exe to PATH\" ticked, then run the setup again.";

/// A running setup; dropping it or calling `cancel` stops it.
pub struct Setup(Arc<AtomicBool>);

impl Setup {
    /// Sets Stage 2 up under `data_dir` on a thread of its own. Running it again
    /// keeps what is good and repairs the rest.
    pub fn start(data_dir: &Path, events: Sender<SetupEvent>) -> Setup {
        let cancel = Arc::new(AtomicBool::new(false));
        let setup = Setup(cancel.clone());
        let paths = Stage2Paths::new(data_dir);
        thread::spawn(move || {
            let mut run = Run {
                paths,
                cancel,
                events,
                step: SetupStep::Python,
                fraction: 0.0,
            };
            let event = match run.all() {
                Ok((passed, total)) => SetupEvent::Done { passed, total },
                Err(_) if run.cancel.load(Ordering::Relaxed) => SetupEvent::Cancelled,
                Err(message) => SetupEvent::Failed {
                    step: run.step,
                    message,
                },
            };
            let _ = run.events.send(event);
        });
        setup
    }

    /// Asks the setup to stop; a `Cancelled` event follows.
    pub fn cancel(&self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

impl Drop for Setup {
    /// Cancels the setup.
    fn drop(&mut self) {
        self.cancel();
    }
}

/// The last lines of a failed child, short enough for a message.
fn last_lines(tail: &str) -> String {
    let lines: Vec<&str> = tail.lines().filter(|l| !l.trim().is_empty()).collect();
    lines[lines.len().saturating_sub(4)..].join("\n")
}

/// The state of one setup run.
struct Run {
    paths: Stage2Paths,
    cancel: Arc<AtomicBool>,
    events: Sender<SetupEvent>,
    step: SetupStep,
    fraction: f32,
}

impl Run {
    /// Reports where the setup is.
    fn say(&mut self, step: SetupStep, fraction: f32, message: impl Into<String>) {
        self.step = step;
        self.fraction = fraction;
        let _ = self.events.send(SetupEvent::Step {
            step,
            fraction,
            message: message.into(),
        });
    }

    /// Runs a child, forwarding the lines `pick` keeps as messages of the current step.
    fn child(
        &mut self,
        command: std::process::Command,
        pick: impl Fn(&str) -> bool,
    ) -> Result<proc::Output, String> {
        let (events, step, fraction) = (self.events.clone(), self.step, self.fraction);
        proc::run(command, &self.cancel, |_, line| {
            if pick(line) {
                let _ = events.send(SetupEvent::Step {
                    step,
                    fraction,
                    message: line.trim().into(),
                });
            }
        })
    }

    /// Every step in order; returns the self-test's passed and total.
    fn all(&mut self) -> Result<(u32, u32), String> {
        self.paths.forget_self_test()?;
        self.environment()?;
        self.libraries()?;
        self.say(SetupStep::Files, 0.40, "Copying the Stage 2 files");
        self.paths.write_files()?;
        self.model()?;
        self.self_test()
    }

    /// Asks one Python whether it can be used.
    fn probe(&mut self, program: &str, args: &[&str]) -> Result<Option<PathBuf>, String> {
        let mut command = proc::command(program);
        command.args(args).args([
            "-c",
            "import sys,struct;v=sys.version_info;\
             ok=v[0]==3 and 10<=v[1]<=13 and struct.calcsize('P')==8;\
             sys.stdout.reconfigure(encoding='utf-8');\
             print(sys.executable if ok else '')",
        ]);
        match proc::run(command, &self.cancel, |_, _| {}) {
            Ok(output) if output.success => {
                let path = PathBuf::from(String::from_utf8_lossy(&output.stdout).trim());
                Ok(path.is_file().then_some(path))
            }
            Err(e) if self.cancel.load(Ordering::Relaxed) => Err(e),
            _ => Ok(None),
        }
    }

    /// Finds a Python the libraries have builds for: the py launcher first, then PATH.
    fn find_python(&mut self) -> Result<PathBuf, String> {
        for version in ["-3.12", "-3.13", "-3.11", "-3.10"] {
            if let Some(found) = self.probe("py", &[version])? {
                return Ok(found);
            }
        }
        for program in ["python", "python3"] {
            if let Some(found) = self.probe(program, &[])? {
                return Ok(found);
            }
        }
        Err(NO_PYTHON.into())
    }

    /// Keeps a working environment or makes a new one.
    fn environment(&mut self) -> Result<(), String> {
        self.say(SetupStep::Python, 0.0, "Looking for Python");
        let existing = self.paths.python();
        if existing.is_file() {
            let mut command = proc::command(&existing);
            command.args(["-I", "-c", "import pip"]);
            if proc::run(command, &self.cancel, |_, _| {})?.success {
                return Ok(());
            }
        }
        let found = self.find_python()?;
        self.say(
            SetupStep::Environment,
            0.05,
            format!("Making a private environment with {}", found.display()),
        );
        let venv = self.paths.venv();
        if venv.exists() {
            fs::remove_dir_all(&venv)
                .map_err(|e| format!("The old environment cannot be removed: {e}"))?;
        }
        fs::create_dir_all(&self.paths.root)
            .map_err(|e| format!("The Stage 2 folder cannot be made: {e}"))?;
        let mut command = proc::command(&found);
        command.args(["-I", "-m", "venv"]).arg(&venv);
        let output = self.child(command, |_| true)?;
        if !output.success {
            return Err(format!(
                "The environment could not be made:\n{}",
                last_lines(&output.tail)
            ));
        }
        Ok(())
    }

    /// Whether exactly the pinned libraries import.
    fn libraries_present(&mut self) -> Result<bool, String> {
        let mut command = proc::command(self.paths.python());
        command.args([
            "-I",
            "-c",
            "import onnxruntime,tokenizers,numpy;\
             print(onnxruntime.__version__,tokenizers.__version__,numpy.__version__)",
        ]);
        let output = proc::run(command, &self.cancel, |_, _| {})?;
        let want = PACKAGES.map(|p| p.1).join(" ");
        Ok(output.success && String::from_utf8_lossy(&output.stdout).trim() == want)
    }

    /// Installs the pinned libraries unless they are there.
    fn libraries(&mut self) -> Result<(), String> {
        self.say(SetupStep::Libraries, 0.10, "Checking the libraries");
        if self.libraries_present()? {
            return Ok(());
        }
        self.say(SetupStep::Libraries, 0.12, "Downloading the libraries");
        let mut command = proc::command(self.paths.python());
        command.args([
            "-I",
            "-m",
            "pip",
            "install",
            "--disable-pip-version-check",
            "--no-input",
            "--only-binary=:all:",
            "--progress-bar",
            "off",
        ]);
        command.args(PACKAGES.map(|(name, version)| format!("{name}=={version}")));
        let output = self.child(command, |line| {
            ["Collecting", "Downloading", "Installing"]
                .iter()
                .any(|w| line.trim_start().starts_with(w))
        })?;
        if !output.success {
            return Err(format!(
                "The libraries could not be installed. Check the internet connection.\n{}",
                last_lines(&output.tail)
            ));
        }
        if !self.libraries_present()? {
            return Err(
                "The libraries were installed but do not load. On a fresh Windows, \
                install the Microsoft Visual C++ Redistributable and run the setup again."
                    .into(),
            );
        }
        Ok(())
    }

    /// Downloads and unpacks the model unless it is there.
    fn model(&mut self) -> Result<(), String> {
        if self.paths.model_installed() {
            return Ok(());
        }
        let folder = self.paths.root.join("download");
        let fail = |e: std::io::Error| format!("The model could not be saved: {e}");
        fs::create_dir_all(&folder).map_err(fail)?;
        let archive = folder.join("model.tar.gz");
        self.say(SetupStep::Download, 0.45, "Downloading the model");
        if sha256_file(&archive).ok().as_deref() != Some(MODEL_SHA256) {
            let mut file = fs::File::create(&archive).map_err(fail)?;
            let events = self.events.clone();
            let mut shown = u64::MAX;
            http::download(
                &http::agent(5),
                MODEL_URL,
                &mut file,
                1 << 30,
                &self.cancel,
                |_| {},
                |done, total| {
                    if done >> 20 != shown {
                        shown = done >> 20;
                        let part = done as f32 / total.max(done).max(1) as f32;
                        let _ = events.send(SetupEvent::Step {
                            step: SetupStep::Download,
                            fraction: 0.45 + 0.35 * part,
                            message: format!(
                                "Downloading the model, {shown} of {} MB",
                                total >> 20
                            ),
                        });
                    }
                },
            )?;
            drop(file);
            if sha256_file(&archive).map_err(fail)? != MODEL_SHA256 {
                let _ = fs::remove_file(&archive);
                return Err("The model does not match its checksum and was deleted.".into());
            }
        }
        self.say(SetupStep::Unpack, 0.80, "Unpacking the model");
        let partial = self.paths.root.join("model.partial");
        let _ = fs::remove_dir_all(&partial);
        unpack(&archive, &partial, &self.cancel)?;
        let _ = fs::remove_dir_all(self.paths.model());
        fs::rename(&partial, self.paths.model()).map_err(fail)?;
        let mut marker = format!("{MODEL_SHA256}\n");
        let mut files = HashMap::new();
        sizes(&self.paths.model(), "", &mut files).map_err(fail)?;
        for (name, size) in files {
            marker.push_str(&format!("{size}\t{name}\n"));
        }
        fs::write(self.paths.marker(), marker).map_err(fail)?;
        let _ = fs::remove_dir_all(folder);
        Ok(())
    }

    /// Runs the owner's self-test and reads how many probes passed.
    fn self_test(&mut self) -> Result<(u32, u32), String> {
        self.say(SetupStep::SelfTest, 0.85, "Running the self-test");
        self.paths.verify_files()?;
        let mut command = python(&self.paths);
        command
            .arg(self.paths.app().join("stage2_filter.py"))
            .arg("--model-dir")
            .arg(self.paths.model())
            .arg("--self-test");
        let output = self.child(command, |line| line.trim_start().starts_with('['))?;
        let text = String::from_utf8_lossy(&output.stdout);
        let result = text.lines().find_map(|line| {
            let rest = line.split("Self-Test Result: ").nth(1)?;
            let (passed, total) = rest.split_whitespace().next()?.split_once('/')?;
            Some((passed.parse().ok()?, total.parse().ok()?))
        });
        let (passed, total) = result
            .ok_or_else(|| format!("The self-test did not run:\n{}", last_lines(&output.tail)))?;
        self.paths.record_self_test(passed, total)?;
        Ok((passed, total))
    }
}

/// The files below `dir` with their sizes, named relative to it.
fn sizes(dir: &Path, prefix: &str, out: &mut HashMap<String, u64>) -> std::io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let name = format!("{prefix}{}", entry.file_name().to_string_lossy());
        if entry.file_type()?.is_dir() {
            sizes(&entry.path(), &format!("{name}/"), out)?;
        } else {
            out.insert(name, entry.metadata()?.len());
        }
    }
    Ok(())
}

/// Unpacks a `.tar.gz` of plain files and folders into `into`, refusing links
/// and every path that would leave that folder.
fn unpack(archive: &Path, into: &Path, cancel: &AtomicBool) -> Result<(), String> {
    let fail = |e: std::io::Error| format!("The model could not be unpacked: {e}");
    fs::create_dir_all(into).map_err(fail)?;
    let file = fs::File::open(archive).map_err(fail)?;
    let mut tar = tar::Archive::new(flate2::read::GzDecoder::new(file));
    for entry in tar.entries().map_err(fail)? {
        if cancel.load(Ordering::Relaxed) {
            return Err("cancelled".into());
        }
        let mut entry = entry.map_err(fail)?;
        let path = entry.path().map_err(fail)?.into_owned();
        let inside = path.components().all(|c| match c {
            Component::Normal(name) => !name.to_string_lossy().contains([':', '\\']),
            Component::CurDir => true,
            _ => false,
        });
        let kind = entry.header().entry_type();
        if !inside || !(kind.is_file() || kind.is_dir()) {
            return Err(format!(
                "The model archive holds an entry that is not allowed: {}",
                path.display()
            ));
        }
        let target = into.join(&path);
        if kind.is_dir() {
            fs::create_dir_all(&target).map_err(fail)?;
        } else {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent).map_err(fail)?;
            }
            let mut out = fs::File::create(&target).map_err(fail)?;
            std::io::copy(&mut entry, &mut out).map_err(fail)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::sync::mpsc;

    /// Writes a `.tar.gz` with one entry whose name is taken as it is.
    fn archive(path: &Path, name: &str, kind: tar::EntryType) {
        let mut header = tar::Header::new_gnu();
        header.as_old_mut().name[..name.len()].copy_from_slice(name.as_bytes());
        header.set_size(if kind.is_file() { 2 } else { 0 });
        header.set_entry_type(kind);
        header.set_cksum();
        let gz = flate2::write::GzEncoder::new(
            fs::File::create(path).unwrap(),
            flate2::Compression::fast(),
        );
        let mut tar = tar::Builder::new(gz);
        let data: &[u8] = if kind.is_file() { b"ok" } else { b"" };
        tar.append(&header, data).unwrap();
        tar.into_inner().unwrap().finish().unwrap().flush().unwrap();
    }

    #[test]
    fn unpacking_stays_inside_its_folder() {
        let root = crate::scratch("unpack_paths");
        fs::create_dir_all(&root).unwrap();
        let file = root.join("a.tar.gz");
        let out = root.join("out");
        let stop = AtomicBool::new(false);
        archive(&file, "sub/model.onnx", tar::EntryType::Regular);
        unpack(&file, &out, &stop).unwrap();
        assert_eq!(fs::read(out.join("sub/model.onnx")).unwrap(), b"ok");
        for bad in [
            "../escape",
            "/abs",
            "a/../../escape",
            "C:/escape",
            "a\\..\\..\\escape",
        ] {
            archive(&file, bad, tar::EntryType::Regular);
            assert!(unpack(&file, &out, &stop).is_err(), "{bad} was unpacked");
        }
        archive(&file, "link", tar::EntryType::Symlink);
        assert!(unpack(&file, &out, &stop).is_err());
        assert!(!root.join("escape").exists());
    }

    #[test]
    #[ignore = "model: self-test only, on a PACKGUARD_DATA that is already set up"]
    fn model_self_test_of_an_installed_stage2() {
        let data = std::env::var_os("PACKGUARD_DATA").expect("set PACKGUARD_DATA");
        let (send, _events) = mpsc::channel();
        let mut run = Run {
            paths: Stage2Paths::new(Path::new(&data)),
            cancel: Default::default(),
            events: send,
            step: SetupStep::SelfTest,
            fraction: 0.0,
        };
        run.paths.forget_self_test().unwrap();
        run.paths.write_files().unwrap();
        assert_eq!(run.self_test().unwrap(), (35, 35));
        run.paths.ready().unwrap();
    }

    #[test]
    #[ignore = "network and model: the real setup, about 200 MB of downloads into PACKGUARD_DATA"]
    fn network_model_real_setup_and_self_test() {
        let data =
            std::env::var_os("PACKGUARD_DATA").expect("set PACKGUARD_DATA to a scratch folder");
        let (send, events) = mpsc::channel();
        let _setup = Setup::start(Path::new(&data), send);
        for event in events {
            println!("{event:?}");
            match event {
                SetupEvent::Done { passed, total } => {
                    assert_eq!((passed, total), (35, 35));
                    return;
                }
                SetupEvent::Failed { message, .. } => panic!("{message}"),
                _ => {}
            }
        }
        panic!("the setup ended without a result");
    }
}
