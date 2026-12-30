use crate::options::{CalibrateOptions, LightOptions};
use crate::proc;
use crate::references::Resolved;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::Sender;
use std::thread;

#[derive(Debug)]
pub enum ToolEvent {
    Progress(String),
    Calibrated { file: PathBuf, text: String },
    Built { file: PathBuf, text: String },
    Cleaned { code: String, summary: String },
    Failed(String),
    Cancelled,
}

/// A running calibrate or clean; dropping it or calling `cancel` ends the child.
pub struct Task(Arc<AtomicBool>);

impl Task {
    /// Makes a task with the flag that tells its work to stop.
    pub(crate) fn new() -> (Task, Arc<AtomicBool>) {
        let cancel = Arc::new(AtomicBool::new(false));
        (Task(cancel.clone()), cancel)
    }

    /// Asks the task to stop; a `Cancelled` event follows.
    pub fn cancel(&self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

impl Drop for Task {
    /// Cancels the task.
    fn drop(&mut self) {
        self.cancel();
    }
}

/// Runs `packguard` with `args` on a thread, sending its error lines as progress
/// and what `done` makes of a successful run and all its lines. A failed run gives
/// its last message, which a long usage text may follow.
fn start(
    exe: &Path,
    args: Vec<OsString>,
    events: Sender<ToolEvent>,
    done: impl FnOnce(&proc::Output, &[String]) -> ToolEvent + Send + 'static,
) -> Task {
    let (task, cancel) = Task::new();
    let mut command = proc::command(exe);
    command.args(args);
    thread::spawn(move || {
        let mut said: Vec<String> = Vec::new();
        let result = proc::run(command, &cancel, |is_stdout, line| {
            if !is_stdout {
                if line.starts_with("packguard:") {
                    said.push(line.into());
                }
                let _ = events.send(ToolEvent::Progress(line.into()));
            }
        });
        let _ = events.send(match result {
            Ok(output) if output.success => done(&output, &said),
            Ok(output) => ToolEvent::Failed(
                said.pop()
                    .unwrap_or_else(|| format!("packguard stopped with code {:?}", output.code)),
            ),
            Err(_) if cancel.load(Ordering::Relaxed) => ToolEvent::Cancelled,
            Err(e) => ToolEvent::Failed(e),
        });
    });
    task
}

/// Starts `packguard calibrate`, which writes `out_file`; without blocking.
pub fn calibrate(
    exe: &Path,
    options: &CalibrateOptions,
    references: &Resolved,
    out_file: &Path,
    events: Sender<ToolEvent>,
) -> Task {
    let mut args: Vec<OsString> = vec!["calibrate".into()];
    args.extend(options.to_args());
    args.extend(references.args(true));
    args.push("-o".into());
    args.push(out_file.into());
    let file = out_file.to_path_buf();
    start(exe, args, events, move |output, _| {
        let text = output.tail.clone();
        ToolEvent::Calibrated { file, text }
    })
}

/// Whether `path` is a zip file or a folder that directly holds one.
fn is_zipped(path: &Path) -> bool {
    let is_zip = |path: &Path| {
        path.extension()
            .is_some_and(|x| x.eq_ignore_ascii_case("zip"))
    };
    match std::fs::read_dir(path) {
        Ok(entries) => entries.flatten().any(|e| is_zip(&e.path())),
        Err(_) => is_zip(path),
    }
}

/// The arguments for one side of `packguard light`: zips after `zip_flag`, or one folder of packages, which the
/// caller places. `what` names the side in the message.
fn side(
    paths: &[PathBuf],
    zip_flag: &str,
    what: &str,
) -> Result<(Vec<OsString>, Option<PathBuf>), String> {
    if paths.is_empty() {
        return Err(format!("Choose the {what} packages first."));
    }
    if let Some(gone) = paths.iter().find(|p| !p.exists()) {
        return Err(format!("{} is not there.", gone.display()));
    }
    if paths.iter().all(|p| is_zipped(p)) {
        let args = paths.iter().flat_map(|p| [zip_flag.into(), p.into()]);
        return Ok((args.collect(), None));
    }
    match paths {
        [folder] if folder.is_dir() => Ok((Vec::new(), Some(folder.clone()))),
        _ => Err(format!(
            "For the {what} packages choose one folder of packages, or zip files."
        )),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Training {
    Both,
    Malware,
    Harmless,
    Limits { malware: PathBuf, harmless: PathBuf },
}

impl Training {
    /// Returns the files this run writes when it is given `out_file`: a run of both sides puts `-malware` and
    /// `-harmless` before the ending, as the scanner does, and measuring limits writes into the malware file.
    pub fn written(&self, out_file: &Path) -> Vec<PathBuf> {
        match self {
            Training::Both => {
                let name = out_file.as_os_str().to_string_lossy();
                let stem = name.strip_suffix(".model").unwrap_or(&name);
                ["malware", "harmless"]
                    .map(|side| PathBuf::from(format!("{stem}-{side}.model")))
                    .to_vec()
            }
            Training::Malware | Training::Harmless => vec![out_file.into()],
            Training::Limits { malware, .. } => vec![malware.clone()],
        }
    }
}

/// The arguments of `packguard light` that does `training` with `packages`, writing to `out_file` (not used for
/// limits, which go into the malware file), or why those packages cannot be used. One side needs only its own
/// packages.
pub fn light_args(
    options: &LightOptions,
    training: &Training,
    packages: &Resolved,
    out_file: &Path,
) -> Result<Vec<OsString>, String> {
    let (mut malware_zips, mut malware) = (Vec::new(), None);
    let (mut benign_zips, mut benign) = (Vec::new(), None);
    if *training != Training::Harmless {
        (malware_zips, malware) = side(&packages.malware, "--ref-zip", "malware")?;
    }
    if *training != Training::Malware {
        (benign_zips, benign) = side(&packages.benign, "--benign-zip", "harmless")?;
    }
    let mut args: Vec<OsString> = vec!["light".into()];
    args.extend(options.to_args(training));
    match training {
        Training::Both => {}
        Training::Malware => args.extend(["--side".into(), "malware".into()]),
        Training::Harmless => args.extend(["--side".into(), "harmless".into()]),
        Training::Limits { malware, harmless } => {
            args.push("--limits".into());
            for model in [malware, harmless] {
                args.extend(["--model".into(), model.into()]);
            }
        }
    }
    if !matches!(training, Training::Limits { .. }) {
        args.push("-o".into());
        args.push(out_file.into());
    }
    let has_zips = !malware_zips.is_empty() || !benign_zips.is_empty();
    if let Some(password) = packages.password.as_ref().filter(|p| !p.is_empty())
        && has_zips
    {
        args.push("--zip-password".into());
        args.push(password.into());
    }
    args.extend(malware_zips);
    args.extend(benign_zips);
    if let Some(folder) = benign.as_ref()
        && *training != Training::Harmless
    {
        args.push("-B".into());
        args.push(folder.into());
    }
    if let Some(folder) = malware.or(benign.filter(|_| *training == Training::Harmless)) {
        args.push("--".into());
        args.push(folder.into());
    }
    Ok(args)
}

/// Whether a line of `packguard light` says something about the result: a line of progress, such as
/// `packguard: malware: 2112 of 8440 packages, ...`, does so only when a side is done.
fn is_result(line: &str) -> bool {
    if line.contains(" written in ") {
        return false;
    }
    if !line.contains(" different runs, ") && !line.ends_with(" packages measured") {
        return true;
    }
    let mut words = line.split_whitespace().skip(2);
    let (done, total) = (words.next(), words.nth(1));
    done == total
}

/// Starts `packguard light` to do `training`; without blocking. The result names the first file written and holds
/// what the scanner said, with only the last line of progress of each side.
pub fn build_model(
    exe: &Path,
    options: &LightOptions,
    training: &Training,
    packages: &Resolved,
    out_file: &Path,
    events: Sender<ToolEvent>,
) -> Result<Task, String> {
    let args = light_args(options, training, packages, out_file)?;
    let file = training.written(out_file).swap_remove(0);
    Ok(start(exe, args, events, move |_, said| {
        let text = said
            .iter()
            .filter(|line| is_result(line))
            .map(|line| line.trim_start_matches("packguard: "))
            .collect::<Vec<_>>()
            .join("\n");
        ToolEvent::Built { file, text }
    }))
}

/// Starts `packguard clean` on one file; the cleaned code comes back as text only.
pub fn clean(exe: &Path, file: &Path, events: Sender<ToolEvent>) -> Task {
    let args = vec!["clean".into(), "--".into(), file.into()];
    start(exe, args, events, |output, _| ToolEvent::Cleaned {
        code: String::from_utf8_lossy(&output.stdout).into_owned(),
        summary: output
            .tail
            .lines()
            .rev()
            .find(|l| l.starts_with("packguard:"))
            .unwrap_or("")
            .to_string(),
    })
}
