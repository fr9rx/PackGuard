use crate::options::CalibrateOptions;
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
    Cleaned { code: String, summary: String },
    Failed(String),
    Cancelled,
}

/// A running calibrate or clean; dropping it or calling `cancel` ends the child.
pub struct Task(Arc<AtomicBool>);

impl Task {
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
/// and what `done` makes of a successful run.
fn start(
    exe: &Path,
    args: Vec<OsString>,
    events: Sender<ToolEvent>,
    done: impl FnOnce(&proc::Output) -> ToolEvent + Send + 'static,
) -> Task {
    let cancel = Arc::new(AtomicBool::new(false));
    let task = Task(cancel.clone());
    let mut command = proc::command(exe);
    command.args(args);
    thread::spawn(move || {
        let result = proc::run(command, &cancel, |is_stdout, line| {
            if !is_stdout {
                let _ = events.send(ToolEvent::Progress(line.into()));
            }
        });
        let _ = events.send(match result {
            Ok(output) if output.success => done(&output),
            Ok(output) => ToolEvent::Failed(
                output
                    .tail
                    .lines()
                    .rev()
                    .find(|l| l.starts_with("packguard:"))
                    .map(String::from)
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
    start(exe, args, events, move |output| {
        let text = output.tail.clone();
        ToolEvent::Calibrated { file, text }
    })
}

/// Starts `packguard clean` on one file; the cleaned code comes back as text only.
pub fn clean(exe: &Path, file: &Path, events: Sender<ToolEvent>) -> Task {
    let args = vec!["clean".into(), "--".into(), file.into()];
    start(exe, args, events, |output| ToolEvent::Cleaned {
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
