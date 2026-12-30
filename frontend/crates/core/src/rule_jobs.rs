//! What `packguard rules` does for the app: reading, checking, saving and trying rules, each on a thread of its own.

use crate::packages::{self, Found};
use crate::proc;
use crate::rules::Reading;
use crate::tools::Task;
use serde::Deserialize;
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::Sender;
use std::thread;

const BATCH_PACKAGES: usize = 64;
const BATCH_LETTERS: usize = 24_000;

/// Something to do with rules. Only `Save` writes to a malware file.
#[derive(Clone, Debug)]
pub enum RuleJob {
    Open(PathBuf),
    Import(PathBuf),
    Check(String),
    Save {
        source: String,
        model: PathBuf,
        out: PathBuf,
    },
    Export {
        source: String,
        file: PathBuf,
    },
    Try {
        source: String,
        paths: Vec<PathBuf>,
    },
}

/// What became of a job. Trying says how many packages there are, then what each one gave, then that it is over.
#[derive(Debug)]
pub enum RuleEvent {
    Opened(PathBuf, Result<Reading, String>),
    Imported(PathBuf, Result<Reading, String>),
    Checked(Result<Reading, String>),
    Saved(PathBuf, Result<Reading, String>),
    Exported(PathBuf, Result<(), String>),
    Trying(usize),
    Tried(Tried),
    TryEnded(Result<(), String>),
}

/// What the rules say about one package: whether they flag it, its points, the rules that match and what it does.
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
pub struct Findings {
    pub matched: Vec<String>,
    pub points: u32,
    pub flagged: bool,
    pub actions: Vec<String>,
}

/// One package that rules were tried on, with what they say or why it could not be read.
#[derive(Clone, Debug)]
pub struct Tried {
    pub name: String,
    pub version: String,
    pub path: PathBuf,
    pub outcome: Result<Findings, String>,
}

impl Tried {
    fn new(found: &Found, outcome: Result<Findings, String>) -> Self {
        Tried {
            name: found.name.clone(),
            version: found.version.clone(),
            path: found.path.clone(),
            outcome,
        }
    }
}

/// One line of the scanner about a package.
#[derive(Deserialize)]
#[serde(untagged)]
enum Answer {
    Failed { error: String },
    Fine(Findings),
}

/// A file with rules that only the scanner reads and that is gone when this is dropped.
struct Scratch(PathBuf);

impl Scratch {
    /// Writes the rules to a new file in the folder for temporary files.
    fn new(source: &str) -> Result<Self, String> {
        static COUNT: AtomicUsize = AtomicUsize::new(0);
        let number = COUNT.fetch_add(1, Ordering::Relaxed);
        let name = format!("packguard-rules-{}-{number}.txt", std::process::id());
        let file = Scratch(std::env::temp_dir().join(name));
        fs::write(&file.0, source)
            .map_err(|e| format!("The rules could not be handed to the scanner: {e}"))?;
        Ok(file)
    }
}

impl Drop for Scratch {
    /// Removes the file.
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.0);
    }
}

/// Runs `packguard rules` with `args` to its end and returns what it wrote, whether it was content, and its last
/// message, giving each line of its standard output to `each`.
fn ask(
    exe: &Path,
    args: &[OsString],
    cancel: &AtomicBool,
    mut each: impl FnMut(&str),
) -> Result<(proc::Output, String), String> {
    let mut command = proc::command(exe);
    command.arg("rules").args(args);
    let mut said = None;
    let output = proc::run(command, cancel, |is_stdout, line| {
        if is_stdout {
            each(line);
        } else if let Some(text) = line.strip_prefix("packguard: ") {
            said = Some(text.to_owned());
        }
    })?;
    let said = said.unwrap_or_else(|| match output.code {
        Some(code) => format!("The scanner stopped with code {code} and said nothing."),
        None => "The scanner was stopped.".into(),
    });
    Ok((output, said))
}

/// Lets the scanner take rules apart. `from` is `--model` for those in a malware file and `--check` for a text file.
/// Rules with a mistake are an answer, too.
fn read(exe: &Path, from: &str, file: &Path, cancel: &AtomicBool) -> Result<Reading, String> {
    let mut args: Vec<OsString> = vec![from.into(), file.into(), "--json".into()];
    let (output, said) = ask(exe, &args, cancel, |_| {})?;
    let reading: Reading = match serde_json::from_slice(&output.stdout) {
        Ok(reading) => reading,
        Err(_) if output.success => {
            return Err("The scanner gave an answer that this app cannot read.".into());
        }
        Err(_) => return Err(said),
    };
    if from == "--model" && reading.problem.is_none() && reading.source.contains('\u{fffd}') {
        args.pop();
        let (output, said) = ask(exe, &args, cancel, |_| {})?;
        if !output.success {
            return Err(said);
        }
        if output.stdout != reading.source.as_bytes() {
            return Err(
                "These rules hold signs that are not UTF-8 text, so they cannot be changed here."
                    .into(),
            );
        }
    }
    Ok(reading)
}

/// Lets the scanner take the source of rules apart; blocks until it has.
pub fn check(exe: &Path, source: &str, cancel: &AtomicBool) -> Result<Reading, String> {
    let file = Scratch::new(source)?;
    let reading = read(exe, "--check", &file.0, cancel)?;
    if reading.source == source {
        Ok(reading)
    } else {
        Err("The scanner did not read the rules as they were given to it.".into())
    }
}

/// Reads the rules of a malware file; blocks until they are there.
pub fn open(exe: &Path, model: &Path, cancel: &AtomicBool) -> Result<Reading, String> {
    read(exe, "--model", model, cancel)
}

/// Reads rules from a text file, without the mark that some editors put in front; blocks until they are there.
fn import(exe: &Path, file: &Path, cancel: &AtomicBool) -> Result<Reading, String> {
    let bytes = fs::read(file).map_err(|e| format!("{} cannot be read: {e}", file.display()))?;
    let text = String::from_utf8(bytes)
        .map_err(|_| format!("{} is no text file in UTF-8.", file.display()))?;
    check(exe, text.trim_start_matches('\u{feff}'), cancel)
}

/// Puts rules into a malware file, reading them from `model` and writing to `out`; blocks until that is done. The
/// scanner writes beside `out` and moves the finished file over it, so `out` is whole at any time.
pub fn save(exe: &Path, source: &str, model: &Path, out: &Path) -> Result<Reading, String> {
    let never = AtomicBool::new(false);
    let file = Scratch::new(source)?;
    let args: Vec<OsString> = vec![
        "--model".into(),
        model.into(),
        "--set".into(),
        file.0.clone().into(),
        "-o".into(),
        out.into(),
    ];
    let (output, said) = ask(exe, &args, &never, |_| {})?;
    if !output.success {
        return Err(said);
    }
    open(exe, out, &never)
}

/// Splits packages into runs of the scanner whose command lines are short enough.
fn batches(found: &[Found]) -> Vec<&[Found]> {
    let mut batches = Vec::new();
    let (mut start, mut letters) = (0, 0);
    for (index, package) in found.iter().enumerate() {
        let own = package.path.as_os_str().len() + 3;
        if index > start && (index - start == BATCH_PACKAGES || letters + own > BATCH_LETTERS) {
            batches.push(&found[start..index]);
            (start, letters) = (index, 0);
        }
        letters += own;
    }
    if start < found.len() {
        batches.push(&found[start..]);
    }
    batches
}

/// Tries rules on every package in `paths`, sending what each one gives; blocks until all have been tried. A package
/// the scanner has no answer for is one that could not be read.
fn try_on(
    exe: &Path,
    source: &str,
    paths: &[PathBuf],
    cancel: &AtomicBool,
    events: &Sender<RuleEvent>,
) -> Result<(), String> {
    let mut found = Vec::new();
    let mut unreadable = Vec::new();
    for path in paths {
        let own = packages::discover(path, cancel)?;
        found.extend(own.packages);
        unreadable.extend(own.unreadable);
    }
    if found.is_empty() && unreadable.is_empty() {
        return Err("There is no package in what was chosen.".into());
    }
    let _ = events.send(RuleEvent::Trying(found.len() + unreadable.len()));
    for (package, reason) in unreadable {
        let _ = events.send(RuleEvent::Tried(Tried::new(&package, Err(reason))));
    }
    let file = Scratch::new(source)?;
    let mut problem = None;
    for batch in batches(&found) {
        let mut args: Vec<OsString> = vec!["--check".into(), file.0.clone().into(), "--".into()];
        args.extend(batch.iter().map(|package| package.path.clone().into()));
        let mut left = batch.iter();
        let (_, said) = ask(exe, &args, cancel, |line| {
            let answer = serde_json::from_str::<Answer>(line);
            if let (Ok(answer), Some(package)) = (answer, left.next()) {
                let outcome = match answer {
                    Answer::Fine(findings) => Ok(findings),
                    Answer::Failed { error } => Err(error),
                };
                let _ = events.send(RuleEvent::Tried(Tried::new(package, outcome)));
            }
        })?;
        for package in left {
            let reason = format!("The scanner gave no answer: {said}");
            let _ = events.send(RuleEvent::Tried(Tried::new(package, Err(reason))));
            problem = Some(said.clone());
        }
    }
    problem.map_or(Ok(()), Err)
}

/// Starts a job without blocking. A task that is dropped or cancelled ends without a word, but one that writes a file
/// goes on.
pub fn start(exe: &Path, job: RuleJob, events: Sender<RuleEvent>) -> Task {
    let (task, cancel) = Task::new();
    let exe = exe.to_path_buf();
    thread::spawn(move || {
        let is_writing = matches!(job, RuleJob::Save { .. } | RuleJob::Export { .. });
        let event = match job {
            RuleJob::Open(file) => {
                let answer = open(&exe, &file, &cancel);
                RuleEvent::Opened(file, answer)
            }
            RuleJob::Import(file) => {
                let answer = import(&exe, &file, &cancel);
                RuleEvent::Imported(file, answer)
            }
            RuleJob::Check(source) => RuleEvent::Checked(check(&exe, &source, &cancel)),
            RuleJob::Save { source, model, out } => {
                let answer = save(&exe, &source, &model, &out);
                RuleEvent::Saved(out, answer)
            }
            RuleJob::Export { source, file } => {
                let answer = fs::write(&file, source)
                    .map_err(|e| format!("{} cannot be written: {e}", file.display()));
                RuleEvent::Exported(file, answer)
            }
            RuleJob::Try { source, paths } => {
                RuleEvent::TryEnded(try_on(&exe, &source, &paths, &cancel, &events))
            }
        };
        if is_writing || !cancel.load(Ordering::Relaxed) {
            let _ = events.send(event);
        }
    });
    task
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn long_command_lines_are_split_and_nothing_is_lost() {
        let package = |length: usize| Found {
            name: "x".into(),
            version: String::new(),
            path: "x".repeat(length).into(),
            claims: None,
        };
        let many: Vec<Found> = (0..200).map(|_| package(100)).collect();
        let sizes = |found: &[Found]| -> Vec<usize> {
            batches(found).iter().map(|batch| batch.len()).collect()
        };
        assert_eq!(sizes(&many), [64, 64, 64, 8]);
        let long: Vec<Found> = (0..5).map(|_| package(10_000)).collect();
        assert_eq!(sizes(&long), [2, 2, 1]);
        assert_eq!(sizes(&[package(30_000)]), [1]);
        assert!(sizes(&[]).is_empty());
    }

    #[test]
    fn a_file_for_the_scanner_does_not_stay() {
        let file = Scratch::new("rule a { condition: hook }").unwrap();
        let path = file.0.clone();
        assert!(path.is_file());
        drop(file);
        assert!(!path.exists());
    }
}
