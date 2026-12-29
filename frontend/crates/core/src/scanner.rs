use crate::proc::{self, Tail, Tree};
use serde::Deserialize;
use serde_json::value::RawValue;
use std::ffi::OsString;
use std::io::Write;
use std::path::Path;
use std::process::{ChildStdin, Stdio};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex};
use std::thread;

#[derive(Debug)]
pub enum ScannerEvent {
    Loading {
        fraction: f32,
        step: String,
    },
    Warning(String),
    Ready {
        seconds: f64,
        threads: u64,
        malware_packages: u64,
        benign_packages: u64,
    },
    Report {
        path: String,
        report: Box<RawValue>,
    },
    Failed {
        path: String,
        message: String,
    },
    Unscanned {
        path: String,
        files: u64,
    },
    Fatal(String),
    Exited {
        message: String,
        stderr: String,
    },
}

/// One line of the `--jobs` protocol, with the fields of every event.
#[derive(Deserialize, Default)]
#[serde(default)]
struct Line {
    event: String,
    set: String,
    view: String,
    step: String,
    done: u64,
    total: u64,
    message: String,
    path: String,
    seconds: f64,
    threads: u64,
    malware_packages: u64,
    benign_packages: u64,
    files: u64,
    report: Option<Box<RawValue>>,
}

/// Turns the loading lines of one start into a fraction from 0 to 1 that never goes back.
struct Progress {
    parts: Vec<(&'static str, &'static str, f32)>,
    best: f32,
}

impl Progress {
    /// Works out from the arguments which reference sets and views will be loaded.
    fn new(args: &[OsString]) -> Self {
        let after = |flag: &str| {
            args.iter()
                .rposition(|a| a == flag)
                .and_then(|i| args.get(i + 1))
                .and_then(|v| v.to_str())
        };
        let normalised = match after("-n") {
            Some(v) => v == "1",
            None => after("--mode") != Some("new"),
        };
        let mut views = vec!["raw"];
        if normalised {
            views.push("normalised");
        }
        if normalised && after("-a").is_some() {
            views.push("ast");
        }
        let mut sets = vec![("malware", 4.0)];
        if args.iter().any(|a| a == "--benign-zip") {
            sets.push(("benign", 1.0));
        }
        let parts = sets
            .iter()
            .flat_map(|&(set, weight)| views.iter().map(move |&view| (set, view, weight)))
            .collect();
        Progress { parts, best: 0.0 }
    }

    /// The overall fraction after a loading line.
    fn advance(&mut self, line: &Line) -> f32 {
        let part = if line.total > 0 {
            line.done as f32 / line.total as f32
        } else {
            0.0
        };
        let (from, width) = match line.step.as_str() {
            "compress" => (0.3, 0.5),
            "index" => (0.8, 0.2),
            _ => (0.0, 0.3),
        };
        let all: f32 = self.parts.iter().map(|p| p.2).sum();
        let mut before = 0.0;
        for &(set, view, weight) in &self.parts {
            if set == line.set && view == line.view {
                let now = (before + weight * (from + width * part.min(1.0))) / all;
                self.best = self.best.max(now.min(1.0));
                break;
            }
            before += weight;
        }
        self.best
    }
}

/// The plain words for one loading line.
fn step_text(line: &Line) -> String {
    let what = match line.step.as_str() {
        "compress" => "Compressing",
        "index" => "Indexing",
        _ => "Reading",
    };
    let set = if line.set == "benign" {
        "benign"
    } else {
        "malware"
    };
    format!("{what} the {set} references, {} view", line.view)
}

/// Returns a message of the scanner, with where to do in the app what it asks to do on the command line.
fn in_app_words(message: &str) -> String {
    let mut text = message.trim_start_matches("packguard: ").to_owned();
    if text.contains("packguard light --limits") {
        text.push_str(". In the app: Advanced, Light model, Measure limits.");
    }
    text
}

/// Turns one line of output into an event; unknown lines give `None`.
fn parse(text: &str, progress: &mut Progress) -> Option<ScannerEvent> {
    let line: Line = match serde_json::from_str(text) {
        Ok(line) => line,
        Err(e) => {
            return Some(ScannerEvent::Warning(format!(
                "The scanner sent a line that cannot be read: {e}"
            )));
        }
    };
    Some(match line.event.as_str() {
        "loading" => ScannerEvent::Loading {
            fraction: progress.advance(&line),
            step: step_text(&line),
        },
        "warning" => ScannerEvent::Warning(in_app_words(&line.message)),
        "ready" => ScannerEvent::Ready {
            seconds: line.seconds,
            threads: line.threads,
            malware_packages: line.malware_packages,
            benign_packages: line.benign_packages,
        },
        "report" => ScannerEvent::Report {
            path: line.path,
            report: line.report?,
        },
        "failed" => ScannerEvent::Failed {
            path: line.path,
            message: line.message,
        },
        "unscanned" => ScannerEvent::Unscanned {
            path: line.path,
            files: line.files,
        },
        "fatal" => ScannerEvent::Fatal(in_app_words(&line.message)),
        _ => return None,
    })
}

/// A running `packguard --jobs`; dropping it ends the process.
pub struct Scanner {
    tree: Arc<Mutex<Tree>>,
    paths: Sender<String>,
}

impl Scanner {
    /// Starts `exe` with `args` (without `--jobs`) and calls `events` from a
    /// thread of its own for everything it says. The last event is `Exited`.
    pub fn start(
        exe: &Path,
        args: &[OsString],
        mut events: impl FnMut(ScannerEvent) + Send + 'static,
    ) -> Result<Scanner, String> {
        let mut command = proc::command(exe);
        command
            .args(args)
            .arg("--jobs")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut progress = Progress::new(args);
        let mut tree = Tree::spawn(command)
            .map_err(|e| format!("The scanner {} could not start: {e}", exe.display()))?;
        let stdin: ChildStdin = tree.child.stdin.take().ok_or("no pipe to the scanner")?;
        let stdout = tree.child.stdout.take().ok_or("no pipe from the scanner")?;
        let stderr = tree.child.stderr.take().ok_or("no pipe from the scanner")?;
        let tail = Tail::default();
        let drain = tail.drain(stderr);
        let tree = Arc::new(Mutex::new(tree));
        let waiting = tree.clone();
        thread::spawn(move || {
            let mut fatal = None;
            proc::for_lines(stdout, |text| {
                if let Some(event) = parse(&text, &mut progress) {
                    if let ScannerEvent::Fatal(message) = &event {
                        fatal = Some(message.clone());
                    }
                    events(event);
                }
            });
            let status = proc::wait_shared(&waiting);
            let _ = drain.join();
            let stderr = tail.text();
            let message = fatal.unwrap_or_else(|| {
                let last = stderr
                    .lines()
                    .rev()
                    .find(|l| l.starts_with("packguard:"))
                    .unwrap_or("");
                match status.and_then(|s| s.code()) {
                    Some(2) => format!("The scanner refused its options. {last}"),
                    Some(code) => format!("The scanner stopped with code {code}. {last}"),
                    None => format!("The scanner was ended. {last}"),
                }
                .trim()
                .to_string()
            });
            events(ScannerEvent::Exited { message, stderr });
        });
        let (paths, queued) = mpsc::channel::<String>();
        thread::spawn(move || {
            let mut stdin = stdin;
            for path in queued {
                if writeln!(stdin, "{path}")
                    .and_then(|()| stdin.flush())
                    .is_err()
                {
                    return;
                }
            }
        });
        Ok(Scanner { tree, paths })
    }

    /// Queues one package path without blocking. Each accepted path gets one
    /// `Report` or `Failed` event, in order. A path with a line break is refused.
    pub fn scan(&self, path: &str) -> bool {
        !path.is_empty() && !path.contains(['\n', '\r']) && self.paths.send(path.into()).is_ok()
    }
}

impl Drop for Scanner {
    /// Ends the scanner.
    fn drop(&mut self) {
        if let Ok(mut tree) = self.tree.lock() {
            tree.kill();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn progress_rises_through_sets_and_views() {
        let args: Vec<OsString> = ["--mode", "known", "--benign-zip", "b"]
            .iter()
            .map(Into::into)
            .collect();
        let mut progress = Progress::new(&args);
        let mut last = 0.0;
        for set in ["malware", "benign"] {
            for view in ["raw", "normalised"] {
                for step in ["read", "compress", "index"] {
                    let text = format!(
                        r#"{{"event":"loading","set":"{set}","view":"{view}","step":"{step}","done":5,"total":10}}"#
                    );
                    let Some(ScannerEvent::Loading { fraction, .. }) = parse(&text, &mut progress)
                    else {
                        panic!("no loading event");
                    };
                    assert!(fraction > last && fraction < 1.0, "{fraction} after {last}");
                    last = fraction;
                }
            }
        }
        assert!(last > 0.95);
    }

    #[test]
    fn an_unscanned_line_is_read() {
        let mut progress = Progress::new(&[]);
        let line = r#"{"event":"unscanned","path":"C:\\x.tgz","files":7}"#;
        let Some(ScannerEvent::Unscanned { path, files }) = parse(line, &mut progress) else {
            panic!("no unscanned event");
        };
        assert_eq!((path.as_str(), files), ("C:\\x.tgz", 7));
    }
}
