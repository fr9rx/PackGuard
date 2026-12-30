use super::{Stage2Paths, python};
use crate::proc::{self, Tail, Tree};
use serde::Deserialize;
use serde_json::value::RawValue;
use std::io::Write;
use std::process::Stdio;
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex};
use std::thread;

#[derive(Debug)]
pub enum BridgeEvent {
    Ready,
    Answer {
        id: u64,
        prob: f64,
        flagged: bool,
        threshold: f64,
        is_part: bool,
    },
    Error {
        id: u64,
        message: String,
    },
    Unreadable(String),
    Exited(String),
}

/// One line of the bridge's output.
#[derive(Deserialize, Default)]
#[serde(default)]
struct Line {
    ready: bool,
    id: Option<u64>,
    prob: Option<f64>,
    flagged: Option<bool>,
    threshold: Option<f64>,
    is_part: bool,
    error: Option<String>,
}

/// Turns one line of output into an event; only an empty line gives `None`.
/// A line that cannot be read or names no package is `Unreadable`, and an
/// answer without finite numbers is an `Error`, so that no package waits for ever.
fn parse(text: &str) -> Option<BridgeEvent> {
    if text.trim().is_empty() {
        return None;
    }
    let line: Line = match serde_json::from_str(text) {
        Ok(line) => line,
        Err(e) => {
            return Some(BridgeEvent::Unreadable(format!(
                "Stage 2 sent a line that cannot be read: {e}"
            )));
        }
    };
    if line.ready {
        return Some(BridgeEvent::Ready);
    }
    let Some(id) = line.id else {
        return Some(BridgeEvent::Unreadable(
            line.error
                .unwrap_or_else(|| "Stage 2 sent an answer for no package".into()),
        ));
    };
    if let (Some(prob), Some(flagged), Some(threshold)) = (line.prob, line.flagged, line.threshold)
        && prob.is_finite()
        && threshold.is_finite()
    {
        return Some(BridgeEvent::Answer {
            id,
            prob,
            flagged,
            threshold,
            is_part: line.is_part,
        });
    }
    Some(BridgeEvent::Error {
        id,
        message: line
            .error
            .unwrap_or_else(|| "Stage 2 gave no answer".into()),
    })
}

/// A running `bridge.py` with the model loaded; dropping it ends the process.
pub struct Bridge {
    tree: Arc<Mutex<Tree>>,
    lines: Sender<String>,
}

impl Bridge {
    /// Checks every copied Python file and starts the bridge, calling `events`
    /// from a thread of its own. The model loads in the background; reports can
    /// be sent at once. The last event is `Exited`.
    pub fn start(
        paths: &Stage2Paths,
        mut events: impl FnMut(BridgeEvent) + Send + 'static,
    ) -> Result<Bridge, String> {
        paths.ready()?;
        let mut command = python(paths);
        command
            .arg(paths.app().join("bridge.py"))
            .arg("--model-dir")
            .arg(paths.model())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut tree = Tree::spawn(command).map_err(|e| format!("Stage 2 could not start: {e}"))?;
        let stdin = tree.child.stdin.take().ok_or("no pipe to Stage 2")?;
        let stdout = tree.child.stdout.take().ok_or("no pipe from Stage 2")?;
        let stderr = tree.child.stderr.take().ok_or("no pipe from Stage 2")?;
        let tail = Tail::default();
        let drain = tail.drain(stderr);
        let tree = Arc::new(Mutex::new(tree));
        let waiting = tree.clone();
        thread::spawn(move || {
            proc::for_lines(stdout, |text| {
                if let Some(event) = parse(&text) {
                    events(event);
                }
            });
            proc::wait_shared(&waiting);
            let _ = drain.join();
            let text = tail.text();
            let last = text
                .lines()
                .rev()
                .find(|l| !l.trim().is_empty())
                .unwrap_or("");
            events(BridgeEvent::Exited(
                format!("Stage 2 stopped. {last}").trim().to_string(),
            ));
        });
        let (lines, queued) = mpsc::channel::<String>();
        thread::spawn(move || {
            let mut stdin = stdin;
            for line in queued {
                if stdin
                    .write_all(line.as_bytes())
                    .and_then(|()| stdin.flush())
                    .is_err()
                {
                    return;
                }
            }
        });
        Ok(Bridge { tree, lines })
    }

    /// Queues one report, as the scanner sent it, without blocking. The answer
    /// comes as an `Answer` or `Error` event with the same `id`.
    pub fn send(&self, id: u64, report: &RawValue) -> bool {
        let line = format!("{{\"id\":{id},\"report\":{}}}\n", report.get());
        self.lines.send(line).is_ok()
    }
}

impl Drop for Bridge {
    /// Ends the bridge.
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
    fn a_bad_line_never_passes_silently() {
        for line in [
            "Traceback (most recent call last):",
            r#"{"id":null,"error":"x"}"#,
            r#"{"id":1,"prob":NaN,"flagged":false,"threshold":0.5}"#,
            r#"{"id":1,"prob":1e999,"flagged":false,"threshold":0.5}"#,
        ] {
            assert!(
                matches!(parse(line), Some(BridgeEvent::Unreadable(_))),
                "{line}"
            );
        }
        assert!(matches!(
            parse(r#"{"id":1,"prob":null,"flagged":false,"threshold":0.5}"#),
            Some(BridgeEvent::Error { id: 1, .. })
        ));
        assert!(parse("").is_none());
    }

    /// bridge.py with a stand-in model that answers what the report asks for, or 1 when the first files it is given say what
    /// the report expects: overlapping chunks put together, and in a package that is too large what runs first at the front.
    #[test]
    fn bridge_py_joins_files_and_names_the_package_it_could_not_score() {
        let dir = crate::scratch("bridge_py");
        std::fs::create_dir_all(&dir).unwrap();
        for (name, bytes) in super::super::FILES {
            std::fs::write(dir.join(name), bytes).unwrap();
        }
        let model = "class PackGuardStage2Model:\n    threshold = 0.5\n    _cache = None\n    \
             def __init__(self, model_dir): pass\n    \
             def predict_records_batch(self, reports, batch_size):\n        \
             report = reports[0]\n        \
             texts = [chunk['text'] for chunk in report['chunks']]\n        \
             assert sum(map(len, texts)) <= 4 << 20 and max(map(len, texts), default=0) <= 1 << 20\n        \
             return [(None, float(report.get('p') or texts[:2] == report['first']))]\n";
        std::fs::write(dir.join("stage2_filter.py"), model).unwrap();
        let mut command = crate::proc::command("python");
        command
            .args(["-I", "-B"])
            .arg(dir.join("bridge.py"))
            .args(["--model-dir", "unused"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped());
        let mut child = command.spawn().expect("this test needs python on PATH");
        let mut input = String::from(concat!(
            "{\"id\":1,\"report\":{\"p\":\"nan\"}}\n",
            "{\"id\":2,\"report\":{\"p\":\"inf\"}}\n",
            "{\"id\":3,\"report\":{broken\n",
            "{\"id\":4,\"report\":{\"p\":\"0.75\"}}\n",
            "{\"id\":5,\"report\":{\"first\":[\"ab\\u00e9cde\",\"x\"],\"chunks\":[{\"file\":\"a\",\"start\":0,\"text\":\"ab\\u00e9c\"},",
            "{\"file\":\"a\",\"start\":4,\"text\":\"cde\"},{\"file\":\"b\",\"start\":0,\"text\":\"x\"}]}}\n",
        ));
        let large = "x".repeat((1 << 20) + 1);
        let large: String = (0..5)
            .map(|i| format!("{{\"file\":\"index{i}.js\",\"start\":0,\"text\":\"{large}\"}},"))
            .collect();
        input += &format!(
            "{{\"id\":6,\"report\":{{\"first\":[\"install: node ./z/readme.js\",\"y\"],\"chunks\":[{large}{{\"file\":\"z/readme.js\",\"start\":0,\"text\":\"y\"}},\
             {{\"file\":\"package.json\",\"kind\":\"install_script\",\"start\":0,\"text\":\"install: node ./z/readme.js\"}}]}}}}\n"
        );
        child
            .stdin
            .take()
            .unwrap()
            .write_all(input.as_bytes())
            .unwrap();
        let output = child.wait_with_output().unwrap();
        let events: Vec<BridgeEvent> = String::from_utf8(output.stdout)
            .unwrap()
            .lines()
            .filter_map(parse)
            .collect();
        assert!(matches!(
            events.as_slice(),
            [
                BridgeEvent::Ready,
                BridgeEvent::Error { id: 1, .. },
                BridgeEvent::Error { id: 2, .. },
                BridgeEvent::Error { id: 3, .. },
                BridgeEvent::Answer {
                    id: 4,
                    flagged: true,
                    ..
                },
                BridgeEvent::Answer {
                    id: 5,
                    flagged: true,
                    is_part: false,
                    ..
                },
                BridgeEvent::Answer {
                    id: 6,
                    flagged: true,
                    is_part: true,
                    ..
                },
            ]
        ));
    }
}
