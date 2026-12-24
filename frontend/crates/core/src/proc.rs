use std::collections::VecDeque;
use std::ffi::OsStr;
use std::io::{BufRead, BufReader, Read};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

const TAIL_LINES: usize = 40;

/// A command for `program` that is started directly, without a shell or a console window.
pub fn command(program: impl AsRef<OsStr>) -> Command {
    let mut command = Command::new(program);
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x0800_0000);
    }
    command
}

/// A child process with everything it starts, all ended when this is dropped.
pub struct Tree {
    pub child: Child,
    #[cfg(windows)]
    job: Option<job::Job>,
}

impl Tree {
    /// Starts `command` inside the app's job object and inside a job of its own.
    pub fn spawn(mut command: Command) -> std::io::Result<Tree> {
        let child = command.spawn()?;
        #[cfg(windows)]
        {
            job::join_app(&child);
            let job = job::Job::new(false);
            if let Some(job) = &job {
                job.add(&child);
            }
            Ok(Tree { child, job })
        }
        #[cfg(not(windows))]
        Ok(Tree { child })
    }

    /// Ends the child and everything it started.
    pub fn kill(&mut self) {
        #[cfg(windows)]
        if let Some(job) = &self.job {
            job.terminate();
        }
        let _ = self.child.kill();
    }
}

impl Drop for Tree {
    /// Ends the process tree and reaps the child.
    fn drop(&mut self) {
        self.kill();
        let _ = self.child.wait();
    }
}

/// Waits for a shared child without holding its lock, so that another thread can kill it.
pub fn wait_shared(tree: &Arc<Mutex<Tree>>) -> Option<ExitStatus> {
    loop {
        match tree.lock().ok()?.child.try_wait() {
            Ok(Some(status)) => return Some(status),
            Ok(None) => {}
            Err(_) => return None,
        }
        thread::sleep(Duration::from_millis(20));
    }
}

/// Reads `source` to its end line by line, giving each line to `each`; bytes that are not UTF-8 are replaced.
pub fn for_lines(source: impl Read, mut each: impl FnMut(String)) {
    let mut reader = BufReader::new(source);
    let mut line = Vec::new();
    loop {
        line.clear();
        match reader.read_until(b'\n', &mut line) {
            Ok(0) | Err(_) => return,
            Ok(_) => {}
        }
        while matches!(line.last(), Some(b'\n' | b'\r')) {
            line.pop();
        }
        each(String::from_utf8_lossy(&line).into_owned());
    }
}

/// The last lines a child wrote, for error messages.
#[derive(Clone, Default)]
pub struct Tail(Arc<Mutex<VecDeque<String>>>);

impl Tail {
    /// Keeps `line`, dropping the oldest one when full.
    pub fn push(&self, line: String) {
        if let Ok(mut lines) = self.0.lock() {
            if lines.len() == TAIL_LINES {
                lines.pop_front();
            }
            lines.push_back(line.chars().take(500).collect());
        }
    }

    /// The kept lines joined with line breaks.
    pub fn text(&self) -> String {
        self.0
            .lock()
            .map(|l| l.iter().cloned().collect::<Vec<_>>().join("\n"))
            .unwrap_or_default()
    }

    /// Drains `source` on a thread of its own into this tail.
    pub fn drain(&self, source: impl Read + Send + 'static) -> JoinHandle<()> {
        let tail = self.clone();
        thread::spawn(move || for_lines(source, |line| tail.push(line)))
    }
}

/// What a finished child left behind.
pub struct Output {
    pub success: bool,
    pub code: Option<i32>,
    pub stdout: Vec<u8>,
    pub tail: String,
}

/// Forwards the lines of `source` to `lines` on a thread, keeping every byte in `keep`.
fn pump(
    source: impl Read + Send + 'static,
    lines: Sender<(bool, String)>,
    is_stdout: bool,
    keep: Arc<Mutex<Vec<u8>>>,
) -> JoinHandle<()> {
    thread::spawn(move || {
        let mut reader = BufReader::new(source);
        let mut line = Vec::new();
        loop {
            line.clear();
            match reader.read_until(b'\n', &mut line) {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
            if is_stdout && let Ok(mut all) = keep.lock() {
                all.extend_from_slice(&line);
            }
            let text = String::from_utf8_lossy(&line).trim_end().to_string();
            let _ = lines.send((is_stdout, text));
        }
    })
}

/// Runs `command` to its end on this thread, giving each output line to `each`
/// (first argument: it came from standard output). Returns `Err("cancelled")`
/// after killing the child when `cancel` is set.
pub fn run(
    mut command: Command,
    cancel: &AtomicBool,
    mut each: impl FnMut(bool, &str),
) -> Result<Output, String> {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let program = command.get_program().to_string_lossy().into_owned();
    let mut tree = Tree::spawn(command).map_err(|e| format!("{program} could not start: {e}"))?;
    let (send, lines) = mpsc::channel();
    let stdout = Arc::new(Mutex::new(Vec::new()));
    let tail = Tail::default();
    let mut threads = Vec::new();
    if let Some(out) = tree.child.stdout.take() {
        threads.push(pump(out, send.clone(), true, stdout.clone()));
    }
    if let Some(err) = tree.child.stderr.take() {
        threads.push(pump(err, send.clone(), false, stdout.clone()));
    }
    drop(send);
    loop {
        if cancel.load(Ordering::Relaxed) {
            tree.kill();
            return Err("cancelled".into());
        }
        match lines.recv_timeout(Duration::from_millis(100)) {
            Ok((is_stdout, line)) => {
                each(is_stdout, &line);
                tail.push(line);
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {}
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    for thread in threads {
        let _ = thread.join();
    }
    let status = tree
        .child
        .wait()
        .map_err(|e| format!("{program}: waiting failed: {e}"))?;
    let stdout = stdout
        .lock()
        .map(|mut v| std::mem::take(&mut *v))
        .unwrap_or_default();
    Ok(Output {
        success: status.success(),
        code: status.code(),
        stdout,
        tail: tail.text(),
    })
}

#[cfg(windows)]
mod job {
    use std::os::windows::io::AsRawHandle;
    use std::process::Child;
    use std::sync::OnceLock;
    use windows::Win32::Foundation::{CloseHandle, HANDLE};
    use windows::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
        SetInformationJobObject, TerminateJobObject,
    };

    /// An owned Windows job object handle.
    pub struct Job(HANDLE);

    unsafe impl Send for Job {}
    unsafe impl Sync for Job {}

    impl Job {
        /// Creates a job; with `kill_on_close` its processes end when the last handle closes.
        /// The unsafe calls pass a struct of the size they are told and a handle this value owns.
        pub fn new(kill_on_close: bool) -> Option<Job> {
            unsafe {
                let job = Job(CreateJobObjectW(None, None).ok()?);
                if kill_on_close {
                    let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
                    info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                    SetInformationJobObject(
                        job.0,
                        JobObjectExtendedLimitInformation,
                        (&raw const info).cast(),
                        size_of_val(&info) as u32,
                    )
                    .ok()?;
                }
                Some(job)
            }
        }

        /// Puts `child` into the job. Both handles are valid while the borrows last.
        pub fn add(&self, child: &Child) {
            unsafe {
                let _ = AssignProcessToJobObject(self.0, HANDLE(child.as_raw_handle()));
            }
        }

        /// Ends every process of the job.
        pub fn terminate(&self) {
            unsafe {
                let _ = TerminateJobObject(self.0, 1);
            }
        }
    }

    impl Drop for Job {
        /// Closes the handle, which this value alone owns.
        fn drop(&mut self) {
            unsafe {
                let _ = CloseHandle(self.0);
            }
        }
    }

    /// Puts `child` into the one job of the app, which is never closed, so that
    /// Windows ends every child when the app's process ends.
    pub fn join_app(child: &Child) {
        static APP: OnceLock<Option<Job>> = OnceLock::new();
        if let Some(job) = APP.get_or_init(|| Job::new(true)) {
            job.add(child);
        }
    }
}
