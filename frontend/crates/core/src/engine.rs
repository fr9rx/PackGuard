use crate::history::{self, PackageRecord, ScanMeta, ScanRecord};
use crate::npm::{Download, Downloads};
use crate::options::{Mode, ScanOptions};
use crate::packages::{self, Found, NpmSpec};
use crate::references::{self, ReferenceSet};
use crate::report::{PackageResult, Report, Stage2Answer, Verdict};
use crate::scanner::{Scanner, ScannerEvent};
use crate::stage2::{Bridge, BridgeEvent, Stage2Paths};
use serde_json::value::RawValue;
use std::collections::{BTreeMap, VecDeque};
use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread::{self, JoinHandle};
use std::time::SystemTime;

pub const MAX_AT_SCANNER: usize = 8;
const MAX_AT_SCANNER_WITH_STAGE2: usize = 2;
pub const MAX_AWAITING_STAGE2: usize = 64;
const MAX_AWAITING_BYTES: usize = 128 << 20;

#[derive(Clone, Debug)]
pub enum Target {
    Path(PathBuf),
    Npm(NpmSpec),
}

/// One scan the user asked for.
#[derive(Clone, Debug)]
pub struct ScanRequest {
    pub targets: Vec<Target>,
    pub options: ScanOptions,
    pub references: ReferenceSet,
    pub stage2: bool,
}

/// Where the engine finds the scanner, its data and the offered reference sets.
#[derive(Clone, Debug)]
pub struct EngineConfig {
    pub scanner_exe: PathBuf,
    pub data_dir: PathBuf,
    pub reference_folders: Vec<PathBuf>,
    pub keep_history: bool,
}

impl EngineConfig {
    /// The usual configuration for this PC: `None` when no `packguard.exe` is found.
    pub fn standard() -> Option<EngineConfig> {
        let data_dir = crate::paths::data_dir();
        Some(EngineConfig {
            scanner_exe: crate::paths::scanner_exe()?,
            reference_folders: references::folders(&data_dir),
            data_dir,
            keep_history: true,
        })
    }
}

#[derive(Debug)]
pub enum EngineEvent {
    Loading {
        fraction: f32,
        step: String,
    },
    Ready {
        seconds: f64,
        malware_packages: u64,
        benign_packages: u64,
    },
    Warning(String),
    Stage2Ready,
    Started {
        scan: u64,
        meta: ScanMeta,
    },
    Downloading {
        scan: u64,
        name: String,
        done: u64,
        total: u64,
    },
    PackageFound {
        scan: u64,
        id: u64,
        name: String,
        version: String,
        path: PathBuf,
        claims: Option<String>,
    },
    Stage1 {
        scan: u64,
        id: u64,
        flagged: bool,
        score: Option<f64>,
    },
    Waiting {
        scan: u64,
        id: u64,
    },
    Stage2 {
        scan: u64,
        id: u64,
        answer: Stage2Answer,
    },
    Verdict {
        scan: u64,
        result: Box<PackageResult>,
    },
    Finished {
        scan: u64,
        record: Box<ScanRecord>,
    },
    Cancelled {
        scan: u64,
    },
    Error {
        scan: Option<u64>,
        message: String,
    },
}

/// Everything the engine's one thread is told.
enum Message {
    Scan(u64, Box<ScanRequest>, Arc<AtomicBool>),
    Prepare(Box<ScanRequest>),
    Cancel,
    Unload,
    Shutdown,
    Found(u64, Found, Option<Download>),
    Refused(u64, Found, String),
    Progress(u64, String, u64, u64),
    Note(u64, String),
    Discovered(u64),
    Scanner(u64, ScannerEvent),
    Bridge(u64, BridgeEvent),
}

/// The handle a window holds. Every method returns at once; answers come as events.
pub struct Engine {
    messages: Sender<Message>,
    next_scan: AtomicU64,
    cancel: std::sync::Mutex<Arc<AtomicBool>>,
    thread: Option<JoinHandle<()>>,
}

impl Engine {
    /// Starts the engine's thread and returns it with the stream of its events.
    pub fn start(config: EngineConfig) -> (Engine, Receiver<EngineEvent>) {
        let (messages, inbox) = mpsc::channel();
        let (events, outbox) = mpsc::channel();
        let own = messages.clone();
        let thread = thread::spawn(move || Core::new(config, own, events).run(inbox));
        let engine = Engine {
            messages,
            next_scan: AtomicU64::new(1),
            cancel: Default::default(),
            thread: Some(thread),
        };
        (engine, outbox)
    }

    /// Loads the references for these settings ahead of the first scan.
    pub fn prepare(&self, options: ScanOptions, references: ReferenceSet, stage2: bool) {
        let request = ScanRequest {
            targets: Vec::new(),
            options,
            references,
            stage2,
        };
        let _ = self.messages.send(Message::Prepare(Box::new(request)));
    }

    /// Starts a scan, cancelling a running one, and returns the number its events carry.
    pub fn scan(&self, request: ScanRequest) -> u64 {
        let id = self.next_scan.fetch_add(1, Ordering::Relaxed);
        let flag = Arc::new(AtomicBool::new(false));
        if let Ok(mut current) = self.cancel.lock() {
            current.store(true, Ordering::Relaxed);
            *current = flag.clone();
        }
        let _ = self
            .messages
            .send(Message::Scan(id, Box::new(request), flag));
        id
    }

    /// Cancels the running scan. The references stay loaded.
    pub fn cancel(&self) {
        if let Ok(current) = self.cancel.lock() {
            current.store(true, Ordering::Relaxed);
        }
        let _ = self.messages.send(Message::Cancel);
    }

    /// Ends the scanner and Stage 2 to free their memory.
    pub fn unload(&self) {
        let _ = self.messages.send(Message::Unload);
    }
}

impl Drop for Engine {
    /// Stops the scan, ends the child processes and waits for the engine's thread.
    fn drop(&mut self) {
        self.cancel();
        let _ = self.messages.send(Message::Shutdown);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// One package on its way through the two stages.
struct Job {
    scan: u64,
    result: PackageResult,
    sent_path: String,
    download: Option<Download>,
    unscanned: u64,
    flagged: bool,
    report: Option<Box<RawValue>>,
}

/// The scan in progress.
struct Scan {
    id: u64,
    stage2: bool,
    meta: ScanMeta,
    discovering: bool,
    queue: VecDeque<Job>,
    records: Vec<PackageRecord>,
    failure: Option<String>,
}

type Stamp = [Option<(SystemTime, u64)>; 2];

/// Returns when each model file a scan in light mode reads was written and its length, so that a file trained or
/// measured again is read again; nothing in other modes.
fn model_stamp(options: &ScanOptions) -> Stamp {
    [&options.malware_model, &options.harmless_model].map(|model| {
        let model = model.as_ref().filter(|_| options.mode == Mode::Light)?;
        let about = std::fs::metadata(model).ok()?;
        Some((about.modified().ok()?, about.len()))
    })
}

/// A started scanner, what it was started with, and what it warned about while it loaded, which holds for every scan.
struct Loaded {
    scanner: Scanner,
    args: Vec<OsString>,
    stamp: Stamp,
    generation: u64,
    ready: Option<(f64, u64, u64)>,
    notes: Vec<String>,
}

/// The state the engine's thread owns.
struct Core {
    config: EngineConfig,
    own: Sender<Message>,
    events: Sender<EngineEvent>,
    downloads: Option<Arc<Downloads>>,
    scanner: Option<Loaded>,
    bridge: Option<(Bridge, u64)>,
    stage2_problem: String,
    generation: u64,
    next_package: u64,
    scan: Option<Scan>,
    sent: VecDeque<Job>,
    waiting: BTreeMap<u64, Job>,
    asked: Option<u64>,
}

impl Core {
    /// An idle engine; leftover downloads of a crashed run are removed here.
    fn new(config: EngineConfig, own: Sender<Message>, events: Sender<EngineEvent>) -> Core {
        let downloads = Downloads::new(&config.data_dir).ok().map(Arc::new);
        Core {
            config,
            own,
            events,
            downloads,
            scanner: None,
            bridge: None,
            stage2_problem: String::new(),
            generation: 0,
            next_package: 0,
            scan: None,
            sent: VecDeque::new(),
            waiting: BTreeMap::new(),
            asked: None,
        }
    }

    /// Sends one event to the window.
    fn emit(&self, event: EngineEvent) {
        let _ = self.events.send(event);
    }

    /// Handles messages until told to stop.
    fn run(mut self, inbox: Receiver<Message>) {
        for message in inbox {
            match message {
                Message::Shutdown => break,
                Message::Scan(id, request, cancel) => self.begin(id, *request, cancel),
                Message::Prepare(request) => self.prepare(*request),
                Message::Cancel => self.cancel(),
                Message::Unload => {
                    self.cancel();
                    self.scanner = None;
                    self.bridge = None;
                    self.asked = None;
                    self.sent.clear();
                }
                Message::Found(scan, found, download) => self.found(scan, found, download),
                Message::Refused(scan, found, message) => self.refused(scan, found, message),
                Message::Progress(scan, name, done, total) => {
                    if self.is_current(scan) {
                        self.emit(EngineEvent::Downloading {
                            scan,
                            name,
                            done,
                            total,
                        });
                    }
                }
                Message::Note(scan, text) => {
                    if self.is_current(scan) {
                        self.emit(EngineEvent::Warning(text));
                    }
                }
                Message::Discovered(scan) => {
                    if let Some(current) = self.scan.as_mut().filter(|s| s.id == scan) {
                        current.discovering = false;
                    }
                }
                Message::Scanner(generation, event) => self.scanner_said(generation, event),
                Message::Bridge(generation, event) => self.bridge_said(generation, event),
            }
            self.feed();
            self.ask_stage2();
            self.finish_if_done();
        }
        self.scan = None;
        self.sent.clear();
        self.waiting.clear();
        self.scanner = None;
        if let Some(downloads) = &self.downloads {
            downloads.sweep();
        }
    }

    /// Whether `scan` is the one running.
    fn is_current(&self, scan: u64) -> bool {
        self.scan.as_ref().is_some_and(|s| s.id == scan)
    }

    /// The scanner's arguments for the options and references of `request`. Light mode reads no references, and puts the
    /// code of every package into its report only when Stage 2 is going to read it; the other modes always do.
    fn arguments(&self, request: &ScanRequest) -> Result<Vec<OsString>, String> {
        let options = &request.options;
        let mut args = options.to_args();
        if options.mode == Mode::Light {
            match (&options.malware_model, &options.harmless_model) {
                (Some(_), Some(_)) => {}
                (None, Some(_)) => return Err("Choose the malware file first.".into()),
                (Some(_), None) => return Err("Choose the harmless file first.".into()),
                (None, None) => {
                    return Err("Choose the malware file and the harmless file first.".into());
                }
            }
            if request.stage2 {
                args.push("--all-code".into());
            }
            return Ok(args);
        }
        let resolved = request.references.resolve(&self.config.reference_folders)?;
        args.extend(resolved.args(options.benign_check));
        Ok(args)
    }

    /// Names the model files a light scan of `request` reads, so that those which come with the scanner are treated
    /// like chosen ones.
    fn name_light_files(&self, request: &mut ScanRequest) {
        if request.options.mode == Mode::Light {
            let [malware, harmless] = request.options.light_files(Some(&self.config.scanner_exe));
            request.options.malware_model = malware;
            request.options.harmless_model = harmless;
        }
    }

    /// Loads ahead of a scan. A scanner that already matches and is ready says
    /// so again; during a scan nothing else is changed.
    fn prepare(&mut self, mut request: ScanRequest) {
        self.name_light_files(&mut request);
        let args = self.arguments(&request);
        let matching = self
            .scanner
            .as_ref()
            .filter(|l| args.as_ref().is_ok_and(|a| *a == l.args));
        if let Some((seconds, malware_packages, benign_packages)) = matching.and_then(|l| l.ready) {
            self.emit(EngineEvent::Ready {
                seconds,
                malware_packages,
                benign_packages,
            });
        }
        if self.scan.is_some() {
            return;
        }
        if let Err(message) = self.load(&request) {
            self.emit(EngineEvent::Error {
                scan: None,
                message,
            });
        }
        if request.stage2 {
            self.start_bridge();
        }
    }

    /// Makes sure a scanner with exactly the options and references of `request` is running.
    fn load(&mut self, request: &ScanRequest) -> Result<(), String> {
        let args = self.arguments(request)?;
        let stamp = model_stamp(&request.options);
        if self
            .scanner
            .as_ref()
            .is_some_and(|l| l.args == args && l.stamp == stamp)
        {
            return Ok(());
        }
        self.scanner = None;
        self.sent.clear();
        self.generation += 1;
        let generation = self.generation;
        let own = self.own.clone();
        let scanner = Scanner::start(&self.config.scanner_exe, &args, move |event| {
            let _ = own.send(Message::Scanner(generation, event));
        })?;
        self.scanner = Some(Loaded {
            scanner,
            args,
            stamp,
            generation,
            ready: None,
            notes: Vec::new(),
        });
        Ok(())
    }

    /// Makes sure the bridge is running, remembering why when it cannot.
    fn start_bridge(&mut self) {
        if self.bridge.is_some() {
            return;
        }
        self.generation += 1;
        let generation = self.generation;
        let own = self.own.clone();
        let paths = Stage2Paths::new(&self.config.data_dir);
        let started = Bridge::start(&paths, move |event| {
            let _ = own.send(Message::Bridge(generation, event));
        });
        self.asked = None;
        match started {
            Ok(bridge) => self.bridge = Some((bridge, generation)),
            Err(message) => {
                self.emit(EngineEvent::Warning(message.clone()));
                self.stage2_problem = message;
            }
        }
    }

    /// Starts a new scan and the thread that finds its packages.
    fn begin(&mut self, id: u64, mut request: ScanRequest, cancel: Arc<AtomicBool>) {
        self.name_light_files(&mut request);
        self.cancel();
        if cancel.load(Ordering::Relaxed) {
            self.emit(EngineEvent::Cancelled { scan: id });
            return;
        }
        if let Err(message) = self.load(&request) {
            self.emit(EngineEvent::Error {
                scan: Some(id),
                message,
            });
            self.emit(EngineEvent::Cancelled { scan: id });
            return;
        }
        let stage2 = request.stage2;
        if stage2 {
            self.start_bridge();
        }
        let target = request
            .targets
            .iter()
            .map(|t| match t {
                Target::Path(p) => p.display().to_string(),
                Target::Npm(spec) => match &spec.spec {
                    Some(version) => format!("npm {}@{version}", spec.name),
                    None => format!("npm {}", spec.name),
                },
            })
            .collect::<Vec<_>>()
            .join(", ");
        let options = request
            .options
            .to_args()
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join(" ");
        let meta = ScanMeta {
            date: history::now(),
            target,
            options,
            references: if request.options.mode == Mode::Light {
                "none (light mode)".into()
            } else {
                request.references.label()
            },
            stage2,
        };
        self.emit(EngineEvent::Started {
            scan: id,
            meta: meta.clone(),
        });
        for note in self.scanner.iter().flat_map(|l| &l.notes) {
            self.emit(EngineEvent::Warning(note.clone()));
        }
        self.scan = Some(Scan {
            id,
            stage2,
            meta,
            discovering: true,
            queue: VecDeque::new(),
            records: Vec::new(),
            failure: None,
        });
        let own = self.own.clone();
        let downloads = self.downloads.clone();
        let targets = request.targets;
        thread::spawn(move || discover(id, targets, downloads, &cancel, &own));
    }

    /// Drops the running scan; late answers about it are ignored. What Stage 1 said about packages that wait for Stage 2
    /// is not lost.
    fn cancel(&mut self) {
        for (_, job) in std::mem::take(&mut self.waiting) {
            self.conclude_unchecked(job, "The scan was stopped before it answered".into());
        }
        let Some(scan) = self.scan.take() else {
            return;
        };
        for job in &mut self.sent {
            job.download = None;
        }
        self.emit(EngineEvent::Cancelled { scan: scan.id });
    }

    /// Gives a package its number, tells the window and starts its result.
    fn announce(&mut self, scan: u64, found: Found, verdict: Verdict) -> PackageResult {
        self.next_package += 1;
        let id = self.next_package;
        self.emit(EngineEvent::PackageFound {
            scan,
            id,
            name: found.name.clone(),
            version: found.version.clone(),
            path: found.path.clone(),
            claims: found.claims.clone(),
        });
        let mut result = PackageResult::bare(id, &found.name, &found.version, found.path, verdict);
        result.claims = found.claims;
        result
    }

    /// Takes a found package into the queue, or fails it when the scanner is gone.
    fn found(&mut self, scan: u64, found: Found, download: Option<Download>) {
        if !self.is_current(scan) {
            return;
        }
        if let Some(message) = self.scan.as_ref().and_then(|s| s.failure.clone()) {
            return self.refused(scan, found, message);
        }
        let sent_path = found.path.to_str().unwrap_or("").into();
        let result = self.announce(scan, found, Verdict::Failed("not scanned".into()));
        let job = Job {
            scan,
            sent_path,
            result,
            download,
            unscanned: 0,
            flagged: false,
            report: None,
        };
        if let Some(current) = &mut self.scan {
            current.queue.push_back(job);
        }
    }

    /// Shows a package that could not be fetched or listed as failed.
    fn refused(&mut self, scan: u64, found: Found, message: String) {
        if !self.is_current(scan) {
            return;
        }
        let result = self.announce(scan, found, Verdict::Failed(message));
        self.conclude(scan, result);
    }

    /// Records and sends a package's final verdict.
    fn conclude(&mut self, scan: u64, result: PackageResult) {
        let Some(current) = self.scan.as_mut().filter(|s| s.id == scan) else {
            return;
        };
        current.records.push(PackageRecord::from(&result));
        self.emit(EngineEvent::Verdict {
            scan,
            result: Box::new(result),
        });
    }

    /// Sends queued packages to the scanner while there is room. With Stage 2 only a few are there at a time: it is the
    /// slower one anyway, and the reports they come back with, which can be large, have to wait for it.
    fn feed(&mut self) {
        let reports = self.waiting.values().filter_map(|job| job.report.as_ref());
        let bytes: usize = reports.map(|report| report.get().len()).sum();
        let has_stage2 = self.bridge.is_some() && self.scan.as_ref().is_some_and(|s| s.stage2);
        let most = if has_stage2 {
            MAX_AT_SCANNER_WITH_STAGE2
        } else {
            MAX_AT_SCANNER
        };
        while self.sent.len() < most && has_room(self.sent.len(), self.waiting.len(), bytes) {
            let Some(loaded) = self.scanner.as_ref().filter(|l| l.ready.is_some()) else {
                return;
            };
            let Some(job) = self.scan.as_mut().and_then(|s| s.queue.pop_front()) else {
                return;
            };
            if loaded.scanner.scan(&job.sent_path) {
                self.sent.push_back(job);
            } else {
                let mut result = job.result;
                result.verdict = Verdict::Failed("its path cannot be sent to the scanner".into());
                self.conclude(job.scan, result);
            }
        }
    }

    /// Gives Stage 2 the oldest waiting report once it has answered the last
    /// one, so that a cancelled scan leaves at most one report ahead of the next.
    fn ask_stage2(&mut self) {
        if self.asked.is_some() {
            return;
        }
        let Some((bridge, _)) = &self.bridge else {
            return;
        };
        if let Some((&id, job)) = self.waiting.iter_mut().next()
            && let Some(report) = job.report.take()
            && bridge.send(id, &report)
        {
            self.asked = Some(id);
        }
    }

    /// Takes the oldest sent package, which the scanner answers next.
    fn answered(&mut self, path: &str) -> Option<Job> {
        let at = self.sent.iter().position(|j| j.sent_path == path)?;
        self.sent.remove(at)
    }

    /// Handles what the scanner says.
    fn scanner_said(&mut self, generation: u64, event: ScannerEvent) {
        if self
            .scanner
            .as_ref()
            .is_none_or(|l| l.generation != generation)
        {
            return;
        }
        self.scanner_event(event);
    }

    /// Handles one event of the running scanner.
    fn scanner_event(&mut self, event: ScannerEvent) {
        match event {
            ScannerEvent::Loading { fraction, step } => {
                self.emit(EngineEvent::Loading { fraction, step });
            }
            ScannerEvent::Warning(text) => {
                if let Some(loaded) = self.scanner.as_mut().filter(|l| l.ready.is_none()) {
                    loaded.notes.push(text.clone());
                }
                self.emit(EngineEvent::Warning(text));
            }
            ScannerEvent::Ready {
                seconds,
                malware_packages,
                benign_packages,
                ..
            } => {
                if let Some(loaded) = &mut self.scanner {
                    loaded.ready = Some((seconds, malware_packages, benign_packages));
                }
                self.emit(EngineEvent::Ready {
                    seconds,
                    malware_packages,
                    benign_packages,
                });
            }
            ScannerEvent::Report { path, report } => {
                if let Some(job) = self.answered(&path) {
                    self.stage1(job, &report);
                }
            }
            ScannerEvent::Failed { path, message } => {
                if let Some(mut job) = self.answered(&path) {
                    job.result.verdict = Verdict::Failed(message);
                    self.conclude(job.scan, job.result);
                }
            }
            ScannerEvent::Unscanned { path, files } => {
                if let Some(job) = self.sent.iter_mut().find(|j| j.sent_path == path) {
                    job.unscanned = files;
                }
            }
            ScannerEvent::Fatal(_) => {}
            ScannerEvent::Exited { message, .. } => self.scanner_gone(message),
        }
    }

    /// Fails everything the dead scanner still owed, and remembers why for the
    /// packages the running scan has yet to find.
    fn scanner_gone(&mut self, message: String) {
        self.scanner = None;
        let mut owed: Vec<Job> = self.sent.drain(..).collect();
        let scan = self.scan.as_mut().map(|current| {
            owed.extend(current.queue.drain(..));
            current.failure = Some(message.clone());
            current.id
        });
        self.emit(EngineEvent::Error {
            scan,
            message: message.clone(),
        });
        for mut job in owed {
            job.result.verdict = Verdict::Failed(message.clone());
            self.conclude(job.scan, job.result);
        }
    }

    /// Takes a Stage 1 report and passes the package on to Stage 2, flagged or not, when that is on and has code to read.
    fn stage1(&mut self, mut job: Job, raw: &RawValue) {
        job.download = None;
        let Some(stage2) = self
            .scan
            .as_ref()
            .filter(|s| s.id == job.scan)
            .map(|s| s.stage2)
        else {
            return;
        };
        let report: Report = match serde_json::from_str(raw.get()) {
            Ok(report) => report,
            Err(e) => {
                job.result.verdict = Verdict::Failed(format!("its report cannot be read: {e}"));
                return self.conclude(job.scan, job.result);
            }
        };
        report.fill(&mut job.result);
        let Some(flagged) = report.flagged() else {
            job.result.verdict = Verdict::Failed("its report has no verdict".into());
            return self.conclude(job.scan, job.result);
        };
        job.flagged = flagged;
        let (scan, id) = (job.scan, job.result.id);
        self.emit(EngineEvent::Stage1 {
            scan,
            id,
            flagged,
            score: job.result.score,
        });
        if flagged && job.unscanned > 0 {
            self.emit(EngineEvent::Warning(format!(
                "{}: {} files of packages bundled inside it were not judged.",
                job.result.name, job.unscanned
            )));
        }
        let reason = if !stage2 {
            "Stage 2 is switched off".to_string()
        } else if !report.has_code() {
            "Stage 2 has no code of this package to read".to_string()
        } else if self.bridge.is_some() {
            self.emit(EngineEvent::Waiting { scan, id });
            job.report = Some(raw.to_owned());
            self.waiting.insert(id, job);
            return;
        } else {
            self.stage2_problem.clone()
        };
        self.conclude_unchecked(job, reason);
    }

    /// Concludes a package that Stage 2 did not check, with what Stage 1 said about it.
    fn conclude_unchecked(&mut self, mut job: Job, reason: String) {
        job.result.verdict = Verdict::of_stage1(job.flagged, job.unscanned, reason);
        self.conclude(job.scan, job.result);
    }

    /// Handles what the bridge says.
    fn bridge_said(&mut self, generation: u64, event: BridgeEvent) {
        if self.bridge.as_ref().is_none_or(|b| b.1 != generation) {
            return;
        }
        self.bridge_event(event);
    }

    /// Takes the package an answer is about, freeing Stage 2 for the next one.
    fn answered_by_stage2(&mut self, id: u64) -> Option<Job> {
        self.asked.take_if(|asked| *asked == id);
        self.waiting.remove(&id)
    }

    /// Handles one event of the running bridge.
    fn bridge_event(&mut self, event: BridgeEvent) {
        match event {
            BridgeEvent::Ready => self.emit(EngineEvent::Stage2Ready),
            BridgeEvent::Answer {
                id,
                prob,
                flagged,
                threshold,
                is_part,
            } => {
                if let Some(mut job) = self.answered_by_stage2(id) {
                    let answer = Stage2Answer {
                        prob,
                        threshold,
                        flagged,
                        is_part,
                    };
                    job.result.stage2 = Some(answer);
                    job.result.verdict = Verdict::of_both(job.flagged, flagged, job.unscanned);
                    self.emit(EngineEvent::Stage2 {
                        scan: job.scan,
                        id,
                        answer,
                    });
                    self.conclude(job.scan, job.result);
                }
            }
            BridgeEvent::Error { id, message } => {
                if let Some(job) = self.answered_by_stage2(id) {
                    self.conclude_unchecked(job, message);
                }
            }
            BridgeEvent::Unreadable(message) => {
                match self.asked.or_else(|| self.waiting.keys().next().copied()) {
                    Some(id) => self.bridge_event(BridgeEvent::Error { id, message }),
                    None => self.emit(EngineEvent::Warning(message)),
                }
            }
            BridgeEvent::Exited(message) => {
                self.bridge = None;
                self.asked = None;
                self.stage2_problem = message.clone();
                self.emit(EngineEvent::Warning(message.clone()));
                for (_, job) in std::mem::take(&mut self.waiting) {
                    self.conclude_unchecked(job, message.clone());
                }
            }
        }
    }

    /// Ends the scan once every package has its verdict.
    fn finish_if_done(&mut self) {
        let done = self.scan.as_ref().is_some_and(|s| {
            !s.discovering
                && s.queue.is_empty()
                && !self.sent.iter().any(|j| j.scan == s.id)
                && !self.waiting.values().any(|j| j.scan == s.id)
        });
        if !done {
            return;
        }
        let Some(scan) = self.scan.take() else {
            return;
        };
        if scan.records.is_empty() && scan.failure.is_none() {
            self.emit(EngineEvent::Error {
                scan: Some(scan.id),
                message: "No packages were found to scan.".into(),
            });
        }
        let mut record = ScanRecord {
            id: String::new(),
            meta: scan.meta,
            packages: scan.records,
        };
        if self.config.keep_history && !record.packages.is_empty() {
            match history::add(&self.config.data_dir, record.clone()) {
                Ok(stored) => record = stored,
                Err(message) => self.emit(EngineEvent::Warning(message)),
            }
        }
        self.emit(EngineEvent::Finished {
            scan: scan.id,
            record: Box::new(record),
        });
    }
}

/// Whether one more package may go to the scanner: few are there at a time, and
/// those waiting for Stage 2 are counted on their own so that it does not hold
/// Stage 1 back before its own limit. The `bytes` of the waiting reports, which hold the packages' code, have a limit too.
fn has_room(at_scanner: usize, awaiting_stage2: usize, bytes: usize) -> bool {
    at_scanner < MAX_AT_SCANNER
        && at_scanner + awaiting_stage2 < MAX_AWAITING_STAGE2
        && bytes < MAX_AWAITING_BYTES
}

/// Finds the packages of every target, downloading npm names, and tells the engine about each.
fn discover(
    scan: u64,
    targets: Vec<Target>,
    downloads: Option<Arc<Downloads>>,
    cancel: &AtomicBool,
    own: &Sender<Message>,
) {
    for target in targets {
        if cancel.load(Ordering::Relaxed) {
            break;
        }
        match target {
            Target::Path(path) => match packages::discover(&path, cancel) {
                Ok(found) => {
                    if found.skipped_links > 0 {
                        let _ = own.send(Message::Note(
                            scan,
                            format!("{} links were not followed.", found.skipped_links),
                        ));
                    }
                    if found.plain_folders > 0 {
                        let _ = own.send(Message::Note(
                            scan,
                            format!(
                                "{} folders hold no package and no JavaScript and were skipped.",
                                found.plain_folders
                            ),
                        ));
                    }
                    for (folder, reason) in found.unreadable {
                        let _ = own.send(Message::Refused(scan, folder, reason));
                    }
                    for package in found.packages {
                        let _ = own.send(Message::Found(scan, package, None));
                    }
                }
                Err(message) => {
                    let _ = own.send(Message::Refused(scan, packages::identify(&path), message));
                }
            },
            Target::Npm(spec) => {
                let fetched = downloads
                    .as_ref()
                    .ok_or_else(|| "No folder for downloads can be made.".to_string())
                    .and_then(|folder| {
                        let mut shown = u64::MAX;
                        folder.fetch(&spec, cancel, |done, total| {
                            if done >> 18 != shown {
                                shown = done >> 18;
                                let _ = own.send(Message::Progress(
                                    scan,
                                    spec.name.clone(),
                                    done,
                                    total,
                                ));
                            }
                        })
                    });
                let _ = own.send(match fetched {
                    Ok(download) => {
                        let found = Found {
                            name: download.name.clone(),
                            version: download.version.clone(),
                            path: download.path.clone(),
                            claims: None,
                        };
                        Message::Found(scan, found, Some(download))
                    }
                    Err(message) => {
                        let found = Found {
                            name: spec.name.clone(),
                            version: String::new(),
                            path: PathBuf::new(),
                            claims: None,
                        };
                        Message::Refused(scan, found, message)
                    }
                });
            }
        }
    }
    let _ = own.send(Message::Discovered(scan));
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An engine core with no child processes, scanning, and the events it sends.
    fn scanning(name: &str) -> (Core, Receiver<EngineEvent>) {
        let data = crate::scratch(name);
        let config = EngineConfig {
            scanner_exe: data.join("no-scanner.exe"),
            data_dir: data,
            reference_folders: Vec::new(),
            keep_history: false,
        };
        let (own, _) = mpsc::channel();
        let (events, outbox) = mpsc::channel();
        let mut core = Core::new(config, own, events);
        core.scan = Some(Scan {
            id: 1,
            stage2: true,
            meta: ScanMeta::default(),
            discovering: true,
            queue: VecDeque::new(),
            records: Vec::new(),
            failure: None,
        });
        (core, outbox)
    }

    /// A package of this name, found by the running scan.
    fn find(core: &mut Core, name: &str) {
        let found = Found {
            name: name.into(),
            version: "1.0.0".into(),
            path: PathBuf::from(name),
            claims: Some("other".into()),
        };
        core.found(1, found, None);
    }

    /// Moves the oldest queued package to where the scanner would hold it.
    fn send(core: &mut Core) {
        let job = core.scan.as_mut().unwrap().queue.pop_front().unwrap();
        core.sent.push_back(job);
    }

    /// The names and verdicts sent so far, the errors, and whether the scan finished.
    fn seen(events: &Receiver<EngineEvent>) -> (Vec<(String, Verdict)>, Vec<String>, bool) {
        let (mut verdicts, mut errors, mut finished) = (Vec::new(), Vec::new(), false);
        for event in events.try_iter() {
            match event {
                EngineEvent::Verdict { result, .. } => {
                    assert_eq!(result.claims.as_deref(), Some("other"));
                    verdicts.push((result.name, result.verdict));
                }
                EngineEvent::Error { message, .. } => errors.push(message),
                EngineEvent::Finished { .. } => finished = true,
                _ => {}
            }
        }
        (verdicts, errors, finished)
    }

    /// A report as the scanner sends it.
    fn report(path: &str, flagged: bool) -> ScannerEvent {
        let text = format!(r#"{{"flagged":{flagged}}}"#);
        ScannerEvent::Report {
            path: path.into(),
            report: RawValue::from_string(text).unwrap(),
        }
    }

    #[test]
    fn a_dead_scanner_fails_later_packages_and_keeps_its_error() {
        let (mut core, events) = scanning("engine_gone");
        find(&mut core, "early");
        core.scanner_gone("the scanner broke".into());
        core.finish_if_done();
        assert!(core.scan.is_some(), "finished before discovery ended");
        find(&mut core, "late");
        core.scan.as_mut().unwrap().discovering = false;
        core.finish_if_done();
        let (verdicts, errors, finished) = seen(&events);
        let failed = Verdict::Failed("the scanner broke".into());
        assert_eq!(
            verdicts,
            [("early".into(), failed.clone()), ("late".into(), failed)]
        );
        assert_eq!(errors, ["the scanner broke"]);
        assert!(finished);
        let (mut core, events) = scanning("engine_gone_empty");
        core.scanner_gone("the scanner broke".into());
        core.scan.as_mut().unwrap().discovering = false;
        core.finish_if_done();
        assert_eq!(seen(&events).1, ["the scanner broke"]);
    }

    /// Puts a package of this name to Stage 2, with what Stage 1 said about it and how many bundled files it left out.
    fn put_to_stage_2(core: &mut Core, name: &str, flagged: bool, unscanned: u64) -> u64 {
        find(core, name);
        let mut job = core.scan.as_mut().unwrap().queue.pop_front().unwrap();
        (job.flagged, job.unscanned) = (flagged, unscanned);
        let id = job.result.id;
        core.waiting.insert(id, job);
        id
    }

    #[test]
    fn both_stages_together_decide() {
        let (mut core, events) = scanning("engine_both");
        for (stage1, stage2, unscanned) in [
            (true, true, 0),
            (true, false, 0),
            (false, true, 0),
            (false, false, 0),
            (true, true, 3),
            (true, false, 3),
            (false, true, 3),
            (false, false, 3),
        ] {
            let id = put_to_stage_2(&mut core, "asked", stage1, unscanned);
            core.bridge_event(BridgeEvent::Answer {
                id,
                prob: 0.1,
                flagged: stage2,
                threshold: 0.5,
                is_part: false,
            });
        }
        let verdicts: Vec<Verdict> = seen(&events).0.into_iter().map(|v| v.1).collect();
        assert_eq!(
            verdicts[..4],
            [
                Verdict::Malicious,
                Verdict::FlaggedByStage1,
                Verdict::FlaggedByStage2,
                Verdict::Harmless
            ]
        );
        assert_eq!(verdicts[4..7], verdicts[..3]);
        assert!(matches!(&verdicts[7], Verdict::Failed(why) if why.contains("3 files")));
    }

    #[test]
    fn a_package_stage_2_did_not_check_is_never_harmless() {
        let (mut core, events) = scanning("engine_unchecked");
        for flagged in [true, false] {
            let id = put_to_stage_2(&mut core, "asked", flagged, 0);
            let message = "it broke".to_string();
            core.bridge_event(BridgeEvent::Error { id, message });
        }
        for flagged in [true, false] {
            put_to_stage_2(&mut core, "waits", flagged, 0);
        }
        core.bridge_event(BridgeEvent::Exited("it ended".into()));
        let verdicts: Vec<Verdict> = seen(&events).0.into_iter().map(|v| v.1).collect();
        assert_eq!(
            verdicts,
            [
                Verdict::FlaggedStage2DidNotRun("it broke".into()),
                Verdict::NotFlagged(Some("it broke".into())),
                Verdict::FlaggedStage2DidNotRun("it ended".into()),
                Verdict::NotFlagged(Some("it ended".into())),
            ]
        );
        assert!(
            verdicts
                .iter()
                .all(|v| v.severity() > Verdict::Harmless.severity())
        );
    }

    #[test]
    fn a_light_scan_asks_for_all_code_only_when_stage_2_reads_it() {
        let (core, _events) = scanning("engine_all_code");
        let mut request = ScanRequest {
            targets: Vec::new(),
            options: ScanOptions::default(),
            references: ReferenceSet::default(),
            stage2: true,
        };
        request.options.set_mode(Mode::Light);
        request.options.malware_model = Some("m.model".into());
        request.options.harmless_model = Some("h.model".into());
        let asks = |request: &ScanRequest| {
            let args = core.arguments(request).unwrap();
            args.iter().any(|arg| arg == "--all-code")
        };
        assert!(asks(&request));
        request.stage2 = false;
        assert!(!asks(&request));
    }

    #[test]
    fn a_report_without_code_is_never_put_to_stage_2() {
        let (mut core, events) = scanning("engine_no_code");
        core.stage2_problem = "it would have been asked".into();
        let no_code = "Stage 2 has no code of this package to read";
        for mode in ["known", "new", "light"] {
            for (chunks, reason) in [
                ("", no_code),
                (r#"{"file":"a.js","text":" \n"}"#, no_code),
                (
                    r#"{"file":"a.js","text":"x()"}"#,
                    "it would have been asked",
                ),
            ] {
                for (flagged, verdict) in [
                    (true, Verdict::FlaggedStage2DidNotRun(reason.into())),
                    (false, Verdict::NotFlagged(Some(reason.into()))),
                ] {
                    find(&mut core, "asked");
                    send(&mut core);
                    let text =
                        format!(r#"{{"mode":"{mode}","flagged":{flagged},"chunks":[{chunks}]}}"#);
                    core.scanner_event(ScannerEvent::Report {
                        path: "asked".into(),
                        report: RawValue::from_string(text).unwrap(),
                    });
                    assert_eq!(seen(&events).0, [("asked".into(), verdict)]);
                    assert!(core.waiting.is_empty());
                }
            }
        }
    }

    #[test]
    fn unjudged_bundled_files_keep_a_package_from_being_safe() {
        let (mut core, events) = scanning("engine_unscanned");
        for (name, flagged) in [("clean", false), ("bad", true), ("whole", false)] {
            find(&mut core, name);
            send(&mut core);
            if name != "whole" {
                core.scanner_event(ScannerEvent::Unscanned {
                    path: name.into(),
                    files: 3,
                });
            }
            core.scanner_event(report(name, flagged));
        }
        let verdicts = seen(&events).0;
        assert_eq!(
            verdicts[0].1,
            Verdict::Failed(
                "Its own code was not flagged, but 3 files of packages bundled inside it were not judged"
                    .into()
            )
        );
        assert!(matches!(verdicts[1].1, Verdict::FlaggedStage2DidNotRun(_)));
        assert!(matches!(verdicts[2].1, Verdict::NotFlagged(Some(_))));
    }

    #[test]
    fn a_line_for_no_package_fails_the_oldest_waiting_one() {
        let (mut core, events) = scanning("engine_unreadable");
        for name in ["first", "second"] {
            find(&mut core, name);
            let job = core.scan.as_mut().unwrap().queue.pop_front().unwrap();
            core.waiting.insert(job.result.id, job);
        }
        core.scan.as_mut().unwrap().discovering = false;
        core.scanner_gone("the scanner broke".into());
        core.finish_if_done();
        assert!(core.scan.is_some(), "finished while Stage 2 owed answers");
        core.bridge_event(BridgeEvent::Unreadable("garbled".into()));
        core.bridge_event(BridgeEvent::Unreadable("again".into()));
        core.bridge_event(BridgeEvent::Unreadable("nobody waits".into()));
        core.finish_if_done();
        let (verdicts, _, finished) = seen(&events);
        let names: Vec<&str> = verdicts.iter().map(|v| v.0.as_str()).collect();
        assert_eq!(names, ["first", "second"]);
        assert_eq!(verdicts[0].1, Verdict::NotFlagged(Some("garbled".into())));
        assert!(finished);
    }

    #[test]
    fn stage_two_holds_stage_one_back_only_at_its_own_limit() {
        assert!(has_room(0, 0, 0) && has_room(7, 0, 0) && has_room(0, 63, 0));
        assert!(has_room(7, 56, MAX_AWAITING_BYTES - 1));
        assert!(!has_room(8, 0, 0) && !has_room(0, 64, 0) && !has_room(7, 57, 0));
        assert!(!has_room(0, 1, MAX_AWAITING_BYTES));
    }
}
