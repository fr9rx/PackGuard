use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::mpsc::{self, Receiver},
    thread,
    time::Instant,
};

use futures::{StreamExt as _, channel::mpsc::unbounded};
use gpui::{
    AppContext as _, Context, Entity, FocusHandle, Focusable as _, KeyDownEvent, PathPromptOptions,
    Pixels, Point, ScrollHandle, Subscription, Task, UniformListScrollHandle, Window, point, px,
};
use packguard_core::{
    engine::{Engine, EngineConfig, EngineEvent, ScanRequest, Target},
    history::{self, ScanMeta, ScanRecord},
    options::{CalibrateOptions, Command, Kind, LightView, Mode, OPTIONS, Value},
    packages::parse_npm_spec,
    references::{self, Offer, ReferenceSet, Resolved},
    report::{PackageResult, Verdict},
    settings::{self, Settings},
    stage2::{Setup, SetupEvent, Stage2Paths},
    tools::{self, ToolEvent, Training},
};

use crate::{
    bench::Bench,
    field::{Field, FieldEvent},
    flow::{Area, Fate, Flow},
    intro::Intro,
    motion::Spring,
    rules::Rules,
};

pub const PANEL_WIDTH: f32 = 316.0;
pub const EDGE: f32 = 14.0;
pub const BAR_HEIGHT: f32 = 52.0;
const MOST_CODE: usize = 64 << 20;
const SPARE_BYTES: u64 = 400_000_000;
pub const NEAR_FLAG: &str = "-a";
pub const STAGE2: &str = "stage2";
pub const MOTION: &str = "motion";
pub const FILTER: &str = "filter";
pub const TOOL: &str = "tool";
pub const STRENGTH: &str = "strength of the rule";
pub const RULES_PAGE: usize = 2;
pub const MODEL_PAGE: usize = 3;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum View {
    Gates,
    List,
    Advanced,
    Setup,
    History,
}

pub const VIEWS: [(View, &str); 5] = [
    (View::Gates, "Gates"),
    (View::List, "List"),
    (View::Advanced, "Advanced"),
    (View::Setup, "Setup"),
    (View::History, "History"),
];

pub const FILTERS: [&str; 6] = ["All", "Malicious", "Unsure", "Cleared", "Safe", "Failed"];

/// What the window starts with: where data is, the engine's setup if a scanner was found, and what tests need.
pub struct Launch {
    pub data_dir: PathBuf,
    pub config: Option<EngineConfig>,
    pub intro: bool,
    pub calm: bool,
    pub bench: Option<Bench>,
    pub targets: Vec<PathBuf>,
}

/// One package of the scan that is shown. A point that still waits after a scan was stopped has a result, too.
pub struct Row {
    pub id: u64,
    pub name: String,
    pub version: String,
    pub claims: Option<String>,
    pub path: PathBuf,
    pub score: Option<f64>,
    pub fate: Fate,
    pub result: Option<Box<PackageResult>>,
}

/// How many packages came to, stopped at and passed each gate. Only real results are counted.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub found: usize,
    pub judged: usize,
    pub flagged: usize,
    pub malicious: usize,
    pub cleared: usize,
    pub unchecked: usize,
    pub safe: usize,
    pub failed: usize,
}

/// The box with the reasons for a verdict: its package, where it grows from, how far it is open and the shown chunk.
pub struct Detail {
    pub row: usize,
    pub origin: Point<Pixels>,
    pub grown: Spring,
    pub is_open: bool,
    pub chunk: usize,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Phase {
    Idle,
    Running(u64),
    Finished,
    Cancelled,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Stage2State {
    Missing(String),
    Installing { fraction: f32, message: String },
    Failed(String),
    Installed { note: String },
}

/// A calibrate, model or clean run: its number, its last lines, its result, and the handle that ends it.
#[derive(Default)]
pub struct Tool {
    pub run: u64,
    pub progress: Vec<String>,
    pub result: Option<Result<String, String>>,
    pub summary: String,
    pub task: Option<tools::Task>,
}

/// The whole window.
pub struct PackGuard {
    pub(crate) data_dir: PathBuf,
    pub(crate) config: Option<EngineConfig>,
    pub(crate) engine: Option<Engine>,
    pub(crate) settings: Settings,
    pub(crate) view: View,
    pub(crate) rows: Vec<Row>,
    numbers: HashMap<u64, usize>,
    pub(crate) counts: Counts,
    pub(crate) phase: Phase,
    pub(crate) loading: Option<(f32, String)>,
    pub(crate) loaded: Option<(u64, u64)>,
    pub(crate) downloading: Option<(String, u64, u64)>,
    pub(crate) targets: Vec<PathBuf>,
    pub(crate) flow: Flow,
    pub(crate) picked: Option<usize>,
    pub(crate) detail: Option<Detail>,
    pub(crate) notice: Option<(String, bool)>,
    pub(crate) warnings: Vec<String>,
    pub(crate) stage2: Stage2State,
    setup: Option<Setup>,
    setup_run: u64,
    pub(crate) runs: u64,
    pub(crate) rules: Rules,
    meta: Option<ScanMeta>,
    is_order_old: bool,
    pub(crate) offer: Offer,
    pub(crate) has_benign: bool,
    reference_problem: Option<String>,
    model_problem: Option<String>,
    pub(crate) trained: Option<(Vec<PathBuf>, Training)>,
    pub(crate) light_password: Entity<Field>,
    pub(crate) light_fields: HashMap<&'static str, Entity<Field>>,
    pub(crate) building: Tool,
    pub(crate) npm: Entity<Field>,
    pub(crate) search: Entity<Field>,
    pub(crate) password: Entity<Field>,
    pub(crate) fields: HashMap<&'static str, Entity<Field>>,
    pub(crate) tool_fields: HashMap<&'static str, Entity<Field>>,
    pub(crate) filter: usize,
    pub(crate) order: Vec<usize>,
    pub(crate) page: usize,
    pub(crate) calibrate: CalibrateOptions,
    pub(crate) calibration: Tool,
    pub(crate) cleaning: Tool,
    pub(crate) past: Vec<ScanRecord>,
    pub(crate) shown_past: Option<String>,
    pub(crate) knobs: HashMap<&'static str, Spring>,
    pub(crate) focus: FocusHandle,
    pub(crate) list_scroll: UniformListScrollHandle,
    pub(crate) code_scroll: UniformListScrollHandle,
    pub(crate) page_scroll: ScrollHandle,
    pub(crate) intro: Option<Intro>,
    pub(crate) calm: bool,
    windows_calm: bool,
    pub(crate) bench: Option<Bench>,
    code_bytes: usize,
    pub(crate) last_frame: Option<Instant>,
    animating: bool,
    is_set_up: bool,
    subscriptions: Vec<Subscription>,
    listeners: Vec<Task<()>>,
}

/// Returns the fate that a verdict gives a package's point.
pub fn fate_of(verdict: &Verdict) -> Fate {
    match verdict {
        Verdict::Safe => Fate::Safe,
        Verdict::ClearedByStage2 => Fate::Cleared,
        Verdict::Malicious => Fate::Malicious,
        Verdict::FlaggedStage2DidNotRun(_) => Fate::Unchecked,
        Verdict::Failed(_) => Fate::Failed,
    }
}

/// Returns a number as a field shows it, without needless zeros.
pub fn number_text(value: Option<f64>) -> String {
    value.map_or_else(String::new, |value| format!("{value}"))
}

impl PackGuard {
    /// Makes the window's state and starts the engine, but loads nothing yet. Until the user has changed a setting,
    /// the reference set is the one that fits the free memory.
    pub fn new(launch: Launch, cx: &mut Context<Self>) -> Self {
        let mut settings = settings::load(&launch.data_dir);
        let calm = settings.reduced_motion.unwrap_or(launch.calm);
        let folders = references::folders(&launch.data_dir);
        let folders = launch
            .config
            .as_ref()
            .map_or(folders, |config| config.reference_folders.clone());
        let stage2 = Self::look_for_stage2(&launch.data_dir);
        let has_stage2 = settings.stage2 && matches!(stage2, Stage2State::Installed { .. });
        let offer = references::offer(&folders, has_stage2);
        if !settings::are_stored(&launch.data_dir)
            && let Some(suggested) = &offer.suggested
        {
            settings.references = suggested.clone();
        }
        let npm = cx.new(|cx| Field::new("npm name, such as left-pad@1.3.0", 1, cx));
        let search = cx.new(|cx| Field::new("Search by name", 1, cx));
        let password = cx.new(|cx| Field::new("infected", 1, cx));
        let light_password = cx.new(|cx| Field::new("infected", 1, cx));
        let mut flow = Flow::default();
        flow.clear();
        let mut app = Self {
            engine: None,
            stage2,
            offer,
            has_benign: false,
            reference_problem: None,
            model_problem: None,
            trained: None,
            light_password,
            light_fields: HashMap::new(),
            building: Tool::default(),
            settings,
            view: View::Gates,
            rows: Vec::new(),
            numbers: HashMap::new(),
            counts: Counts::default(),
            phase: Phase::Idle,
            loading: None,
            loaded: None,
            downloading: None,
            targets: launch.targets,
            flow,
            picked: None,
            detail: None,
            notice: None,
            warnings: Vec::new(),
            setup: None,
            setup_run: 0,
            runs: 0,
            rules: Rules::new(cx),
            meta: None,
            is_order_old: false,
            npm,
            search,
            password,
            fields: HashMap::new(),
            tool_fields: HashMap::new(),
            filter: 0,
            order: Vec::new(),
            page: 0,
            calibrate: CalibrateOptions::default(),
            calibration: Tool::default(),
            cleaning: Tool::default(),
            past: Vec::new(),
            shown_past: None,
            knobs: HashMap::new(),
            focus: cx.focus_handle(),
            list_scroll: UniformListScrollHandle::new(),
            code_scroll: UniformListScrollHandle::new(),
            page_scroll: ScrollHandle::new(),
            intro: launch.intro.then(|| Intro::new(calm)),
            calm,
            windows_calm: launch.calm,
            bench: launch.bench,
            code_bytes: 0,
            last_frame: None,
            animating: false,
            is_set_up: false,
            subscriptions: Vec::new(),
            listeners: Vec::new(),
            data_dir: launch.data_dir,
            config: launch.config,
        };
        if let Some(config) = app.config.clone() {
            let (engine, events) = Engine::start(config);
            app.engine = Some(engine);
            app.listen(events, Self::on_engine, cx);
        }
        app.look_at_references();
        app.make_fields(cx);
        app.rest_knobs();
        app
    }

    /// Says whether Stage 2 is installed in the data folder.
    fn look_for_stage2(data_dir: &Path) -> Stage2State {
        match Stage2Paths::new(data_dir).ready() {
            Ok(()) => Stage2State::Installed {
                note: "Installed".into(),
            },
            Err(message) => Stage2State::Missing(message),
        }
    }

    /// Passes what comes in on a channel of another thread on to `handle`, without polling: a thread waits for it
    /// and wakes the window, which takes everything that is there at once.
    pub(crate) fn listen<T: Send + 'static>(
        &mut self,
        events: Receiver<T>,
        handle: impl Fn(&mut Self, T, &mut Context<Self>) + 'static,
        cx: &mut Context<Self>,
    ) {
        let (sender, mut receiver) = unbounded();
        thread::spawn(move || {
            for event in events {
                if sender.unbounded_send(event).is_err() {
                    break;
                }
            }
        });
        self.listeners.retain(|task| !task.is_ready());
        self.listeners.push(cx.spawn(async move |this, cx| {
            while let Some(first) = receiver.next().await {
                let mut batch = vec![first];
                while let Ok(next) = receiver.try_recv() {
                    batch.push(next);
                }
                let updated = this.update(cx, |this, cx| {
                    for event in batch {
                        handle(this, event, cx);
                    }
                    cx.notify();
                });
                if updated.is_err() {
                    break;
                }
            }
        }));
    }

    /// Makes a field for every option that is a number, and connects all fields.
    fn make_fields(&mut self, cx: &mut Context<Self>) {
        for info in OPTIONS.iter().filter(|info| info.handled.is_none()) {
            let Kind::Number { optional, .. } = info.kind else {
                continue;
            };
            let hint = if optional { "automatic" } else { "" };
            let field = cx.new(|cx| Field::new(hint, 1, cx));
            let flag = info.flag;
            let command = info.command;
            let changed = cx.subscribe(&field, move |this, field, event: &FieldEvent, cx| {
                if *event == FieldEvent::Changed {
                    let text = field.read(cx).text().trim().to_owned();
                    this.number_typed(command, flag, &text, cx);
                }
            });
            self.subscriptions.push(changed);
            match command {
                Command::Calibrate => self.tool_fields.insert(flag, field),
                Command::Light => self.light_fields.insert(flag, field),
                _ => self.fields.insert(flag, field),
            };
        }
        if let Some(text) = self.settings.light.zip_password.clone() {
            self.light_password
                .update(cx, |field, cx| field.set_text(text, cx));
        }
        let typed = cx.subscribe(&self.light_password, |this, field, _: &FieldEvent, cx| {
            let text = field.read(cx).text().to_owned();
            this.settings.light.zip_password = (!text.is_empty()).then_some(text);
            this.save();
        });
        self.subscriptions.push(typed);
        let submitted = cx.subscribe(&self.npm, |this, _, event: &FieldEvent, cx| {
            if *event == FieldEvent::Submitted {
                this.start_scan(cx);
            }
            cx.notify();
        });
        let searched = cx.subscribe(&self.search, |this, _, _: &FieldEvent, cx| {
            this.sort(cx);
            cx.notify();
        });
        if let ReferenceSet::Custom {
            password: Some(text),
            ..
        } = &self.settings.references
        {
            let text = text.clone();
            self.password
                .update(cx, |field, cx| field.set_text(text, cx));
        }
        let password = cx.subscribe(&self.password, |this, field, _: &FieldEvent, cx| {
            let text = field.read(cx).text().to_owned();
            if let ReferenceSet::Custom { password, .. } = &mut this.settings.references {
                *password = (!text.is_empty()).then_some(text);
                this.save();
            }
        });
        self.subscriptions.extend([submitted, searched, password]);
        self.show_numbers(cx);
    }

    /// Writes the options' numbers into their fields.
    pub(crate) fn show_numbers(&mut self, cx: &mut Context<Self>) {
        for (flag, field) in &self.fields {
            let Some(Value::Number(value)) = self.settings.options.value(flag) else {
                continue;
            };
            let text = number_text(value);
            field.update(cx, |field, cx| {
                if field.text() != text {
                    field.set_text(text, cx);
                }
            });
        }
        for (flag, field) in &self.light_fields {
            let text = number_text(self.settings.light.number(flag));
            field.update(cx, |field, cx| {
                if field.text() != text {
                    field.set_text(text, cx);
                }
            });
        }
        for (flag, field) in &self.tool_fields {
            let text = number_text(self.calibrate_number(flag));
            field.update(cx, |field, cx| {
                if field.text() != text {
                    field.set_text(text, cx);
                }
            });
        }
    }

    /// Returns a number of the calibrate page.
    fn calibrate_number(&self, flag: &str) -> Option<f64> {
        match flag {
            "--sample" => Some(self.calibrate.sample.into()),
            "--seed" => Some(self.calibrate.seed as f64),
            "--recall-tolerance" => Some(self.calibrate.recall_tolerance),
            "--alarm-tolerance" => Some(self.calibrate.alarm_tolerance),
            _ => self.calibrate.threads.map(f64::from),
        }
    }

    /// Returns why the text of a number field cannot be used, or nothing when it can.
    pub(crate) fn number_problem(&self, info_kind: Kind, text: &str) -> Option<String> {
        let Kind::Number {
            min,
            max,
            whole,
            optional,
        } = info_kind
        else {
            return None;
        };
        let text = text.trim();
        if text.is_empty() {
            return (!optional).then(|| "Needs a number.".into());
        }
        match text.parse::<f64>() {
            Ok(value) if whole && value.fract() != 0.0 => Some("Needs a whole number.".into()),
            Ok(value) if value >= min && value <= max => None,
            _ => Some(format!("Needs a number from {min} to {max}.")),
        }
    }

    /// Takes a number that was typed, if it can be used.
    fn number_typed(
        &mut self,
        command: Command,
        flag: &'static str,
        text: &str,
        cx: &mut Context<Self>,
    ) {
        let found = OPTIONS
            .iter()
            .find(|info| info.command == command && info.flag == flag);
        let Some(info) = found else { return };
        cx.notify();
        if self.number_problem(info.kind, text).is_some() {
            return;
        }
        let value = text.parse::<f64>().ok();
        if command == Command::Scan {
            if flag == NEAR_FLAG && value.is_none() {
                return;
            }
            if self.settings.options.value(flag) != Some(Value::Number(value)) {
                self.settings.options.set(flag, Value::Number(value));
                self.save();
            }
            return;
        }
        if command == Command::Light {
            if self.settings.light.number(flag) != value {
                self.settings.light.set_number(flag, value);
                self.save();
            }
            return;
        }
        let number = value.unwrap_or(0.0);
        match flag {
            "--sample" => self.calibrate.sample = number as u32,
            "--seed" => self.calibrate.seed = number as u64,
            "--recall-tolerance" => self.calibrate.recall_tolerance = number,
            "--alarm-tolerance" => self.calibrate.alarm_tolerance = number,
            _ => self.calibrate.threads = value.map(|value| value as u32),
        }
    }

    /// Remembers the settings, and says so when that fails.
    fn save(&mut self) {
        if let Err(message) = settings::save(&self.data_dir, &self.settings) {
            self.notice = Some((message, true));
        }
    }

    /// Sets an option of the scan, a switch or a segment, and shows the numbers that moved with it.
    pub(crate) fn set_option(&mut self, flag: &str, value: Value, cx: &mut Context<Self>) {
        self.settings.options.set(flag, value);
        self.look_at_references();
        self.save();
        self.show_numbers(cx);
        cx.notify();
    }

    /// Returns whether scans use the light mode, which reads a model file and no references.
    pub(crate) fn is_light(&self) -> bool {
        self.settings.options.mode == Mode::Light
    }

    /// Turns the switch of an option around. An optional number starts at a sensible value.
    pub(crate) fn press_switch(&mut self, flag: &'static str, cx: &mut Context<Self>) {
        match self.settings.options.value(flag) {
            Some(Value::Switch(on)) => self.set_option(flag, Value::Switch(!on), cx),
            Some(Value::Number(value)) => {
                let start = self.settings.options.starting_number(flag);
                let next = if value.is_some() { None } else { Some(start) };
                self.set_option(flag, Value::Number(next), cx);
            }
            _ => {}
        }
    }

    /// Turns Stage 2 on or off.
    pub(crate) fn press_stage2(&mut self, cx: &mut Context<Self>) {
        self.settings.stage2 = !self.settings.stage2;
        self.save();
        cx.notify();
    }

    /// Turns reduced motion on or off, whatever Windows says.
    pub(crate) fn press_motion(&mut self, cx: &mut Context<Self>) {
        self.calm = !self.calm;
        self.settings.reduced_motion = (self.calm != self.windows_calm).then_some(self.calm);
        self.save();
        cx.notify();
    }

    /// Looks once whether the chosen references are there and include harmless packages, and whether the chosen model
    /// file is there, so that drawing a frame need not look at the disk.
    fn look_at_references(&mut self) {
        let [malware, harmless] = self.light_files();
        let text = match (&malware, &harmless) {
            (None, None) => Some(
                "Choose a malware file and a harmless file first, or build both on Advanced, under Light model."
                    .into(),
            ),
            (None, Some(_)) => Some("Choose the malware file too: a light scan reads one of each.".into()),
            (Some(_), None) => Some("Choose the harmless file too: a light scan reads one of each.".into()),
            (Some(malware), Some(harmless)) => [malware, harmless]
                .into_iter()
                .find(|file| !file.is_file())
                .map(|file| format!("{} is not there.", file.display())),
        };
        self.model_problem = text;
        let folders = self.reference_folders();
        match self.settings.references.resolve(&folders) {
            Ok(resolved) => {
                self.has_benign = !resolved.benign.is_empty();
                self.reference_problem = None;
            }
            Err(message) => {
                self.has_benign = false;
                self.reference_problem = Some(message);
            }
        }
    }

    /// Returns the malware file and the harmless file that scans in light mode read.
    pub(crate) fn light_files(&self) -> [Option<PathBuf>; 2] {
        let scanner = self
            .config
            .as_ref()
            .map(|config| config.scanner_exe.as_path());
        self.settings.options.light_files(scanner)
    }

    /// Returns the folders in which the offered sets are looked for.
    pub(crate) fn reference_folders(&self) -> Vec<PathBuf> {
        match &self.config {
            Some(config) => config.reference_folders.clone(),
            None => references::folders(&self.data_dir),
        }
    }

    /// Returns why a scan cannot start, or nothing when it can.
    pub(crate) fn cannot_scan(&self, cx: &gpui::App) -> Option<String> {
        if self.engine.is_none() {
            return Some("packguard.exe was not found next to this program.".into());
        }
        let problem = if self.is_light() {
            &self.model_problem
        } else {
            &self.reference_problem
        };
        if problem.is_some() {
            return problem.clone();
        }
        for info in OPTIONS.iter().filter(|info| info.command == Command::Scan) {
            let is_used = self.settings.options.unavailable(info.flag, true).is_none()
                && !(info.flag == NEAR_FLAG && self.settings.options.ast_threshold.is_none());
            if let Some(field) = self.fields.get(info.flag)
                && is_used
                && let Some(problem) = self.number_problem(info.kind, field.read(cx).text())
            {
                return Some(format!("{}: {problem}", info.name));
            }
        }
        let name = self.npm.read(cx).text().trim();
        if self.targets.is_empty() && name.is_empty() {
            return Some("Choose a folder or type an npm name first.".into());
        }
        if !name.is_empty()
            && let Err(message) = parse_npm_spec(name)
        {
            return Some(message);
        }
        None
    }

    /// Returns whether a scan is running.
    pub fn is_running(&self) -> bool {
        matches!(self.phase, Phase::Running(_))
    }

    /// Starts a scan of the chosen folders and the npm name, in place of one that is running.
    pub fn start_scan(&mut self, cx: &mut Context<Self>) {
        self.look_at_references();
        if let Some(problem) = self.cannot_scan(cx) {
            self.notice = Some((problem, true));
            cx.notify();
            return;
        }
        let mut targets: Vec<Target> = self.targets.iter().cloned().map(Target::Path).collect();
        if let Ok(spec) = parse_npm_spec(self.npm.read(cx).text().trim()) {
            targets.push(Target::Npm(spec));
        }
        let request = ScanRequest {
            targets,
            options: self.settings.options.clone(),
            references: self.settings.references.clone(),
            stage2: self.settings.stage2,
        };
        let Some(engine) = &self.engine else { return };
        let scan = engine.scan(request);
        self.clear_results();
        self.phase = Phase::Running(scan);
        self.flow.set_running(true);
        if !matches!(self.view, View::Gates | View::List) {
            self.view = View::Gates;
        }
        cx.notify();
    }

    /// Forgets the results that are shown.
    pub(crate) fn clear_results(&mut self) {
        self.rows.clear();
        self.numbers.clear();
        self.order.clear();
        self.counts = Counts::default();
        self.warnings.clear();
        self.meta = None;
        self.notice = None;
        self.downloading = None;
        self.detail = None;
        self.picked = None;
        self.code_bytes = 0;
        self.flow.clear();
    }

    /// Stops the running scan. What has a result keeps it; the references stay loaded.
    pub fn cancel_scan(&mut self, cx: &mut Context<Self>) {
        if let Some(engine) = &self.engine {
            engine.cancel();
        }
        cx.notify();
    }

    /// Takes one event of the engine. Those of an earlier scan are ignored.
    pub fn on_engine(&mut self, event: EngineEvent, cx: &mut Context<Self>) {
        let is_shown = |scan: u64| self.phase == Phase::Running(scan);
        match event {
            EngineEvent::Loading { fraction, step } => {
                self.loaded = None;
                self.loading = Some((fraction, step));
            }
            EngineEvent::Ready {
                malware_packages,
                benign_packages,
                ..
            } => {
                self.loading = None;
                self.loaded = (malware_packages > 0).then_some((malware_packages, benign_packages));
            }
            EngineEvent::Warning(text) => {
                if !self.warnings.contains(&text) {
                    self.warnings.push(text);
                }
            }
            EngineEvent::Stage2Ready => {}
            EngineEvent::Downloading {
                scan,
                name,
                done,
                total,
            } if is_shown(scan) => self.downloading = Some((name, done, total)),
            EngineEvent::Started { scan, meta } if is_shown(scan) => self.meta = Some(meta),
            EngineEvent::PackageFound {
                scan,
                id,
                name,
                version,
                claims,
                path,
            } if is_shown(scan) => {
                self.downloading = None;
                self.numbers.insert(id, self.rows.len());
                self.rows.push(Row {
                    id,
                    name,
                    version,
                    claims,
                    path,
                    score: None,
                    fate: Fate::Queued,
                    result: None,
                });
                self.counts.found += 1;
                self.flow.add();
                self.is_order_old = true;
            }
            EngineEvent::Stage1 {
                scan,
                id,
                flagged,
                score,
            } if is_shown(scan) => {
                self.counts.judged += 1;
                if flagged && let Some(&row) = self.numbers.get(&id) {
                    self.counts.flagged += 1;
                    self.rows[row].score = score;
                    self.rows[row].fate = Fate::Flagged;
                    self.flow.settle(row, Fate::Flagged);
                    self.is_order_old = true;
                }
            }
            EngineEvent::Verdict { scan, result } if is_shown(scan) => self.take_result(result),
            EngineEvent::Finished { scan, record } if is_shown(scan) => {
                self.phase = Phase::Finished;
                self.downloading = None;
                self.flow.set_running(false);
                if !record.id.is_empty() {
                    self.past.insert(0, *record);
                }
                self.sort(cx);
            }
            EngineEvent::Cancelled { scan } if is_shown(scan) => {
                self.phase = Phase::Cancelled;
                self.downloading = None;
                self.settle_stopped();
                self.flow.set_running(false);
                self.sort(cx);
            }
            EngineEvent::Error { scan, message } if scan.is_none_or(is_shown) => {
                self.loading = None;
                self.notice = Some((message, true));
            }
            _ => {}
        }
    }

    /// Takes a package's final verdict. Code is kept up to a limit for all packages together, so that a scan that
    /// flags thousands does not fill the memory.
    fn take_result(&mut self, mut result: Box<PackageResult>) {
        let Some(&row) = self.numbers.get(&result.id) else {
            return;
        };
        let fate = fate_of(&result.verdict);
        let count = match fate {
            Fate::Safe => &mut self.counts.safe,
            Fate::Cleared => &mut self.counts.cleared,
            Fate::Malicious => &mut self.counts.malicious,
            Fate::Failed => &mut self.counts.failed,
            _ => &mut self.counts.unchecked,
        };
        *count += 1;
        let bytes: usize = result.chunks.iter().map(|chunk| chunk.text.len()).sum();
        if self.code_bytes + bytes > MOST_CODE {
            for chunk in &mut result.chunks {
                chunk.text =
                    "This scan flagged so much code that not all of it is kept. Scan this package \
                              alone to see it."
                        .into();
            }
        } else {
            self.code_bytes += bytes;
        }
        self.rows[row].fate = fate;
        self.rows[row].result = Some(result);
        self.flow.settle(row, fate);
        self.is_order_old = true;
    }

    /// Gives every package without a verdict one when a scan was stopped: what Stage 1 flagged stays suspicious, and
    /// about the rest nothing is known. The latter keep their waiting points and are not counted as failed.
    fn settle_stopped(&mut self) {
        for index in 0..self.rows.len() {
            let row = &mut self.rows[index];
            if row.result.is_some() {
                continue;
            }
            let is_flagged = row.fate == Fate::Flagged;
            let verdict = if is_flagged {
                Verdict::FlaggedStage2DidNotRun("The scan was stopped before it answered.".into())
            } else {
                Verdict::Failed("The scan was stopped before its turn.".into())
            };
            let path = row.path.clone();
            let mut result = PackageResult::bare(row.id, &row.name, &row.version, path, verdict);
            result.score = row.score;
            result.claims.clone_from(&row.claims);
            if is_flagged {
                self.take_result(Box::new(result));
            } else {
                row.result = Some(Box::new(result));
            }
        }
    }

    /// Orders the list, worst first, and leaves out what the search and the filter do not want.
    pub(crate) fn sort(&mut self, cx: &gpui::App) {
        let wanted = self.search.read(cx).text().trim().to_lowercase();
        let filter = self.filter;
        let fits = |row: &Row| {
            let fits_filter = match filter {
                1 => row.fate == Fate::Malicious,
                2 => matches!(row.fate, Fate::Unchecked | Fate::Flagged),
                3 => row.fate == Fate::Cleared,
                4 => row.fate == Fate::Safe,
                5 => row.fate == Fate::Failed || (row.fate == Fate::Queued && row.result.is_some()),
                _ => true,
            };
            fits_filter && row.name.to_lowercase().contains(&wanted)
        };
        let severity = |row: &Row| match row.fate {
            Fate::Malicious => 0,
            Fate::Unchecked => 1,
            Fate::Flagged => 2,
            Fate::Failed => 3,
            Fate::Cleared => 4,
            Fate::Safe => 5,
            Fate::Queued => 6,
        };
        let score = |row: &Row| {
            let score = row.result.as_ref().and_then(|result| result.score);
            score.unwrap_or(f64::INFINITY)
        };
        let mut order: Vec<usize> = (0..self.rows.len())
            .filter(|&row| fits(&self.rows[row]))
            .collect();
        order.sort_by(|&a, &b| {
            let (a, b) = (&self.rows[a], &self.rows[b]);
            severity(a)
                .cmp(&severity(b))
                .then(score(a).total_cmp(&score(b)))
                .then_with(|| a.name.cmp(&b.name))
        });
        self.order = order;
        self.is_order_old = false;
    }

    /// Shows another part of the app.
    pub fn show(&mut self, view: View, cx: &mut Context<Self>) {
        self.view = view;
        self.detail = None;
        self.page_scroll.set_offset(Point::default());
        match view {
            View::List => self.sort(cx),
            View::History => {
                self.past = history::list(&self.data_dir);
                self.shown_past = None;
            }
            View::Setup => self.look_again(),
            View::Advanced => self.look_at_rules(cx),
            _ => {}
        }
        cx.notify();
    }

    /// Looks again at which references are there, the free memory and whether Stage 2 is installed.
    pub(crate) fn look_again(&mut self) {
        if !matches!(
            self.stage2,
            Stage2State::Installing { .. } | Stage2State::Failed(_)
        ) {
            self.stage2 = Self::look_for_stage2(&self.data_dir);
        }
        self.offer = references::offer(&self.reference_folders(), self.has_stage2());
        self.look_at_references();
    }

    /// Returns whether a scan would start Stage 2.
    fn has_stage2(&self) -> bool {
        self.settings.stage2 && matches!(self.stage2, Stage2State::Installed { .. })
    }

    /// Opens the box with the reasons for a package's verdict, growing from a place in the window.
    pub fn open_detail(&mut self, row: usize, origin: Point<Pixels>, cx: &mut Context<Self>) {
        if self.rows.get(row).is_none_or(|row| row.result.is_none()) {
            return;
        }
        self.picked = Some(row);
        self.detail = Some(Detail {
            row,
            origin,
            grown: Spring::at(if self.calm { 1.0 } else { 0.08 }),
            is_open: true,
            chunk: 0,
        });
        self.code_scroll = UniformListScrollHandle::new();
        cx.notify();
    }

    /// Lets the box shrink back to where it came from.
    pub fn close_detail(&mut self, cx: &mut Context<Self>) {
        if let Some(detail) = &mut self.detail {
            detail.is_open = false;
        }
        cx.notify();
    }

    /// Asks for folders and takes them as what to scan.
    pub(crate) fn pick_targets(&mut self, several: bool, cx: &mut Context<Self>) {
        let answer = cx.prompt_for_paths(PathPromptOptions {
            files: false,
            directories: true,
            multiple: several,
            prompt: Some("Choose".into()),
        });
        self.take_paths(answer, |this, paths, cx| this.set_targets(paths, cx), cx);
    }

    /// Waits for a folder dialog and hands what was chosen to `take`.
    pub(crate) fn take_paths(
        &mut self,
        answer: futures::channel::oneshot::Receiver<anyhow::Result<Option<Vec<PathBuf>>>>,
        take: impl FnOnce(&mut Self, Vec<PathBuf>, &mut Context<Self>) + 'static,
        cx: &mut Context<Self>,
    ) {
        cx.spawn(async move |this, cx| {
            let Ok(answer) = answer.await else { return };
            this.update(cx, |this, cx| {
                match answer {
                    Ok(Some(paths)) if !paths.is_empty() => take(this, paths, cx),
                    Ok(_) => {}
                    Err(error) => this.notice = Some((format!("{error:#}"), true)),
                }
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    /// Takes folders as what to scan. Files that were dropped are left out, except npm package files.
    pub fn set_targets(&mut self, paths: Vec<PathBuf>, cx: &mut Context<Self>) {
        let is_package = |path: &PathBuf| {
            let name = path.to_string_lossy().to_lowercase();
            path.is_dir() || name.ends_with(".tgz") || name.ends_with(".tar.gz")
        };
        let (good, bad): (Vec<_>, Vec<_>) = paths.into_iter().partition(is_package);
        if !bad.is_empty() {
            let text = "Only folders and .tgz package files can be scanned.";
            self.notice = Some((text.into(), true));
        }
        if !good.is_empty() {
            self.targets = good;
        }
        cx.notify();
    }

    /// Chooses which references are used.
    pub(crate) fn choose_references(&mut self, set: ReferenceSet, cx: &mut Context<Self>) {
        self.settings.references = set;
        self.loaded = None;
        self.look_at_references();
        self.save();
        cx.notify();
    }

    /// Asks for zips or folders of malware or harmless references of the user's own.
    pub(crate) fn pick_references(&mut self, benign: bool, files: bool, cx: &mut Context<Self>) {
        let answer = cx.prompt_for_paths(PathPromptOptions {
            files,
            directories: !files,
            multiple: true,
            prompt: Some("Choose".into()),
        });
        let take = move |this: &mut Self, paths: Vec<PathBuf>, cx: &mut Context<Self>| {
            let (mut malware, mut harmless) = match &this.settings.references {
                ReferenceSet::Custom {
                    malware, benign, ..
                } => (malware.clone(), benign.clone()),
                _ => (Vec::new(), Vec::new()),
            };
            let password = this.password.read(cx).text().to_owned();
            if benign {
                harmless = paths;
            } else {
                malware = paths;
            }
            let set = ReferenceSet::Custom {
                malware,
                benign: harmless,
                password: (!password.is_empty()).then_some(password),
            };
            this.choose_references(set, cx);
        };
        self.take_paths(answer, take, cx);
    }

    /// Loads the references now, so that the first scan need not wait.
    pub(crate) fn load_now(&mut self, cx: &mut Context<Self>) {
        self.load(self.settings.stage2, cx);
    }

    /// Asks the engine to load the references, and Stage 2 if wanted.
    fn load(&mut self, stage2: bool, cx: &mut Context<Self>) {
        let is_idle = !self.is_running() && !self.is_light();
        if let Some(engine) = self.engine.as_ref().filter(|_| is_idle) {
            let options = self.settings.options.clone();
            engine.prepare(options, self.settings.references.clone(), stage2);
            self.loading = Some((0.0, "Starting the scanner".into()));
        }
        cx.notify();
    }

    /// Loads an offered set in the background when the app starts, if it fits the free memory and leaves some for
    /// other programs. Otherwise the first scan loads it.
    fn load_early(&mut self, cx: &mut Context<Self>) {
        let needs = match self.settings.references {
            ReferenceSet::Full => references::FULL_NEEDS_BYTES,
            ReferenceSet::Half => references::HALF_NEEDS_BYTES,
            ReferenceSet::Custom { .. } => return,
        };
        let free = self.offer.free_bytes.unwrap_or(0);
        if self.reference_problem.is_none() && free > needs + SPARE_BYTES {
            let has_room = free > needs + SPARE_BYTES + references::STAGE2_NEEDS_BYTES;
            self.load(self.has_stage2() && has_room, cx);
        }
    }

    /// Ends the scanner and Stage 2, which frees their memory.
    pub(crate) fn unload(&mut self, cx: &mut Context<Self>) {
        if let Some(engine) = &self.engine {
            engine.unload();
        }
        self.loading = None;
        self.loaded = None;
        cx.notify();
    }

    /// Starts or stops the setup of Stage 2.
    pub(crate) fn press_setup(&mut self, cx: &mut Context<Self>) {
        self.runs += 1;
        self.setup_run = self.runs;
        if let Some(setup) = self.setup.take() {
            setup.cancel();
            self.stage2 = Self::look_for_stage2(&self.data_dir);
            cx.notify();
            return;
        }
        if let Some(engine) = &self.engine {
            engine.unload();
            self.loaded = None;
        }
        let (sender, events) = mpsc::channel();
        self.setup = Some(Setup::start(&self.data_dir, sender));
        self.stage2 = Stage2State::Installing {
            fraction: 0.0,
            message: "Looking for Python".into(),
        };
        let run = self.setup_run;
        let take = move |this: &mut Self, event, _: &mut Context<Self>| {
            if this.setup_run == run {
                this.on_setup(event);
            }
        };
        self.listen(events, take, cx);
        cx.notify();
    }

    /// Takes one event of the setup of Stage 2 that is running. Those of an earlier one do not get here.
    fn on_setup(&mut self, event: SetupEvent) {
        match event {
            SetupEvent::Step {
                fraction, message, ..
            } => self.stage2 = Stage2State::Installing { fraction, message },
            SetupEvent::Done { passed, total } => {
                self.setup = None;
                self.stage2 = if passed == total {
                    Stage2State::Installed {
                        note: format!("Self-test passed: {passed} of {total}"),
                    }
                } else {
                    Stage2State::Failed(format!(
                        "The self-test passed only {passed} of {total} checks."
                    ))
                };
            }
            SetupEvent::Failed { message, .. } => {
                self.setup = None;
                self.stage2 = Stage2State::Failed(message);
            }
            SetupEvent::Cancelled => {
                self.setup = None;
                self.stage2 = Self::look_for_stage2(&self.data_dir);
            }
        }
    }

    /// Starts a calibration after asking where its result goes, or stops the running one.
    pub(crate) fn press_calibrate(&mut self, cx: &mut Context<Self>) {
        if self.calibration.task.take().is_some() {
            self.calibration.result = Some(Err("Stopped.".into()));
            cx.notify();
            return;
        }
        let folders = self.reference_folders();
        let resolved = self.settings.references.resolve(&folders);
        let (Some(config), Ok(resolved)) = (self.config.clone(), resolved) else {
            self.notice = Some(("Choose references on the Setup page first.".into(), true));
            cx.notify();
            return;
        };
        let answer = cx.prompt_for_new_path(&self.data_dir, Some("calibration.json"));
        cx.spawn(async move |this, cx| {
            let Ok(Ok(Some(file))) = answer.await else {
                return;
            };
            this.update(cx, |this, cx| {
                let (sender, events) = mpsc::channel();
                let options = this.calibrate.clone();
                this.unload(cx);
                let task =
                    tools::calibrate(&config.scanner_exe, &options, &resolved, &file, sender);
                this.runs += 1;
                let run = this.runs;
                this.calibration = Tool {
                    run,
                    task: Some(task),
                    ..Tool::default()
                };
                let take = move |this: &mut Self, event, _: &mut Context<Self>| {
                    if this.calibration.run == run && this.calibration.task.is_some() {
                        this.on_calibrate(event);
                    }
                };
                this.listen(events, take, cx);
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    /// Takes one event of a calibration.
    fn on_calibrate(&mut self, event: ToolEvent) {
        if let ToolEvent::Calibrated { file, text } = event {
            self.calibration.task = None;
            self.calibration.summary = text;
            self.calibration.result = Some(Ok(file.display().to_string()));
        } else {
            Self::take_tool_event(&mut self.calibration, event);
        }
    }

    /// Returns the packages a model would be counted from: the user's own for a side, or else the reference set, and
    /// the password of their zips.
    pub(crate) fn model_packages(&self) -> Resolved {
        let light = &self.settings.light;
        let folders = self.reference_folders();
        let set = self.settings.references.resolve(&folders).ok();
        let pick = |own: &Vec<PathBuf>, of_set: fn(&Resolved) -> &Vec<PathBuf>| {
            if own.is_empty() {
                set.as_ref().map(of_set).cloned().unwrap_or_default()
            } else {
                own.clone()
            }
        };
        let own_password = light
            .zip_password
            .clone()
            .filter(|_| !light.malware.is_empty() || !light.benign.is_empty());
        Resolved {
            malware: pick(&light.malware, |set| &set.malware),
            benign: pick(&light.benign, |set| &set.benign),
            password: own_password.or_else(|| set.as_ref().and_then(|set| set.password.clone())),
        }
    }

    /// Asks for zips or a folder of the malware or harmless packages a model is counted from.
    pub(crate) fn pick_model_packages(
        &mut self,
        benign: bool,
        files: bool,
        cx: &mut Context<Self>,
    ) {
        let answer = cx.prompt_for_paths(PathPromptOptions {
            files,
            directories: !files,
            multiple: files,
            prompt: Some("Choose".into()),
        });
        let take = move |this: &mut Self, paths: Vec<PathBuf>, cx: &mut Context<Self>| {
            this.set_model_packages(benign, paths, cx);
        };
        self.take_paths(answer, take, cx);
    }

    /// Takes the packages of one side of a model; an empty list stands for the reference set.
    pub fn set_model_packages(
        &mut self,
        benign: bool,
        paths: Vec<PathBuf>,
        cx: &mut Context<Self>,
    ) {
        if benign {
            self.settings.light.benign = paths;
        } else {
            self.settings.light.malware = paths;
        }
        self.save();
        cx.notify();
    }

    /// Changes an option of the model that is a switch or a segment, and remembers it.
    pub(crate) fn set_light(
        &mut self,
        change: impl FnOnce(&mut packguard_core::options::LightOptions),
        cx: &mut Context<Self>,
    ) {
        change(&mut self.settings.light);
        self.save();
        cx.notify();
    }

    /// Returns why a number of the model page cannot be used, or nothing when all of them can.
    fn model_number_problem(&self, cx: &gpui::App) -> Option<String> {
        OPTIONS
            .iter()
            .filter(|info| info.command == Command::Light)
            .find_map(|info| {
                let field = self.light_fields.get(info.flag)?;
                let problem = self
                    .number_problem(info.kind, field.read(cx).text())
                    .or_else(|| self.settings.light.conflict(info.flag).map(str::to_owned))?;
                Some(format!("{}: {problem}", info.name))
            })
    }

    /// Stops the running build, or says why none can start. Returns whether one can start now.
    fn can_build(&mut self, cx: &mut Context<Self>) -> bool {
        cx.notify();
        if self.building.task.take().is_some() {
            self.building.result = Some(Err("Stopped.".into()));
            return false;
        }
        let problem = self.model_number_problem(cx).or_else(|| {
            let text = "packguard.exe was not found next to this program.";
            self.config.is_none().then(|| text.to_owned())
        });
        let is_fine = problem.is_none();
        if let Some(problem) = problem {
            self.notice = Some((problem, true));
        }
        is_fine
    }

    /// Starts training one side or both after asking where the files go, or stops the running build.
    pub(crate) fn press_build(&mut self, training: Training, cx: &mut Context<Self>) {
        if !self.can_build(cx) {
            return;
        }
        let name = match training {
            Training::Malware => "light-malware.model",
            Training::Harmless => "light-harmless.model",
            _ => "light.model",
        };
        let answer = cx.prompt_for_new_path(&self.data_dir, Some(name));
        cx.spawn(async move |this, cx| {
            let Ok(Ok(Some(file))) = answer.await else {
                return;
            };
            this.update(cx, |this, cx| this.build_model(training, &file, cx))
                .ok();
        })
        .detach();
    }

    /// Measures the limits of the two files that scans read, on the packages chosen on the model page.
    pub(crate) fn press_limits(&mut self, cx: &mut Context<Self>) {
        if !self.can_build(cx) {
            return;
        }
        let options = &self.settings.options;
        let (Some(malware), Some(harmless)) = (
            options.malware_model.clone(),
            options.harmless_model.clone(),
        ) else {
            let text = "Choose the malware file and the harmless file first.";
            self.notice = Some((text.into(), true));
            return;
        };
        let training = Training::Limits { malware, harmless };
        self.build_model(training, Path::new(""), cx);
    }

    /// Does one job of `packguard light` with the chosen packages, freeing the references first. `file` is where
    /// it writes, which measuring limits does not use.
    pub fn build_model(&mut self, training: Training, file: &Path, cx: &mut Context<Self>) {
        let Some(config) = self.config.clone() else {
            return;
        };
        if !self.is_running() {
            self.unload(cx);
        }
        let (sender, events) = mpsc::channel();
        let started = tools::build_model(
            &config.scanner_exe,
            &self.settings.light,
            &training,
            &self.model_packages(),
            file,
            sender,
        );
        self.trained = Some((training.written(file), training));
        self.runs += 1;
        let run = self.runs;
        self.building = Tool {
            run,
            ..Tool::default()
        };
        match started {
            Ok(task) => self.building.task = Some(task),
            Err(message) => self.building.result = Some(Err(message)),
        }
        let take = move |this: &mut Self, event, _: &mut Context<Self>| {
            if this.building.run == run && this.building.task.is_some() {
                this.on_build(event);
            }
        };
        self.listen(events, take, cx);
        cx.notify();
    }

    /// Takes one event of building a model.
    pub fn on_build(&mut self, event: ToolEvent) {
        if let ToolEvent::Built { file, text } = event {
            self.building.task = None;
            self.building.summary = text;
            let written = self
                .trained
                .as_ref()
                .map_or_else(|| vec![file], |(files, _)| files.clone());
            let names: Vec<String> = written.iter().map(|f| f.display().to_string()).collect();
            self.building.result = Some(Ok(names.join(" and ")));
            self.look_at_references();
        } else {
            Self::take_tool_event(&mut self.building, event);
        }
    }

    /// Makes the next scans use light mode with what the last build wrote.
    pub fn use_built(&mut self, cx: &mut Context<Self>) {
        let Some((files, training)) = self.trained.clone() else {
            return;
        };
        self.settings.options.set_mode(Mode::Light);
        let text = match (training, files.as_slice()) {
            (Training::Both, [malware, harmless]) => {
                self.set_model(false, Some(malware.clone()), cx);
                self.set_model(true, Some(harmless.clone()), cx);
                "The next scans use light mode with these files."
            }
            (Training::Malware, [file]) => {
                self.set_model(false, Some(file.clone()), cx);
                "Chosen as the malware file. Measure the limits before a scan."
            }
            (Training::Harmless, [file]) => {
                self.set_model(true, Some(file.clone()), cx);
                "Chosen as the harmless file. Measure the limits before a scan."
            }
            _ => {
                self.set_option("--mode", Value::Segment(2), cx);
                "The next scans use light mode with these files."
            }
        };
        self.notice = Some((text.into(), false));
    }

    /// Takes the malware file or the harmless file that light mode reads, or forgets it.
    pub fn set_model(&mut self, harmless: bool, file: Option<PathBuf>, cx: &mut Context<Self>) {
        let options = &mut self.settings.options;
        if harmless {
            options.harmless_model = file;
        } else {
            options.malware_model = file;
        }
        self.look_at_references();
        self.save();
        self.show_numbers(cx);
        cx.notify();
    }

    /// Asks for the malware file or the harmless file that light mode reads.
    pub(crate) fn pick_model(&mut self, harmless: bool, cx: &mut Context<Self>) {
        let answer = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("Use".into()),
        });
        let take = move |this: &mut Self, mut paths: Vec<PathBuf>, cx: &mut Context<Self>| {
            this.set_model(harmless, paths.pop(), cx);
        };
        self.take_paths(answer, take, cx);
    }

    /// Asks for a JavaScript file and shows it with an obfuscator's work taken off.
    pub(crate) fn pick_clean(&mut self, cx: &mut Context<Self>) {
        let answer = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("Clean".into()),
        });
        let take = |this: &mut Self, paths: Vec<PathBuf>, cx: &mut Context<Self>| {
            let Some(config) = this.config.clone() else {
                return;
            };
            let (sender, events) = mpsc::channel();
            this.runs += 1;
            let run = this.runs;
            this.cleaning = Tool {
                run,
                task: Some(tools::clean(&config.scanner_exe, &paths[0], sender)),
                ..Tool::default()
            };
            let take = move |this: &mut Self, event, _: &mut Context<Self>| {
                if this.cleaning.run == run {
                    this.on_clean(event);
                }
            };
            this.listen(events, take, cx);
        };
        self.take_paths(answer, take, cx);
    }

    /// Takes one event of a clean run.
    fn on_clean(&mut self, event: ToolEvent) {
        if let ToolEvent::Cleaned { code, summary } = event {
            self.cleaning.task = None;
            self.cleaning.summary = summary;
            self.cleaning.result = Some(Ok(code));
        } else {
            Self::take_tool_event(&mut self.cleaning, event);
        }
    }

    /// Takes progress, a failure or the end of a tool.
    fn take_tool_event(tool: &mut Tool, event: ToolEvent) {
        match event {
            ToolEvent::Progress(line) => {
                tool.progress.push(line);
                let extra = tool.progress.len().saturating_sub(12);
                tool.progress.drain(..extra);
            }
            ToolEvent::Failed(message) => {
                tool.task = None;
                tool.result = Some(Err(message));
            }
            ToolEvent::Cancelled => tool.task = None,
            _ => {}
        }
    }

    /// Asks for a file and writes the results that are shown to it as JSON, without package code.
    pub(crate) fn export(&mut self, cx: &mut Context<Self>) {
        let answer = cx.prompt_for_new_path(&self.data_dir, Some("packguard-results.json"));
        cx.spawn(async move |this, cx| {
            let Ok(Ok(Some(file))) = answer.await else {
                return;
            };
            this.update(cx, |this, cx| {
                this.notice = Some(match this.export_to(&file) {
                    Ok(()) => (format!("Saved to {}", file.display()), false),
                    Err(message) => (message, true),
                });
                cx.notify();
            })
            .ok();
        })
        .detach();
    }

    /// Writes the results that are shown to a file, with the settings their scan had.
    pub fn export_to(&self, file: &Path) -> Result<(), String> {
        let meta = self.meta.as_ref().ok_or("There is no scan to export.")?;
        let results: Vec<PackageResult> = self
            .rows
            .iter()
            .filter_map(|row| row.result.as_deref().cloned())
            .collect();
        history::export(file, meta, &results)
    }

    /// Removes one past scan, or all of them.
    pub(crate) fn delete_past(&mut self, id: Option<String>, cx: &mut Context<Self>) {
        match id {
            Some(id) => {
                history::delete(&self.data_dir, &id);
            }
            None => history::clear(&self.data_dir),
        }
        self.past = history::list(&self.data_dir);
        self.shown_past = None;
        cx.notify();
    }

    /// Returns where the knob of a switch or a row of segments belongs.
    fn knob_goal(&self, name: &str) -> f32 {
        let from_switch = |on: bool| if on { 1.0 } else { 0.0 };
        match name {
            STAGE2 => from_switch(self.settings.stage2),
            MOTION => from_switch(self.calm),
            FILTER => self.filter as f32,
            TOOL => self.page as f32,
            STRENGTH => self.rules.strength() as f32,
            "calibrate --ast" => from_switch(self.calibrate.ast),
            "calibrate --clean" => self.calibrate.clean as usize as f32,
            "calibrate --fixed-names" => from_switch(self.calibrate.fixed_names),
            "light --view" => self.settings.light.view as usize as f32,
            "light --clean" => self.settings.light.clean as usize as f32,
            "light --fixed-names" => from_switch(
                self.settings.light.fixed_names && self.settings.light.view != LightView::Raw,
            ),
            flag => match self.settings.options.value(flag) {
                Some(Value::Switch(on)) => {
                    let blocked = self.settings.options.unavailable(flag, self.has_benign);
                    let forced = flag == "--script-rule" && !self.is_light();
                    from_switch(on && (blocked.is_none() || forced))
                }
                Some(Value::Number(value)) => from_switch(
                    value.is_some() && self.settings.options.unavailable(flag, true).is_none(),
                ),
                Some(Value::Segment(index)) => index as f32,
                _ => 0.0,
            },
        }
    }

    /// Returns the names of everything that has a knob.
    fn knob_names() -> impl Iterator<Item = &'static str> {
        let has_knob = |info: &&packguard_core::options::OptionInfo| {
            info.command == Command::Scan
                && (info.handled.is_none() || info.flag == "-B")
                && (info.flag == NEAR_FLAG || matches!(info.kind, Kind::Switch | Kind::Segments(_)))
        };
        let flags = OPTIONS.iter().filter(has_knob).map(|info| info.flag);
        flags.chain([
            STAGE2,
            MOTION,
            FILTER,
            TOOL,
            STRENGTH,
            "calibrate --ast",
            "calibrate --clean",
            "calibrate --fixed-names",
            "light --view",
            "light --clean",
            "light --fixed-names",
        ])
    }

    /// Puts every knob where it belongs, without sliding.
    fn rest_knobs(&mut self) {
        for name in Self::knob_names() {
            self.knobs.insert(name, Spring::at(self.knob_goal(name)));
        }
    }

    /// Returns where a knob is now.
    pub(crate) fn knob(&self, name: &str) -> Spring {
        self.knobs.get(name).copied().unwrap_or_default()
    }

    /// Moves everything on by `dt` seconds in a window of this size. Returns whether another frame is needed.
    pub fn tick(&mut self, dt: f32, size: [f32; 2]) -> bool {
        let mut busy = self.intro.is_some();
        if let Some(intro) = &mut self.intro
            && intro.tick(dt)
        {
            self.intro = None;
        }
        for name in Self::knob_names() {
            let goal = self.knob_goal(name);
            let calm = self.calm;
            busy |= self.knobs.entry(name).or_default().tick(goal, dt, calm);
        }
        if let Some(detail) = &mut self.detail {
            let goal = if detail.is_open { 1.0 } else { 0.0 };
            busy |= detail.grown.tick(goal, dt, self.calm);
            if !detail.is_open && detail.grown.value < 0.06 {
                self.detail = None;
                busy = true;
            }
        }
        self.flow.resize(Area::new(
            PANEL_WIDTH + 2.0 * EDGE,
            BAR_HEIGHT + 96.0,
            size[0] - EDGE,
            size[1] - 40.0,
        ));
        let moves = self.flow.tick(dt, self.calm);
        busy | (moves && self.view == View::Gates)
    }

    /// Lets time pass until now and asks for the next frame while anything moves. After a rest, the first frame
    /// counts as one ordinary frame.
    pub(crate) fn advance(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let size = window.viewport_size();
        let size = [f32::from(size.width), f32::from(size.height)];
        let now = Instant::now();
        let dt = match self.last_frame.replace(now) {
            Some(last) if self.animating => (now - last).as_secs_f32(),
            _ => 1.0 / 60.0,
        };
        let mut busy = false;
        if self.is_order_old && self.view == View::List {
            self.sort(cx);
        }
        if let Some(mut bench) = self.bench.take() {
            if let Some(time) = bench.frame() {
                bench.play(time, self, cx);
                self.bench = Some(bench);
                busy = true;
            } else {
                cx.quit();
            }
        }
        busy |= self.tick(dt, size);
        self.animating = busy;
        if busy {
            window.request_animation_frame();
        }
    }

    /// Gives the keyboard to the window the first time it is drawn, and starts a scan that was asked for on the
    /// command line.
    pub(crate) fn set_up(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        if self.is_set_up {
            return;
        }
        self.is_set_up = true;
        self.focus.focus(window, cx);
        let view = cx.entity().downgrade();
        window.on_window_should_close(cx, move |_, cx| {
            view.update(cx, |this, cx| this.may_close(cx))
                .unwrap_or(true)
        });
        if self.targets.is_empty() {
            self.load_early(cx);
        } else {
            self.start_scan(cx);
        }
    }

    /// Lets the opening screen fade at once. Returns whether it was in front.
    pub fn skip_intro(&mut self) -> bool {
        let intro = self.intro.as_mut().filter(|intro| intro.is_in_front());
        intro.map(Intro::skip).is_some()
    }

    /// Returns whether a text field has the keyboard.
    fn is_typing(&self, window: &Window, cx: &gpui::App) -> bool {
        let fields = self.fields.values().chain(self.tool_fields.values());
        fields
            .chain(self.light_fields.values())
            .chain([
                &self.npm,
                &self.search,
                &self.password,
                &self.light_password,
            ])
            .any(|field| field.focus_handle(cx).is_focused(window))
    }

    /// Handles the keys that work everywhere: Tab, Escape, F5, Ctrl with a number or O, Ctrl+S on the page of rules,
    /// and the arrows and Enter in the results.
    pub(crate) fn on_key(
        &mut self,
        event: &KeyDownEvent,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if self.skip_intro() {
            cx.notify();
            return;
        }
        let modifiers = event.keystroke.modifiers;
        let key = event.keystroke.key.as_str();
        match key {
            "tab" if modifiers.shift => window.focus_prev(cx),
            "tab" => window.focus_next(cx),
            "escape" => {
                if self.detail.is_some() {
                    self.close_detail(cx);
                } else if self.notice.take().is_none()
                    && self.shown_past.take().is_none()
                    && self.rules.question.take().is_none()
                {
                    self.focus.focus(window, cx);
                }
            }
            "f5" => self.start_scan(cx),
            "o" if modifiers.control => self.pick_targets(false, cx),
            "s" if modifiers.control && self.shows_rules() => self.save_rules(cx),
            "1" | "2" | "3" | "4" | "5" if modifiers.control => {
                let index = usize::from(key.as_bytes()[0] - b'1');
                self.show(VIEWS[index].0, cx);
                self.focus.focus(window, cx);
            }
            "up" | "down" | "left" | "right" if !self.is_typing(window, cx) => {
                let forward = matches!(key, "down" | "right");
                self.pick_next(forward, cx);
            }
            "enter" | "space" if self.focus.is_focused(window) => {
                if let Some(row) = self.picked {
                    let origin = self.origin_of(row, window);
                    self.open_detail(row, origin, cx);
                }
            }
            _ => return,
        }
        cx.notify();
    }

    /// Moves the mark to the next result: in the list the next row, at the gates the next package that stopped.
    /// While the box is open it shows that package, or the next piece of code when there is only one package.
    fn pick_next(&mut self, forward: bool, cx: &mut Context<Self>) {
        let rows: Vec<usize> = match self.view {
            View::Gates => self.flow.stopped().iter().map(|(row, ..)| *row).collect(),
            View::List => self.order.clone(),
            _ => return,
        };
        if rows.is_empty() {
            return;
        }
        let at = rows.iter().position(|row| Some(*row) == self.picked);
        let next = match (at, forward) {
            (None, _) => 0,
            (Some(at), true) => (at + 1).min(rows.len() - 1),
            (Some(at), false) => at.saturating_sub(1),
        };
        self.picked = Some(rows[next]);
        if self.view == View::List {
            self.list_scroll
                .scroll_to_item(next, gpui::ScrollStrategy::Center);
        }
        if let Some(detail) = &mut self.detail
            && detail.is_open
            && self.rows[rows[next]].result.is_some()
        {
            detail.row = rows[next];
            detail.chunk = 0;
        }
        cx.notify();
    }

    /// Returns where the box of a package grows from: its point, or the middle of the window.
    fn origin_of(&self, row: usize, window: &Window) -> Point<Pixels> {
        let place = self.flow.place_of(row).filter(|_| self.view == View::Gates);
        place.map_or_else(
            || {
                let size = window.viewport_size();
                point(size.width / 2.0, size.height / 2.0)
            },
            |[x, y]| point(px(x), px(y)),
        )
    }
}
