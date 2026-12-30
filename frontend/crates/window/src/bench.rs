use std::{
    fmt::Write as _,
    path::{Path, PathBuf},
    time::Instant,
};

use gpui::{Context, point, px};
use packguard_core::{
    engine::EngineEvent,
    options::Value,
    report::{
        CommandAnswer, CountAnswer, FlaggedChunk, InstallTrace, PackageResult, Stage2Answer,
        Verdict, WordAnswer,
    },
    tools::Training,
};

use crate::{
    app::{PackGuard, Phase, View},
    rules::Rules,
};

pub const SCAN: u64 = u64::MAX;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scene {
    Flow,
    Intro,
}

impl Scene {
    /// Returns the scene with this name.
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "flow" => Some(Self::Flow),
            "intro" => Some(Self::Intro),
            _ => None,
        }
    }
}

/// Plays made-up packages through the gates, or the opening screen, and writes down how long frames took.
pub struct Bench {
    scene: Scene,
    seconds: f32,
    packages: usize,
    report: PathBuf,
    started: Option<Instant>,
    last: Option<Instant>,
    intervals: Vec<f32>,
    gpu: Vec<f32>,
    most_points: usize,
    asked: usize,
    settled: usize,
}

const WAITING: usize = 40;

/// Returns what becomes of made-up package number `index`: one in 50 is flagged by a stage, a third of those by both.
fn verdict_for(index: usize) -> Verdict {
    match index % 150 {
        7 => Verdict::Malicious,
        57 => Verdict::FlaggedByStage1,
        107 => Verdict::FlaggedByStage2,
        _ => Verdict::Harmless,
    }
}

/// Makes the events of a scan in which `packages` made-up packages were found.
pub fn found(packages: usize) -> impl Iterator<Item = EngineEvent> {
    (0..packages).map(|index| EngineEvent::PackageFound {
        scan: SCAN,
        id: index as u64,
        name: format!("package-{index}"),
        version: "1.0.0".into(),
        claims: None,
        path: PathBuf::new(),
    })
}

/// Returns what the two stages said about a made-up package with this verdict, if they were asked.
fn said(verdict: &Verdict) -> (Option<bool>, Option<bool>) {
    match verdict {
        Verdict::Harmless => (Some(false), Some(false)),
        Verdict::NotFlagged(_) => (Some(false), None),
        Verdict::FlaggedByStage1 => (Some(true), Some(false)),
        Verdict::FlaggedByStage2 => (Some(false), Some(true)),
        Verdict::FlaggedStage2DidNotRun(_) => (Some(true), None),
        Verdict::Malicious => (Some(true), Some(true)),
        Verdict::Failed(_) => (None, None),
    }
}

/// Returns the distance to known malware that a made-up package has.
fn score_of(stage1: Option<bool>) -> Option<f64> {
    stage1.map(|flagged| if flagged { 0.31 } else { 0.92 })
}

/// Makes the events with which Stage 1 judges made-up package number `index`, on its way to this verdict.
pub fn asked(index: usize, verdict: &Verdict) -> Vec<EngineEvent> {
    let (scan, id) = (SCAN, index as u64);
    let (stage1, stage2) = said(verdict);
    let mut events = Vec::new();
    if let Some(flagged) = stage1 {
        let score = score_of(stage1);
        events.push(EngineEvent::Stage1 {
            scan,
            id,
            flagged,
            score,
        });
    }
    if stage2.is_some() {
        events.push(EngineEvent::Waiting { scan, id });
    }
    events
}

/// Makes the event with which made-up package number `index` gets this verdict.
pub fn answered(index: usize, verdict: Verdict) -> EngineEvent {
    let id = index as u64;
    let (stage1, stage2) = said(&verdict);
    let mut result = PackageResult::bare(
        id,
        &format!("package-{index}"),
        "1.0.0",
        PathBuf::new(),
        verdict,
    );
    result.score = score_of(stage1);
    result.threshold = Some(0.7);
    result.stage2 = stage2.map(|flagged| Stage2Answer {
        prob: if flagged { 0.97 } else { 0.08 },
        threshold: 0.5,
        flagged,
        is_part: false,
    });
    EngineEvent::Verdict {
        scan: SCAN,
        result: Box::new(result),
    }
}

/// Makes all events with which made-up package number `index` gets this verdict.
pub fn judged(index: usize, verdict: Verdict) -> Vec<EngineEvent> {
    let mut events = asked(index, &verdict);
    events.push(answered(index, verdict));
    events
}

impl PackGuard {
    /// Shows a scan of made-up packages that no engine runs, for tests and measurements.
    pub fn start_made_up(&mut self, packages: usize, cx: &mut Context<Self>) {
        self.clear_results();
        self.phase = Phase::Running(SCAN);
        self.flow.set_running(true);
        self.show(View::Gates, cx);
        for event in found(packages) {
            self.on_engine(event, cx);
        }
    }

    /// Turns reduced motion on or off without remembering it, for tests.
    pub fn set_calm(&mut self, calm: bool, cx: &mut Context<Self>) {
        self.calm = calm;
        cx.notify();
    }

    /// Gives the result of a made-up package a piece of flagged code, for tests.
    pub fn add_code(&mut self, row: usize, chunk: FlaggedChunk) {
        if let Some(result) = self.rows.get_mut(row).and_then(|row| row.result.as_mut()) {
            result.chunks.push(chunk);
        }
    }

    /// Gives the result of a made-up package an answer of the count model, for tests.
    pub fn add_count_answer(&mut self, row: usize, answer: CountAnswer) {
        if let Some(result) = self.rows.get_mut(row).and_then(|row| row.result.as_mut()) {
            result.count_model = Some(answer);
        }
    }

    /// Gives the result of a made-up package answers on its install scripts, for tests.
    pub fn add_script_answers(&mut self, row: usize, model: CommandAnswer, trace: InstallTrace) {
        if let Some(result) = self.rows.get_mut(row).and_then(|row| row.result.as_mut()) {
            result.script_model = Some(model);
            result.install_trace = Some(trace);
        }
    }

    /// Gives the result of a made-up package an answer of the points for telling words, for tests.
    pub fn add_word_answer(&mut self, row: usize, answer: WordAnswer) {
        if let Some(result) = self.rows.get_mut(row).and_then(|row| row.result.as_mut()) {
            result.word_points = Some(answer);
        }
    }

    /// Picks which command's options the Advanced page shows, for tests.
    pub fn show_tool(&mut self, tool: usize, cx: &mut Context<Self>) {
        self.page = tool;
        cx.notify();
    }

    /// Goes back to known mode with no model and no own packages for one, for tests that share a data folder.
    pub fn forget_light_mode(&mut self, cx: &mut Context<Self>) {
        self.settings.light = Default::default();
        self.settings.options.malware_model = None;
        self.settings.options.harmless_model = None;
        self.settings.options.false_alarms = 2.0;
        self.trained = None;
        self.set_option("--mode", Value::Segment(0), cx);
    }

    /// Takes the next build result as that of this job writing to `out_file`, without running it, for tests.
    pub fn made_training(&mut self, training: Training, out_file: &Path) {
        self.trained = Some((training.written(out_file), training));
    }

    /// Scrolls the shown page down by so many pixels, for tests.
    pub fn scroll_page(&mut self, down: f32, cx: &mut Context<Self>) {
        self.page_scroll.set_offset(point(px(0.0), px(-down)));
        cx.notify();
    }

    /// Lets the next frame count as an ordinary one however long ago the last was, for tests that save pictures.
    pub fn forget_time(&mut self) {
        self.last_frame = None;
    }

    /// Returns what the page of rules shows, for tests.
    pub fn rules(&self) -> &Rules {
        &self.rules
    }

    /// Scrolls the page of rules down by so many pixels from where it is, for tests.
    pub fn scroll_rules(&mut self, down: f32, cx: &mut Context<Self>) {
        self.rules.list.scroll_by(px(down));
        cx.notify();
    }

    /// Ends a scan of made-up packages.
    pub fn finish_made_up(&mut self, cx: &mut Context<Self>) {
        self.on_engine(EngineEvent::Cancelled { scan: SCAN }, cx);
        self.phase = Phase::Finished;
    }
}

impl Bench {
    /// Measures a scene for some seconds and writes the numbers to `report`.
    pub fn new(scene: Scene, seconds: f32, packages: usize, report: PathBuf) -> Self {
        Self {
            scene,
            seconds,
            packages,
            report,
            started: None,
            last: None,
            intervals: Vec::new(),
            gpu: Vec::new(),
            most_points: 0,
            asked: 0,
            settled: 0,
        }
    }

    /// Records a frame, but not while the window settles. Returns the time since the start, or nothing when it is
    /// over.
    pub fn frame(&mut self) -> Option<f32> {
        let warm_up = if self.scene == Scene::Intro { 0.0 } else { 1.5 };
        let now = Instant::now();
        let started = *self.started.get_or_insert(now);
        let time = (now - started).as_secs_f32();
        if let Some(last) = self.last.replace(now)
            && time > warm_up
        {
            self.intervals.push((now - last).as_secs_f32() * 1000.0);
            self.gpu.push(packguard_glass::stats().gpu_ms);
        }
        if time < self.seconds + warm_up {
            return Some(time);
        }
        if let Err(error) = std::fs::write(&self.report, self.summary()) {
            eprintln!("could not write {}: {error}", self.report.display());
        }
        None
    }

    /// Lets the results come in evenly, so that the last one arrives a little before the end. Some packages always wait
    /// for Stage 2, as in a real scan.
    pub fn play(&mut self, time: f32, app: &mut PackGuard, cx: &mut Context<PackGuard>) {
        if self.scene != Scene::Flow {
            return;
        }
        if app.rows.is_empty() {
            app.start_made_up(self.packages, cx);
        }
        let share = ((time - 1.5) / (self.seconds * 0.9)).clamp(0.0, 1.0);
        let goal = (self.packages as f32 * share) as usize;
        for index in self.asked..goal {
            for event in asked(index, &verdict_for(index)) {
                app.on_engine(event, cx);
            }
        }
        self.asked = self.asked.max(goal);
        let done = if goal == self.packages {
            goal
        } else {
            goal.saturating_sub(WAITING)
        };
        for index in self.settled..done {
            app.on_engine(answered(index, verdict_for(index)), cx);
        }
        self.settled = self.settled.max(done);
        self.most_points = self.most_points.max(app.flow.points());
        if self.settled == self.packages && app.is_running() {
            app.finish_made_up(cx);
        }
    }

    /// Returns the measured numbers as text.
    fn summary(&self) -> String {
        let stats = packguard_glass::stats();
        let total: f32 = self.intervals.iter().sum();
        let count = self.intervals.len();
        let mut text = format!("scene: {:?}\nframes: {count}\n", self.scene);
        writeln!(text, "average fps: {:.1}", count as f32 * 1000.0 / total).unwrap();
        for (name, values) in [("interval", &self.intervals), ("gpu", &self.gpu)] {
            let mut sorted = values.clone();
            sorted.sort_by(f32::total_cmp);
            let at = |share: f32| {
                let index = (sorted.len().saturating_sub(1) as f32 * share) as usize;
                sorted.get(index).copied().unwrap_or_default()
            };
            writeln!(
                text,
                "{name} ms: median {:.2}, 95% {:.2}, 99% {:.2}, longest {:.2}",
                at(0.5),
                at(0.95),
                at(0.99),
                at(1.0)
            )
            .unwrap();
        }
        let missed = self.intervals.iter().filter(|&&ms| ms > 25.0).count();
        writeln!(text, "frames later than 25 ms: {missed}").unwrap();
        writeln!(text, "blur lowered: {}", stats.lowered_quality).unwrap();
        writeln!(text, "packages judged: {}", self.settled).unwrap();
        writeln!(text, "most points at once: {}", self.most_points).unwrap();
        writeln!(
            text,
            "glass textures: {:.1} MB",
            stats.texture_bytes as f32 / 1048576.0
        )
        .unwrap();
        text
    }
}
