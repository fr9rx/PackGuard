use std::{
    collections::HashMap,
    path::{Path, PathBuf},
    sync::mpsc,
    time::{Duration, SystemTime},
};

use gpui::{
    AppContext as _, Context, Entity, Focusable as _, ListAlignment, ListOffset, ListState,
    PathPromptOptions, Pixels, Point, Subscription, Window, px,
};
use packguard_core::{
    rule_jobs::{self, RuleEvent, RuleJob, Tried},
    rules::{self, Problem, Reading, Rule, RuleBook, RuleText, TextKind},
    tools::Task,
};

use crate::{
    app::{PackGuard, RULES_PAGE, STRENGTH, View},
    controls::some,
    field::{Field, FieldEvent},
    lively::Popup,
};

pub const ROW: f32 = 62.0;
const CHECK_AFTER: Duration = Duration::from_millis(250);

/// One line of the page: its head, a package that rules were tried on, a word on why nothing is there, a group with its
/// size, or a rule.
#[derive(Clone, Debug, PartialEq)]
pub enum Line {
    Head,
    Tried(usize),
    Nothing(&'static str),
    Group(String, usize),
    Rule(usize),
}

/// What the user has to answer first because changes could be lost or a file replaced.
pub enum Question {
    Open(PathBuf),
    Import(PathBuf, Box<Reading>),
    Revert,
    Overwrite,
    Close,
}

/// The fields for the name and the value of a text, and the name that the condition has for it.
pub struct TextFields {
    pub name: Entity<Field>,
    pub value: Entity<Field>,
    known_as: String,
    _typed: [Subscription; 2],
}

/// The rule that is being changed: its number, the fields for what it says, and the menu with the actions.
pub struct OpenRule {
    pub index: usize,
    pub name: Entity<Field>,
    pub group: Entity<Field>,
    pub about: Entity<Field>,
    pub condition: Entity<Field>,
    pub texts: Vec<TextFields>,
    pub search: Entity<Field>,
    pub menu: Option<Popup>,
    _typed: Vec<Subscription>,
}

/// Rules being tried on packages, or what came of it: where the packages are, how many, and what each one gave.
pub struct Trying {
    pub run: u64,
    pub paths: Vec<PathBuf>,
    pub total: usize,
    pub found: Vec<Tried>,
    pub result: Option<Result<(), String>>,
    task: Option<Task>,
}

/// The page of rules: the malware file, its rules with every change, what the scanner says about them, and what is shown.
pub struct Rules {
    pub file: Option<PathBuf>,
    pub book: Option<RuleBook>,
    pub actions: Vec<String>,
    pub problem: Option<String>,
    pub mistake: Option<(usize, Problem)>,
    pub failure: Option<String>,
    pub question: Option<Question>,
    pub search: Entity<Field>,
    pub lines: Vec<Line>,
    pub list: ListState,
    pub open: Option<OpenRule>,
    pub trying: Option<Trying>,
    pub tried_last: Vec<PathBuf>,
    checked: Option<Reading>,
    filled: Option<PathBuf>,
    stamp: Option<(SystemTime, u64)>,
    edits: u64,
    opening: Option<Task>,
    importing: Option<Task>,
    checking: Option<Task>,
    saving: Option<Task>,
    _searched: Subscription,
}

/// Returns when a file was written and its length, to notice that another program changed it.
fn stamp(file: &Path) -> Option<(SystemTime, u64)> {
    let about = std::fs::metadata(file).ok()?;
    Some((about.modified().ok()?, about.len()))
}

/// Returns the end of a path, for people.
pub fn file_name(file: &Path) -> String {
    let name = file.file_name().unwrap_or(file.as_os_str());
    name.to_string_lossy().into_owned()
}

/// Returns which package comes first when rules were tried: flagged ones, then those with a match, then unread ones.
fn weight(tried: &Tried) -> (u8, u32) {
    match &tried.outcome {
        Ok(found) if found.flagged => (0, u32::MAX - found.points),
        Ok(found) if !found.matched.is_empty() => (1, u32::MAX - found.points),
        Err(_) => (2, 0),
        Ok(_) => (3, 0),
    }
}

/// Makes a field of the open rule that tells the page when something is typed into it.
fn rule_field(
    hint: &'static str,
    rows: usize,
    text: &str,
    cx: &mut Context<PackGuard>,
) -> (Entity<Field>, Subscription) {
    let field = cx.new(|cx| Field::new(hint, rows, cx));
    field.update(cx, |field, cx| field.set_text(text, cx));
    let typed = cx.subscribe(&field, |this, _, event: &FieldEvent, cx| {
        if *event == FieldEvent::Changed {
            this.rule_typed(cx);
        }
    });
    (field, typed)
}

impl Rules {
    /// Makes an empty page.
    pub fn new(cx: &mut Context<PackGuard>) -> Self {
        let search = cx.new(|cx| Field::new("Search in the rules", 1, cx));
        let searched = cx.subscribe(&search, |this, _, _: &FieldEvent, cx| {
            this.arrange_rules(cx);
        });
        Self {
            file: None,
            book: None,
            actions: Vec::new(),
            problem: None,
            mistake: None,
            failure: None,
            question: None,
            search,
            lines: vec![Line::Head],
            list: ListState::new(1, ListAlignment::Top, px(300.0)),
            open: None,
            trying: None,
            tried_last: Vec::new(),
            checked: None,
            filled: None,
            stamp: None,
            edits: 0,
            opening: None,
            importing: None,
            checking: None,
            saving: None,
            _searched: searched,
        }
    }

    pub fn is_opening(&self) -> bool {
        self.opening.is_some()
    }

    /// Lets the menu of actions shrink away. Returns whether it was open.
    pub(crate) fn close_actions(&mut self) -> bool {
        let menu = self.open.as_mut().and_then(|open| open.menu.as_mut());
        menu.is_some_and(|menu| std::mem::take(&mut menu.is_open))
    }

    /// Moves the menu of actions on by `dt` seconds. Returns whether it still moves.
    pub(crate) fn tick(&mut self, dt: f32, calm: bool) -> bool {
        let Some(open) = &mut self.open else {
            return false;
        };
        let moves = open.menu.as_mut().is_some_and(|menu| menu.tick(dt, calm));
        let is_gone = open.menu.take_if(|menu| menu.is_gone()).is_some();
        moves || is_gone
    }

    pub fn is_saving(&self) -> bool {
        self.saving.is_some()
    }

    /// Returns whether there are changes that the file does not have.
    pub fn is_changed(&self) -> bool {
        self.book.as_ref().is_some_and(RuleBook::is_changed)
    }

    /// Returns whether the scanner found nothing wrong with the rules as they are now.
    fn is_checked(&self) -> bool {
        match (&self.book, &self.checked) {
            (Some(book), Some(reading)) => !book.is_changed() || reading.source == book.source(),
            _ => false,
        }
    }

    /// Returns whether the changes can be saved: only rules without a mistake can.
    pub fn can_save(&self) -> bool {
        self.is_changed() && self.is_checked() && self.mistake.is_none() && !self.is_saving()
    }

    /// Returns whether there are rules that can be tried.
    pub fn can_try(&self) -> bool {
        let has_rules = self.book.as_ref().is_some_and(|book| {
            let mut rules = book.entries().iter();
            rules.any(|entry| !entry.is_deleted)
        });
        has_rules && self.mistake.is_none()
    }

    /// Returns the rule that is being changed as it is now.
    pub fn open_rule(&self) -> Option<&Rule> {
        let entries = self.book.as_ref()?.entries();
        entries.get(self.open.as_ref()?.index).map(|it| &it.rule)
    }

    /// Returns the points of the rule that is being changed; a strong one has none.
    pub fn strength(&self) -> usize {
        self.open_rule().map_or(0, |rule| rule.points.into())
    }
}

impl PackGuard {
    /// Returns whether the page of rules is what is shown.
    pub(crate) fn shows_rules(&self) -> bool {
        self.view == View::Advanced && self.page == RULES_PAGE
    }

    /// Returns whether the page of rules has its lower edge, with something to save or to answer.
    pub(crate) fn shows_rules_foot(&self) -> bool {
        self.shows_rules() && (self.rules.question.is_some() || self.rules.is_changed())
    }

    /// Returns whether the file whose rules are shown is the one that comes with PackGuard. The next version of
    /// PackGuard replaces that file, so changes go to a file of the user's own.
    fn is_shipped_shown(&self) -> bool {
        self.settings.options.malware_model.is_none()
            && self.rules.file.is_some()
            && self.rules.file == self.light_files()[0]
    }

    /// Brings the page of rules up to date when it is shown: it takes the malware file of light mode, and reads its
    /// file again when that was written since, but never while there are changes that are not saved.
    pub(crate) fn look_at_rules(&mut self, cx: &mut Context<Self>) {
        if !self.shows_rules() || self.rules.is_changed() || self.rules.is_opening() {
            return;
        }
        let [of_scans, _] = self.light_files();
        let is_new = of_scans.is_some() && of_scans != self.rules.filled;
        let is_written = |file: &PathBuf| stamp(file) != self.rules.stamp;
        if is_new {
            self.rules.filled.clone_from(&of_scans);
        }
        if let Some(file) = of_scans.filter(|_| is_new) {
            self.load_rules(file, cx);
        } else if let Some(file) = self.rules.file.clone().filter(is_written) {
            self.load_rules(file, cx);
        }
    }

    /// Starts a job of `packguard rules`, or says that there is no scanner. Events of a try that was given up are
    /// left out.
    fn start_rules(&mut self, job: RuleJob, cx: &mut Context<Self>) -> Option<Task> {
        let Some(config) = &self.config else {
            let text = "packguard.exe was not found next to this program.";
            self.notice = Some((text.into(), true));
            return None;
        };
        let is_try = matches!(job, RuleJob::Try { .. });
        let (sender, events) = mpsc::channel();
        let task = rule_jobs::start(&config.scanner_exe, job, sender);
        self.runs += 1;
        let run = self.runs;
        let take = move |this: &mut Self, event, cx: &mut Context<Self>| {
            let is_shown = |trying: &Trying| trying.run == run;
            if !is_try || this.rules.trying.as_ref().is_some_and(is_shown) {
                this.on_rules(event, cx);
            }
        };
        self.listen(events, take, cx);
        Some(task)
    }

    /// Shows the rules of a malware file, after a question when there are changes that would be lost.
    pub fn open_rules(&mut self, file: PathBuf, cx: &mut Context<Self>) {
        if self.rules.is_changed() {
            self.rules.question = Some(Question::Open(file));
            cx.notify();
        } else {
            self.load_rules(file, cx);
        }
    }

    /// Forgets the rules that are shown and reads those of a file, but not in the moment in which they are saved.
    fn load_rules(&mut self, file: PathBuf, cx: &mut Context<Self>) {
        if self.rules.is_saving() {
            self.notice = Some(("The rules are being saved. Try again then.".into(), true));
            cx.notify();
            return;
        }
        let rules = &mut self.rules;
        rules.book = None;
        rules.open = None;
        rules.trying = None;
        rules.checked = None;
        rules.mistake = None;
        rules.failure = None;
        rules.question = None;
        rules.checking = None;
        rules.importing = None;
        rules.problem = None;
        rules.stamp = stamp(&file);
        rules.file = Some(file.clone());
        let task = self.start_rules(RuleJob::Open(file), cx);
        if task.is_none() {
            self.rules.problem = self.notice.take().map(|(text, _)| text);
        }
        self.rules.opening = task;
        self.arrange_rules(cx);
    }

    /// Asks for the malware file whose rules to show.
    pub(crate) fn pick_rules_file(&mut self, cx: &mut Context<Self>) {
        let answer = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("Open".into()),
        });
        let take = |this: &mut Self, mut paths: Vec<PathBuf>, cx: &mut Context<Self>| {
            if let Some(file) = paths.pop() {
                this.open_rules(file, cx);
            }
        };
        self.take_paths(answer, take, cx);
    }

    /// Asks for a text file with rules to take over.
    pub(crate) fn pick_rules_text(&mut self, cx: &mut Context<Self>) {
        let answer = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("Read".into()),
        });
        let take = |this: &mut Self, mut paths: Vec<PathBuf>, cx: &mut Context<Self>| {
            if let Some(file) = paths.pop() {
                this.rules.importing = this.start_rules(RuleJob::Import(file), cx);
            }
        };
        self.take_paths(answer, take, cx);
    }

    /// Asks for a new file next to the malware file and hands it to `take`.
    fn ask_rules_target(
        &mut self,
        name: String,
        take: impl FnOnce(&mut Self, PathBuf, &mut Context<Self>) + 'static,
        cx: &mut Context<Self>,
    ) {
        let own = self
            .rules
            .file
            .as_ref()
            .filter(|_| !self.is_shipped_shown());
        let own = own.and_then(|file| file.parent());
        let folder = own.unwrap_or(&self.data_dir);
        let answer = cx.prompt_for_new_path(folder, Some(&name));
        cx.spawn(async move |this, cx| {
            if let Ok(Ok(Some(file))) = answer.await {
                this.update(cx, |this, cx| take(this, file, cx)).ok();
            }
        })
        .detach();
    }

    /// Asks where to write the rules as text, and writes them there with every change.
    pub(crate) fn export_rules(&mut self, cx: &mut Context<Self>) {
        let take = |this: &mut Self, file: PathBuf, cx: &mut Context<Self>| {
            if let Some(book) = &this.rules.book {
                let source = book.source().to_owned();
                this.start_rules(RuleJob::Export { source, file }, cx);
            }
        };
        self.ask_rules_target("rules.txt".into(), take, cx);
    }

    /// Saves the rules into their file, after a question when another program wrote it since it was read. For the
    /// file that comes with PackGuard it asks for another file.
    pub(crate) fn save_rules(&mut self, cx: &mut Context<Self>) {
        cx.notify();
        if self.is_shipped_shown() {
            self.save_rules_as(cx);
            return;
        }
        let Some(file) = self.rules.file.clone().filter(|_| self.rules.can_save()) else {
            return;
        };
        if stamp(&file) == self.rules.stamp {
            self.save_rules_to(file, cx);
        } else {
            self.rules.question = Some(Question::Overwrite);
        }
    }

    /// Asks for another file and saves the malware file with these rules there. That is then the one being changed.
    pub(crate) fn save_rules_as(&mut self, cx: &mut Context<Self>) {
        let name = self.rules.file.as_deref().map(file_name);
        let take = |this: &mut Self, file: PathBuf, cx: &mut Context<Self>| {
            this.save_rules_to(file, cx);
        };
        self.ask_rules_target(name.unwrap_or_default(), take, cx);
    }

    /// Writes the malware file with the rules as they are now to `out`.
    fn save_rules_to(&mut self, out: PathBuf, cx: &mut Context<Self>) {
        let rules = &self.rules;
        if let (Some(book), Some(model), true) = (&rules.book, &rules.file, rules.can_save()) {
            let job = RuleJob::Save {
                source: book.source().into(),
                model: model.clone(),
                out,
            };
            self.rules.failure = None;
            self.rules.question = None;
            self.rules.saving = self.start_rules(job, cx);
        }
        cx.notify();
    }

    /// Takes one event of a job. Answers about rules that have changed since are left out.
    pub fn on_rules(&mut self, event: RuleEvent, cx: &mut Context<Self>) {
        match event {
            RuleEvent::Opened(file, answer) => {
                if self.rules.file.as_ref() == Some(&file) {
                    let path = file.display().to_string();
                    let shorten = |message: String| message.replace(&path, &file_name(&file));
                    self.rules.opening = None;
                    self.take_opened(answer.map_err(shorten), cx);
                }
            }
            RuleEvent::Imported(file, answer) => {
                self.rules.importing = None;
                self.take_imported(file, answer, cx);
            }
            RuleEvent::Checked(answer) => self.take_checked(answer),
            RuleEvent::Saved(file, answer) => {
                self.rules.saving = None;
                self.take_saved(file, answer, cx);
            }
            RuleEvent::Exported(file, answer) => {
                self.notice = Some(match answer {
                    Ok(()) => (format!("Written to {}", file.display()), false),
                    Err(message) => (message, true),
                });
            }
            RuleEvent::Trying(total) => {
                if let Some(trying) = &mut self.rules.trying {
                    trying.total = total;
                }
            }
            RuleEvent::Tried(one) => {
                if let Some(trying) = &mut self.rules.trying {
                    trying.found.push(one);
                    let line = Line::Tried(trying.found.len() - 1);
                    let end = self.rules.lines.len();
                    self.rules.lines.push(line);
                    self.rules.list.splice(end..end, 1);
                }
            }
            RuleEvent::TryEnded(result) => {
                if let Some(trying) = &mut self.rules.trying {
                    trying.task = None;
                    trying.result = Some(result);
                    trying
                        .found
                        .sort_by(|a, b| weight(a).cmp(&weight(b)).then(a.name.cmp(&b.name)));
                }
                self.arrange_rules(cx);
            }
        }
        cx.notify();
    }

    /// Takes the rules of a file that was opened.
    fn take_opened(&mut self, answer: Result<Reading, String>, cx: &mut Context<Self>) {
        let answer = answer.and_then(|reading| {
            let actions = reading.actions.clone();
            let book = RuleBook::new(reading.clone())
                .map_err(|problem| format!("The rules in this file cannot be read. {problem}"))?;
            Ok((actions, book, reading))
        });
        self.rules.problem = None;
        match answer {
            Ok((actions, book, reading)) => {
                self.rules.actions = actions;
                self.rules.book = Some(book);
                self.rules.checked = Some(reading);
            }
            Err(message) => self.rules.problem = Some(message),
        }
        self.arrange_rules(cx);
    }

    /// Takes the rules of a text file: at once when there are no others, and after a question when there are.
    fn take_imported(
        &mut self,
        file: PathBuf,
        answer: Result<Reading, String>,
        cx: &mut Context<Self>,
    ) {
        let name = file_name(&file);
        let answer = answer.and_then(|reading| match &reading.problem {
            Some(problem) => Err(format!(
                "Nothing was taken over from {name}. Line {}: {}.",
                problem.line, problem.what
            )),
            None => Ok(reading),
        });
        match answer {
            Ok(reading) => {
                let book = self.rules.book.as_ref();
                let is_empty = book.is_some_and(|book| book.entries().is_empty());
                self.rules.question = Some(Question::Import(file, Box::new(reading)));
                if is_empty {
                    self.take_text_rules(false, cx);
                }
            }
            Err(message) => self.notice = Some((message, true)),
        }
    }

    /// Takes over the rules of the text file that was asked about, added to those here or in place of them.
    pub fn take_text_rules(&mut self, adds: bool, cx: &mut Context<Self>) {
        let Some(Question::Import(file, reading)) = self.rules.question.take() else {
            return;
        };
        let Some(book) = &mut self.rules.book else {
            return;
        };
        let count = if adds {
            book.merge(&reading)
        } else {
            book.replace(&reading).map(|()| book.entries().len())
        };
        self.notice = Some(match count {
            Ok(count) => {
                let text = format!(
                    "{} taken over from {}.",
                    some(count, "rule"),
                    file_name(&file)
                );
                (text, false)
            }
            Err(message) => (message, true),
        });
        self.rules.open = None;
        self.rules.mistake = None;
        self.rules_changed(cx);
        self.arrange_rules(cx);
    }

    /// Takes what the scanner says about the rules as they were a moment ago.
    fn take_checked(&mut self, answer: Result<Reading, String>) {
        let Some(book) = &self.rules.book else {
            return;
        };
        match answer {
            Ok(reading) if reading.source == book.source() => {
                self.rules.checking = None;
                self.rules.failure = None;
                self.rules.mistake = book.mistake(&reading);
                self.rules.checked = Some(reading);
            }
            Ok(_) => {}
            Err(message) => {
                self.notice = None;
                self.rules.checking = None;
                self.rules.failure = Some(format!("The rules could not be checked. {message}"));
            }
        }
    }

    /// Takes the end of saving: the file then holds what was read back from it.
    fn take_saved(
        &mut self,
        file: PathBuf,
        answer: Result<Reading, String>,
        cx: &mut Context<Self>,
    ) {
        let reading = match answer {
            Ok(reading) => reading,
            Err(message) => {
                self.notice = None;
                self.rules.failure = Some(format!("Nothing was saved. {message}"));
                return;
            }
        };
        let Some(book) = &mut self.rules.book else {
            return;
        };
        if let Some(open) = &mut self.rules.open
            && reading.source == book.source()
        {
            let before = book.entries().iter().take(open.index);
            open.index = before.filter(|entry| !entry.is_deleted).count();
        }
        book.saved_as(reading.clone());
        if !book.is_changed() {
            self.rules.checked = Some(reading);
        }
        if self.is_shipped_shown() {
            self.rules.filled = Some(file.clone());
            self.set_model(false, Some(file.clone()), cx);
        }
        let is_used = self.settings.options.malware_model.as_ref() == Some(&file);
        let text = if is_used {
            "Saved. Scans in light mode use these rules from now on.".into()
        } else {
            format!("Saved to {}", file.display())
        };
        self.notice = Some((text, false));
        self.rules.stamp = stamp(&file);
        self.rules.file = Some(file);
        self.arrange_rules(cx);
    }

    /// Lets the scanner look at the rules a moment after the last change, so that it does not run for every letter.
    fn rules_changed(&mut self, cx: &mut Context<Self>) {
        self.rules.edits += 1;
        self.rules.failure = None;
        self.rules.checking = None;
        if !self.rules.is_changed() {
            self.rules.mistake = None;
            cx.notify();
            return;
        }
        let edits = self.rules.edits;
        cx.spawn(async move |this, cx| {
            cx.background_executor().timer(CHECK_AFTER).await;
            this.update(cx, |this, cx| {
                if this.rules.edits == edits {
                    this.check_rules(cx);
                }
            })
            .ok();
        })
        .detach();
        cx.notify();
    }

    /// Lets the scanner look at the rules as they are now.
    pub(crate) fn check_rules(&mut self, cx: &mut Context<Self>) {
        if let Some(book) = &self.rules.book {
            let job = RuleJob::Check(book.source().into());
            self.rules.checking = self.start_rules(job, cx);
        }
        cx.notify();
    }

    /// Lists what the page shows, rules by group in the order of the file, and keeps the place it is scrolled to. The
    /// rule that is being changed is always there.
    pub(crate) fn arrange_rules(&mut self, cx: &mut Context<Self>) {
        let rules = &self.rules;
        let mut lines = vec![Line::Head];
        if let Some(trying) = &rules.trying {
            lines.extend((0..trying.found.len()).map(Line::Tried));
        } else if let Some(book) = &rules.book {
            let wanted = rules.search.read(cx).text().trim().to_lowercase();
            let open = rules.open.as_ref().map(|open| open.index);
            let mut names: Vec<&str> = Vec::new();
            let mut groups: HashMap<&str, Vec<usize>> = HashMap::new();
            for (index, entry) in book.entries().iter().enumerate() {
                if open != Some(index) && !entry.rule.has(&wanted) {
                    continue;
                }
                let group = entry.rule.group.trim();
                let own = groups.entry(group).or_insert_with(|| {
                    names.push(group);
                    Vec::new()
                });
                own.push(index);
            }
            for name in names {
                let shown = if name.is_empty() { "other" } else { name };
                lines.push(Line::Group(shown.into(), groups[name].len()));
                lines.extend(groups[name].iter().copied().map(Line::Rule));
            }
            if book.entries().is_empty() {
                lines.push(Line::Nothing(
                    "This file has no rules yet. Write the first one, or read some from a text file.",
                ));
            } else if lines.len() == 1 {
                lines.push(Line::Nothing("No rule has this text."));
            }
        }
        if lines != self.rules.lines {
            let top = self.rules.list.logical_scroll_top();
            let count = lines.len();
            self.rules.lines = lines;
            self.rules.list.reset_with_uniform_height(count, px(ROW));
            self.rules.list.scroll_to(top);
        }
        cx.notify();
    }

    /// Scrolls the page so that a line is at its top.
    fn scroll_to_line(&mut self, line: &Line) {
        if let Some(item_ix) = self.rules.lines.iter().position(|own| own == line) {
            self.rules.list.remeasure();
            self.rules.list.scroll_to(ListOffset {
                item_ix,
                offset_in_item: px(0.0),
            });
        }
    }

    /// Opens a rule to be changed, in place of the one that is open, or closes that one.
    pub fn open_rule(&mut self, index: Option<usize>, cx: &mut Context<Self>) {
        let last = self.rules.open.take().map(|open| open.index);
        self.rules.trying = None;
        let book = self.rules.book.as_ref();
        let entry = index.and_then(|index| Some((index, book?.entries().get(index)?)));
        if let Some((index, entry)) = entry.filter(|(_, entry)| !entry.is_deleted) {
            let rule = entry.rule.clone();
            let mut all_typed = Vec::new();
            let mut field = |hint: &'static str, rows: usize, text: &str| {
                let (field, typed) = rule_field(hint, rows, text, cx);
                all_typed.push(typed);
                field
            };
            self.rules.open = Some(OpenRule {
                index,
                name: field("such as reads_then_sends", 1, &rule.name),
                group: field("other", 1, &rule.group),
                about: field("What the rule finds, in a sentence", 1, &rule.about),
                condition: field("such as env.all -> web.send", 4, &rule.condition),
                search: cx.new(|cx| Field::new("Search, such as web or file", 1, cx).bare()),
                texts: Vec::new(),
                menu: None,
                _typed: all_typed,
            });
            self.make_text_fields(cx);
            self.rest_knob(STRENGTH);
        }
        self.arrange_rules(cx);
        if let Some(index) = index.or(last) {
            self.scroll_to_line(&Line::Rule(index));
        }
    }

    /// Makes the fields for the names and values of the texts of the open rule.
    fn make_text_fields(&mut self, cx: &mut Context<Self>) {
        let texts = self.rules.open_rule().map(|rule| rule.texts.clone());
        let texts = texts.unwrap_or_default().into_iter().map(|text| {
            let (name, name_typed) = rule_field("name", 1, &text.name, cx);
            let (value, value_typed) = rule_field("what to look for", 1, &text.value, cx);
            TextFields {
                name,
                value,
                known_as: text.name,
                _typed: [name_typed, value_typed],
            }
        });
        let texts = texts.collect();
        if let Some(open) = &mut self.rules.open {
            open.texts = texts;
        }
    }

    /// Takes what the fields of the open rule say. A text that gets another name gets it in the condition, too, as
    /// soon as no other text has it.
    fn rule_typed(&mut self, cx: &mut Context<Self>) {
        let Some(mut rule) = self.rules.open_rule().cloned() else {
            return;
        };
        let Some(open) = &mut self.rules.open else {
            return;
        };
        let read = |field: &Entity<Field>| field.read(cx).text().to_owned();
        rule.name = read(&open.name);
        rule.group = read(&open.group);
        rule.about = read(&open.about);
        rule.condition = read(&open.condition);
        for (text, fields) in rule.texts.iter_mut().zip(&open.texts) {
            text.name = read(&fields.name).trim().trim_start_matches('$').into();
            text.value = read(&fields.value);
        }
        let mut condition = rule.condition.clone();
        for at in 0..open.texts.len().min(rule.texts.len()) {
            let name = &rule.texts[at].name;
            let old = open.texts[at].known_as.clone();
            let is_taken = |other: usize| {
                other != at
                    && (rule.texts[other].name == *name
                        || [name, &old].contains(&&open.texts[other].known_as))
            };
            if *name != old && !name.is_empty() && !(0..open.texts.len()).any(is_taken) {
                if !old.is_empty() {
                    condition = rules::rename_text(&condition, &old, name);
                }
                open.texts[at].known_as.clone_from(name);
            }
        }
        let index = open.index;
        if condition != rule.condition {
            rule.condition.clone_from(&condition);
            let field = open.condition.clone();
            field.update(cx, |field, cx| field.set_text(condition, cx));
        }
        self.set_rule(index, rule, cx);
    }

    /// Makes a rule say something else.
    fn set_rule(&mut self, index: usize, rule: Rule, cx: &mut Context<Self>) {
        cx.notify();
        let Some(book) = &mut self.rules.book else {
            return;
        };
        if book.entries()[index].rule != rule {
            book.change(index, rule);
            self.rules_changed(cx);
        }
    }

    /// Changes something of the open rule that has no field.
    pub fn edit_rule(&mut self, change: impl FnOnce(&mut Rule), cx: &mut Context<Self>) {
        if let (Some(open), Some(rule)) = (&self.rules.open, self.rules.open_rule()) {
            let (index, mut rule) = (open.index, rule.clone());
            change(&mut rule);
            self.set_rule(index, rule, cx);
        }
    }

    /// Switches a rule on or off.
    pub fn switch_rule(&mut self, index: usize, cx: &mut Context<Self>) {
        let entries = self.rules.book.as_ref().map(RuleBook::entries);
        if let Some(entry) = entries.and_then(|entries| entries.get(index)) {
            let mut rule = entry.rule.clone();
            rule.off = !rule.off;
            let on = f32::from(u8::from(!rule.off));
            self.slide(format!("rule {index}"), 1.0 - on, on);
            self.set_rule(index, rule, cx);
        }
    }

    /// Adds a text to the open rule.
    pub fn add_rule_text(&mut self, cx: &mut Context<Self>) {
        let add = |rule: &mut Rule| {
            rule.texts.push(RuleText {
                name: rule.free_text_name(),
                ..Default::default()
            });
        };
        self.edit_rule(add, cx);
        self.make_text_fields(cx);
    }

    /// Takes a text out of the open rule.
    pub(crate) fn remove_rule_text(&mut self, text: usize, cx: &mut Context<Self>) {
        self.edit_rule(
            |rule| {
                rule.texts.remove(text);
            },
            cx,
        );
        self.make_text_fields(cx);
    }

    /// Changes how a text of the open rule is meant, and shows its value as it is then written.
    pub(crate) fn set_text_kind(&mut self, text: usize, kind: TextKind, cx: &mut Context<Self>) {
        self.edit_rule(|rule| rule.texts[text].set_kind(kind), cx);
        self.make_text_fields(cx);
    }

    /// Shows or hides the menu of actions for the condition of the open rule. It grows out of a place in the window.
    pub fn toggle_actions(
        &mut self,
        origin: Point<Pixels>,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        if !self.rules.close_actions()
            && let Some(open) = &mut self.rules.open
        {
            open.menu = Some(Popup::new(origin, self.calm));
            open.search.focus_handle(cx).focus(window, cx);
        }
        cx.notify();
    }

    /// Puts a word into the condition of the open rule where its cursor is. With `joins`, an "and" comes in front when
    /// it is needed.
    pub fn insert_in_condition(
        &mut self,
        word: &str,
        joins: bool,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) {
        let Some(open) = &self.rules.open else { return };
        let field = open.condition.clone();
        field.update(cx, |field, cx| {
            let (before, after) = field.around();
            let text = rules::insertion(before, after, word, joins);
            field.insert(&text, window, cx);
        });
        field.focus_handle(cx).focus(window, cx);
    }

    /// Adds a new rule, in the group of the open one, or a copy of a rule, and opens it.
    pub fn add_rule(&mut self, copy_of: Option<usize>, cx: &mut Context<Self>) {
        let open = self.rules.open_rule().map(|rule| rule.group.clone());
        let Some(book) = &mut self.rules.book else {
            return;
        };
        let index = match copy_of {
            Some(index) => book.copy(index),
            None => book.add(&open.unwrap_or_else(|| "my rules".into())),
        };
        self.rules.open = None;
        self.rules.mistake = None;
        self.rules_changed(cx);
        self.open_rule(Some(index), cx);
    }

    /// Deletes a rule, or puts it back when it is deleted already.
    pub fn delete_rule(&mut self, index: usize, cx: &mut Context<Self>) {
        let Some(book) = &mut self.rules.book else {
            return;
        };
        let Some(entry) = book.entries().get(index) else {
            return;
        };
        if entry.is_deleted {
            book.restore(index);
        } else {
            book.delete(index);
        }
        self.rules.open = None;
        self.rules.mistake = None;
        self.rules_changed(cx);
        self.arrange_rules(cx);
    }

    /// Asks for packages, or a folder of them, to try the rules on.
    pub(crate) fn pick_try(&mut self, files: bool, cx: &mut Context<Self>) {
        let answer = cx.prompt_for_paths(PathPromptOptions {
            files,
            directories: !files,
            multiple: files,
            prompt: Some("Try".into()),
        });
        self.take_paths(answer, |this, paths, cx| this.try_rules(paths, cx), cx);
    }

    /// Tries the rules as they are now, saved or not, on packages.
    pub fn try_rules(&mut self, paths: Vec<PathBuf>, cx: &mut Context<Self>) {
        let Some(book) = self.rules.book.as_ref().filter(|_| self.rules.can_try()) else {
            return;
        };
        let job = RuleJob::Try {
            source: book.source().into(),
            paths: paths.clone(),
        };
        self.rules.tried_last.clone_from(&paths);
        if let Some(task) = self.start_rules(job, cx) {
            self.show_try(paths, cx);
            if let Some(trying) = &mut self.rules.trying {
                trying.task = Some(task);
            }
        }
        cx.notify();
    }

    /// Shows an empty list for the packages that rules are tried on.
    pub fn show_try(&mut self, paths: Vec<PathBuf>, cx: &mut Context<Self>) {
        self.notice = None;
        self.rules.trying = Some(Trying {
            run: self.runs,
            paths,
            total: 0,
            found: Vec::new(),
            result: None,
            task: None,
        });
        self.arrange_rules(cx);
        self.scroll_to_line(&Line::Head);
    }

    /// Stops trying the rules; what was found stays.
    pub(crate) fn stop_try(&mut self, cx: &mut Context<Self>) {
        self.on_rules(RuleEvent::TryEnded(Err("Stopped.".into())), cx);
    }

    /// Goes back from what was tried to the rules.
    pub(crate) fn close_try(&mut self, cx: &mut Context<Self>) {
        self.rules.trying = None;
        self.arrange_rules(cx);
    }

    /// Returns whether the window may close. When changes would be lost it stays and asks.
    pub(crate) fn may_close(&mut self, cx: &mut Context<Self>) -> bool {
        if !self.rules.is_changed() {
            return true;
        }
        self.page = RULES_PAGE;
        self.show(View::Advanced, cx);
        self.rules.question = Some(Question::Close);
        false
    }

    /// Does what the question was about, with changes lost or a file replaced.
    pub fn agree(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        match self.rules.question.take() {
            Some(Question::Open(file)) => self.load_rules(file, cx),
            Some(Question::Revert) => {
                if let Some(book) = &mut self.rules.book {
                    book.revert();
                }
                self.rules.open = None;
                self.rules_changed(cx);
                self.arrange_rules(cx);
            }
            Some(Question::Overwrite) => {
                if let Some(file) = self.rules.file.clone() {
                    self.save_rules_to(file, cx);
                }
            }
            Some(Question::Close) => window.remove_window(),
            Some(question) => self.rules.question = Some(question),
            None => {}
        }
        cx.notify();
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicBool;

    use gpui::{TestAppContext, VisualTestContext};
    use packguard_core::rule_jobs::Findings;

    use super::*;
    use crate::app::Launch;

    const SOURCE: &str = "// About the first.\nrule first { strings: $a = \"abc\" $b = \"example.invalid\" \
                          condition: $a and $b }\n\nrule second { meta: group = \"others\" points = 4 condition: \
                          file.read }\n";

    fn repo() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..")
    }

    /// The scanner to test against.
    fn scanner() -> PathBuf {
        std::env::var_os("PACKGUARD_EXE")
            .map_or_else(|| repo().join("build/packguard.exe"), PathBuf::from)
    }

    /// Lets the real scanner read rules; the test fails when it is missing.
    fn check(source: &str) -> Reading {
        rule_jobs::check(&scanner(), source, &AtomicBool::new(false)).unwrap()
    }

    /// Lets time pass until the page is in a state that the scanner's answer brings, for at most 30 seconds.
    fn wait(
        view: &Entity<PackGuard>,
        cx: &mut VisualTestContext,
        is_there: impl Fn(&PackGuard) -> bool,
    ) {
        let start = std::time::Instant::now();
        while !view.read_with(cx, |app, _| is_there(app)) {
            assert!(start.elapsed().as_secs() < 30, "the answer is missing");
            std::thread::sleep(Duration::from_millis(10));
            cx.executor().advance_clock(Duration::from_millis(50));
            cx.run_until_parked();
        }
    }

    /// Opens a window without a scanner that shows these rules as those of `a.model`.
    fn window<'a>(
        source: &str,
        cx: &'a mut TestAppContext,
    ) -> (Entity<PackGuard>, &'a mut VisualTestContext) {
        let name = format!("packguard-rules-{}", std::process::id());
        let launch = Launch {
            data_dir: std::env::temp_dir().join(name),
            config: None,
            intro: false,
            calm: true,
            bench: None,
            targets: Vec::new(),
        };
        cx.update(|cx| crate::init(cx).unwrap());
        let (view, cx) = cx.add_window_view(|_, cx| PackGuard::new(launch, cx));
        let reading = check(source);
        view.update(cx, |app, cx| {
            app.page = RULES_PAGE;
            app.show(View::Advanced, cx);
            app.open_rules("a.model".into(), cx);
            app.on_rules(RuleEvent::Opened("a.model".into(), Ok(reading)), cx);
        });
        (view, cx)
    }

    /// Gives the page what the scanner says about its rules as they are now.
    fn answer(view: &Entity<PackGuard>, cx: &mut VisualTestContext) {
        let source = view.read_with(cx, |app, _| source_of(app));
        let reading = check(&source);
        view.update(cx, |app, cx| {
            app.on_rules(RuleEvent::Checked(Ok(reading)), cx)
        });
    }

    fn source_of(app: &PackGuard) -> String {
        app.rules.book.as_ref().unwrap().source().into()
    }

    /// Types into a field in place of what it has, letter by letter.
    fn type_into(field: &Entity<Field>, text: &str, cx: &mut VisualTestContext) {
        field.update_in(cx, |field, window, cx| {
            field.focus_handle(cx).focus(window, cx);
        });
        cx.simulate_keystrokes("ctrl-a backspace");
        cx.simulate_input(text);
    }

    #[gpui::test]
    fn what_is_typed_changes_the_open_rule_alone(cx: &mut TestAppContext) {
        let (view, cx) = window(SOURCE, cx);
        view.update(cx, |app, cx| app.open_rule(Some(0), cx));
        let [about, first] = view.read_with(cx, |app, _| {
            let open = app.rules.open.as_ref().unwrap();
            [open.about.clone(), open.texts[0].name.clone()]
        });
        type_into(&about, "Says \"abc\"", cx);
        type_into(&first, "bc", cx);
        view.read_with(cx, |app, cx| {
            let rule = app.rules.open_rule().unwrap();
            assert_eq!(rule.about, "Says \"abc\"");
            assert_eq!(rule.condition, "$bc and $b");
            let open = app.rules.open.as_ref().unwrap();
            assert_eq!(open.condition.read(cx).text(), "$bc and $b");
            let source = source_of(app);
            assert!(source.starts_with("// About the first.\n"), "{source}");
            let second = &SOURCE[SOURCE.find("rule second").unwrap()..];
            assert!(source.ends_with(second), "{source}");
            assert!(app.rules.is_changed() && !app.rules.can_save());
        });
        answer(&view, cx);
        view.read_with(cx, |app, _| {
            assert_eq!(app.rules.mistake, None);
            assert!(app.rules.can_save());
        });
        view.update_in(cx, |app, window, cx| {
            app.insert_in_condition("web.send", true, window, cx);
        });
        view.read_with(cx, |app, _| {
            let condition = &app.rules.open_rule().unwrap().condition;
            assert_eq!(condition.trim_end(), "$bc and $b and web.send");
        });
    }

    #[gpui::test]
    fn the_keys_still_work_after_the_menu_of_actions_is_gone(cx: &mut TestAppContext) {
        let (view, cx) = window(SOURCE, cx);
        view.update_in(cx, |app, window, cx| {
            window.activate_window();
            app.open_rule(Some(0), cx);
            app.toggle_actions(Point::default(), window, cx);
        });
        cx.run_until_parked();
        for _ in 0..4 {
            cx.simulate_keystrokes("escape");
            view.update(cx, |_, cx| cx.notify());
            cx.run_until_parked();
        }
        view.read_with(cx, |app, _| {
            assert!(app.rules.open.as_ref().unwrap().menu.is_none());
        });
        cx.simulate_keystrokes("ctrl-2");
        view.read_with(cx, |app, _| assert_eq!(app.view, View::List));
        cx.simulate_keystrokes("ctrl-f");
        view.read_with(cx, |app, _| assert!(app.is_searching));
        cx.simulate_keystrokes("escape");
        view.read_with(cx, |app, _| assert!(!app.is_searching));
    }

    #[gpui::test]
    fn wrong_rules_and_old_answers_cannot_be_saved(cx: &mut TestAppContext) {
        let (view, cx) = window(SOURCE, cx);
        let old = check(SOURCE);
        view.update(cx, |app, cx| {
            app.open_rule(Some(1), cx);
            app.edit_rule(|rule| rule.condition = "file.reed".into(), cx);
            app.on_rules(RuleEvent::Checked(Ok(old)), cx);
            assert!(!app.rules.can_save(), "the answer is about other rules");
        });
        answer(&view, cx);
        view.update(cx, |app, cx| {
            let (index, problem) = app.rules.mistake.clone().unwrap();
            assert_eq!((index, problem.what.contains("no action")), (1, true));
            assert!(!app.rules.can_save() && !app.rules.can_try());
            app.save_rules(cx);
            assert!(!app.rules.is_saving() && app.rules.question.is_none());
            app.edit_rule(|rule| rule.condition = "file.read".into(), cx);
            assert_eq!(source_of(app), SOURCE);
            assert!(!app.rules.is_changed() && app.rules.mistake.is_none());
        });
    }

    #[gpui::test]
    fn changes_are_only_lost_after_a_yes(cx: &mut TestAppContext) {
        let (view, cx) = window(SOURCE, cx);
        assert!(view.update(cx, |app, cx| app.may_close(cx)));
        view.update_in(cx, |app, window, cx| {
            app.switch_rule(1, cx);
            app.open_rules("b.model".into(), cx);
            assert!(matches!(app.rules.question, Some(Question::Open(_))));
            app.rules.question = None;
            app.show(View::Gates, cx);
            app.show(View::Advanced, cx);
            assert!(source_of(app).contains("off rule second"));
            assert!(!app.may_close(cx));
            assert!(matches!(app.rules.question, Some(Question::Close)));
            app.rules.question = Some(Question::Revert);
            app.agree(window, cx);
            assert_eq!(source_of(app), SOURCE);
            assert!(app.may_close(cx));
            app.switch_rule(1, cx);
            app.open_rules("b.model".into(), cx);
            app.agree(window, cx);
            assert_eq!(app.rules.file, Some("b.model".into()));
            assert!(app.rules.book.is_none());
            assert!(app.rules.problem.as_ref().unwrap().contains("not found"));
        });
    }

    #[gpui::test]
    fn after_saving_the_open_rule_is_still_the_same(cx: &mut TestAppContext) {
        let (view, cx) = window(SOURCE, cx);
        view.update(cx, |app, cx| {
            app.delete_rule(0, cx);
            app.open_rule(Some(1), cx);
            app.edit_rule(|rule| rule.points = 5, cx);
        });
        answer(&view, cx);
        let source = view.read_with(cx, |app, _| source_of(app));
        let reading = check(&source);
        view.update(cx, |app, cx| {
            assert!(app.rules.can_save());
            app.on_rules(RuleEvent::Saved("c.model".into(), Ok(reading)), cx);
            assert!(!app.rules.is_changed());
            assert_eq!(app.rules.file, Some("c.model".into()));
            assert_eq!(app.rules.open_rule().unwrap().name, "second");
            assert_eq!(app.rules.lines.len(), 3);
        });
    }

    #[gpui::test]
    fn rules_are_listed_by_group_and_filtered(cx: &mut TestAppContext) {
        let source = format!("{SOURCE}rule third {{ condition: hook }}\n");
        let (view, cx) = window(&source, cx);
        let lines =
            |cx: &mut VisualTestContext| view.read_with(cx, |app, _| app.rules.lines.clone());
        let all = vec![
            Line::Head,
            Line::Group("other".into(), 2),
            Line::Rule(0),
            Line::Rule(2),
            Line::Group("others".into(), 1),
            Line::Rule(1),
        ];
        assert_eq!(lines(cx), all);
        let search = view.read_with(cx, |app, _| app.rules.search.clone());
        type_into(&search, "EXAMPLE.inv", cx);
        assert_eq!(
            lines(cx),
            [Line::Head, Line::Group("other".into(), 1), Line::Rule(0)]
        );
        view.update(cx, |app, cx| app.open_rule(Some(2), cx));
        assert_eq!(
            lines(cx)[1..3],
            [Line::Group("other".into(), 2), Line::Rule(0)]
        );
        type_into(&search, "nothing has this", cx);
        view.update(cx, |app, cx| app.open_rule(None, cx));
        assert_eq!(
            lines(cx),
            [Line::Head, Line::Nothing("No rule has this text.")]
        );
    }

    #[gpui::test]
    fn the_real_scanner_opens_checks_saves_and_tries(cx: &mut TestAppContext) {
        cx.executor().allow_parking();
        let (view, cx) = window(SOURCE, cx);
        let folder = std::env::temp_dir().join(format!("packguard-saved-{}", std::process::id()));
        let package = folder.join("package");
        std::fs::create_dir_all(&package).unwrap();
        let manifest = r#"{"name": "made-up", "version": "1.2.3"}"#;
        std::fs::write(package.join("package.json"), manifest).unwrap();
        std::fs::write(package.join("index.js"), "exports.a = 'example.invalid';").unwrap();
        let file = folder.join("own.model");
        let small = repo().join("tests/build_light_test/made/few-malware.model");
        std::fs::copy(small, &file).unwrap();
        view.update(cx, |app, cx| {
            app.config = Some(packguard_core::engine::EngineConfig {
                scanner_exe: scanner(),
                data_dir: folder.clone(),
                reference_folders: Vec::new(),
                keep_history: false,
            });
            app.settings.options.malware_model = Some(file.clone());
            app.show(View::Gates, cx);
            app.show(View::Advanced, cx);
            assert_eq!(app.rules.file.as_ref(), Some(&file));
        });
        wait(&view, cx, |app| app.rules.book.is_some());
        view.update(cx, |app, cx| {
            assert_eq!(app.rules.actions.len(), 64);
            app.add_rule(None, cx);
            app.edit_rule(|rule| rule.points = 0, cx);
        });
        wait(&view, cx, |app| app.rules.can_save());
        view.update(cx, |app, cx| app.save_rules(cx));
        wait(&view, cx, |app| !app.rules.is_changed());
        let read = |file: &Path| rule_jobs::open(&scanner(), file, &AtomicBool::new(false));
        let saved = read(&file).unwrap().source;
        assert_eq!(saved, view.read_with(cx, |app, _| source_of(app)));
        assert!(saved.contains("example.invalid"));

        view.update(cx, |app, cx| {
            app.try_rules(vec![folder.join("package")], cx)
        });
        let is_over = |app: &PackGuard| {
            let trying = app.rules.trying.as_ref();
            trying.is_some_and(|trying| trying.result.is_some())
        };
        wait(&view, cx, is_over);
        view.update(cx, |app, cx| {
            let trying = app.rules.trying.as_ref().unwrap();
            assert_eq!(trying.result, Some(Ok(())));
            let found = &trying.found[0];
            assert_eq!((found.name.as_str(), trying.total), ("package", 1));
            assert!(found.outcome.as_ref().unwrap().flagged);
            app.close_try(cx);
            app.switch_rule(0, cx);
        });
        wait(&view, cx, |app| app.rules.can_save());
        rule_jobs::save(&scanner(), "rule other { condition: dns }", &file, &file).unwrap();
        view.update_in(cx, |app, window, cx| {
            app.save_rules(cx);
            assert!(matches!(app.rules.question, Some(Question::Overwrite)));
            app.agree(window, cx);
        });
        wait(&view, cx, |app| !app.rules.is_changed());
        assert!(read(&file).unwrap().source.contains("off rule"));

        rule_jobs::save(&scanner(), "rule other { condition: dns }", &file, &file).unwrap();
        view.update(cx, |app, cx| {
            app.show(View::Gates, cx);
            app.show(View::Advanced, cx);
            assert!(app.rules.is_opening());
        });
        wait(&view, cx, |app| !app.rules.is_opening());
        assert!(view.read_with(cx, |app, _| source_of(app)).contains("dns"));
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[gpui::test]
    fn the_file_that_comes_with_packguard_is_never_written(cx: &mut TestAppContext) {
        let (view, cx) = window(SOURCE, cx);
        let folder = std::env::temp_dir().join(format!("packguard-comes-{}", std::process::id()));
        std::fs::create_dir_all(&folder).unwrap();
        let shipped = folder.join("light-malware.model");
        std::fs::write(&shipped, "").unwrap();
        view.update(cx, |app, _| {
            app.config = Some(packguard_core::engine::EngineConfig {
                scanner_exe: folder.join("packguard.exe"),
                data_dir: folder.clone(),
                reference_folders: Vec::new(),
                keep_history: false,
            });
            app.settings.options.malware_model = None;
            app.rules.file = Some(shipped.clone());
            app.rules.stamp = stamp(&shipped);
            app.rules.filled = Some(shipped.clone());
        });
        view.update(cx, |app, cx| app.switch_rule(1, cx));
        answer(&view, cx);
        let source = view.read_with(cx, |app, _| source_of(app));
        let reading = check(&source);
        view.update(cx, |app, cx| {
            assert!(app.rules.can_save());
            app.save_rules(cx);
            assert!(!app.rules.is_saving() && app.rules.question.is_none());
        });
        assert!(cx.did_prompt_for_new_path());
        let own = folder.join("own.model");
        view.update(cx, |app, cx| {
            app.on_rules(RuleEvent::Saved(own.clone(), Ok(reading)), cx);
            assert_eq!(app.settings.options.malware_model.as_ref(), Some(&own));
            assert_eq!(app.rules.file.as_ref(), Some(&own));
            assert!(app.notice.as_ref().unwrap().0.contains("from now on"));
            assert!(!app.is_shipped_shown());
            app.set_model(false, None, cx);
        });
        std::fs::remove_dir_all(&folder).unwrap();
    }

    #[gpui::test]
    fn the_worst_packages_of_a_try_come_first(cx: &mut TestAppContext) {
        let (view, cx) = window(SOURCE, cx);
        let tried = |name: &str, points, matched: &[&str]| Tried {
            name: name.into(),
            version: "1.0.0".into(),
            path: name.into(),
            outcome: Ok(Findings {
                matched: matched.iter().map(|name| (*name).into()).collect(),
                points,
                flagged: points >= 10,
                actions: Vec::new(),
            }),
        };
        view.update(cx, |app, cx| {
            app.show_try(vec!["folder".into()], cx);
            app.on_rules(RuleEvent::Trying(4), cx);
            let broken = Tried {
                outcome: Err("damaged".into()),
                ..tried("broken", 0, &[])
            };
            let some = tried("some", 4, &["second"]);
            let bad = tried("bad", 10, &["first"]);
            for one in [tried("clean", 0, &[]), broken, some, bad] {
                app.on_rules(RuleEvent::Tried(one), cx);
            }
            app.on_rules(RuleEvent::TryEnded(Ok(())), cx);
            let found = &app.rules.trying.as_ref().unwrap().found;
            let names: Vec<&str> = found.iter().map(|tried| tried.name.as_str()).collect();
            assert_eq!(names, ["bad", "some", "broken", "clean"]);
            app.close_try(cx);
            assert_eq!(app.rules.lines.len(), 5);
        });
    }
}
