use std::rc::Rc;

use gpui::{
    AnyElement, App, BorderStyle, ClickEvent, Context, Div, Focusable as _, FontWeight,
    IntoElement, ScrollEvent, Window, div, list, outline, prelude::*, px, relative, rgb, rgba,
};
use packguard_core::{
    actions,
    packages::clean,
    rule_jobs::{Findings, Tried},
    rules::{self, POINTS_LIMIT, Place, Problem, Rule, RuleBook, RuleText, TextKind},
};
use packguard_glass::{PanelStyle, paint_panel};

use crate::{
    MONO,
    app::{EDGE, PANEL_WIDTH, PackGuard, STRENGTH},
    code_ground,
    controls::{
        Tone, button, glass, heading, note, progress_bar, quiet_button, reachable, segments, some,
        switch,
    },
    flow::Fate,
    grow::grow,
    ink,
    lively::{Held, Scroller, growing},
    pages::{card, press},
    results::page_frame,
    rules::{Line, OpenRule, Question, TextFields, Trying, file_name},
    show::text_color,
    soft,
};

const LINE_MOST: usize = 2000;
const STRENGTHS: [&str; 10] = ["Strong", "1", "2", "3", "4", "5", "6", "7", "8", "9"];
const KINDS: [&str; 3] = ["As typed", "With codes", "Pattern"];
const PLACES: [&str; 5] = [
    "Code",
    "Code as written",
    "Commands",
    "File names",
    "package.json",
];
const PLACE_HELP: [&str; 5] = [
    "Looks in the JavaScript after the work of scrambling tools is taken off, with what is encoded in it.",
    "Looks in the JavaScript exactly as it was written.",
    "Looks in what the install scripts run.",
    "Looks in the names of all files, one per line.",
    "Looks in the file package.json.",
];
const JOINTS: [(&str, &str, bool); 10] = [
    ("and", "and", false),
    ("or", "or", false),
    ("not", "not", true),
    ("goes into", "->", false),
    ("at load", "at load", false),
    ("any text", "any of them", true),
    ("all texts", "all of them", true),
    ("little else", "actions < 15", true),
    ("(", "(", true),
    (")", ")", false),
];
const INTRO: &str = "Written rules in the malware file, used by scans in light mode. A strong rule flags a package \
                     alone. Weak rules give points, and a package with 10 or more is flagged. Nothing is written to \
                     the file until you save.";
const CONDITION_HELP: &str = "Says when the rule matches: names of actions and texts, with and, or, not and brackets \
                              between them. \"env.all -> web.send\" means that what the first one gives goes into \
                              the second; \"at load\" behind an action means as soon as the package is loaded; \
                              \"actions < 15\" means that the package does fewer than 15 kinds of things. The guide \
                              docs/writing-rules.md of PackGuard explains all of it.";

type Pick = Rc<dyn Fn(usize, &mut Window, &mut App)>;

/// Returns how strong a rule is, in a word or two.
fn strength_text(points: u8) -> String {
    match points {
        0 => "strong".into(),
        points => some(points.into(), "point"),
    }
}

/// Returns what a mistake is and where, counted in lines of all rules together, as the rule's source shows them.
fn mistake_text(problem: &Problem) -> String {
    format!("Line {}: {}.", problem.line, clean(&problem.what))
}

/// Returns a line of the source of a rule fit to be shown, without the end of an endless one.
fn source_line(line: &str) -> String {
    let start: String = line.chars().take(LINE_MOST).collect();
    let more = if start.len() < line.len() { "…" } else { "" };
    clean(&start.replace('\t', "    ")) + more
}

/// Returns how many rules there are of each kind.
fn count_text(book: &RuleBook) -> String {
    let rules = book.entries().iter().filter(|entry| !entry.is_deleted);
    let rules: Vec<&Rule> = rules.map(|entry| &entry.rule).collect();
    if rules.is_empty() {
        return "No rules".into();
    }
    let off = rules.iter().filter(|rule| rule.off).count();
    let used = rules.iter().filter(|rule| !rule.off);
    let strong = used.filter(|rule| rule.points == 0).count();
    let weak = rules.len() - off - strong;
    format!(
        "{}: {strong} strong, {weak} weak, {off} off",
        some(rules.len(), "rule")
    )
}

/// Returns what the rules make of a package, in a word or two, with its colour.
fn outcome_text(outcome: &Result<Findings, String>) -> (String, Fate) {
    match outcome {
        Err(_) => ("Not read".into(), Fate::Failed),
        Ok(found) if found.flagged => ("Flagged".into(), Fate::Malicious),
        Ok(found) if found.matched.is_empty() => ("No rule matches".into(), Fate::Queued),
        Ok(found) => (
            format!("{} of {POINTS_LIMIT} points", found.points),
            Fate::Flagged,
        ),
    }
}

/// Returns how a try went, in one line.
fn try_text(trying: &Trying) -> String {
    let count = |wanted: fn(&Findings) -> bool| {
        let read = trying
            .found
            .iter()
            .filter_map(|it| it.outcome.as_ref().ok());
        read.filter(|found| wanted(found)).count()
    };
    let flagged = count(|found| found.flagged);
    let others = count(|found| !found.flagged && !found.matched.is_empty());
    let unread = trying.found.iter().filter(|it| it.outcome.is_err()).count();
    let mut text = format!(
        "{flagged} of {} flagged, {others} with matches that are not enough",
        some(trying.found.len(), "package")
    );
    if unread > 0 {
        text += &format!(", {unread} not read");
    }
    text + "."
}

/// Makes a name above something that can be changed.
fn labeled(name: &'static str, content: impl IntoElement) -> Div {
    div()
        .flex_1()
        .min_w(px(200.0))
        .flex()
        .flex_col()
        .gap(px(4.0))
        .child(heading(name))
        .child(content)
}

/// Makes a line of controls that breaks where it has to.
fn row() -> Div {
    div().flex().flex_wrap().items_center().gap(px(8.0))
}

/// Makes red text for what is wrong.
fn wrong(text: impl Into<gpui::SharedString>) -> Div {
    note(text).text_color(text_color(Fate::Malicious))
}

impl PackGuard {
    /// Draws the page of rules. Only the lines in sight are made, so that hundreds of rules stay smooth.
    pub(crate) fn rules_page(&self, cx: &mut Context<Self>) -> AnyElement {
        let lines = list(
            self.rules.list.clone(),
            cx.processor(|this, index: usize, _, cx| this.rules_line(index, cx)),
        );
        page_frame()
            .child(
                div()
                    .relative()
                    .size_full()
                    .flex()
                    .flex_col()
                    .child(
                        div()
                            .flex_1()
                            .min_h_0()
                            .overflow_hidden()
                            .on_scroll(cx.listener(|this, event: &ScrollEvent, window, _| {
                                let list = &this.rules.list;
                                let offset = list.scroll_px_offset_for_scrollbar();
                                let most = list.max_offset_for_scrollbar();
                                this.wheel(Scroller::Page, event, offset, most, window);
                            }))
                            .child(
                                lines
                                    .size_full()
                                    .relative()
                                    .top(px(self.pull.of(Scroller::Page))),
                            ),
                    )
                    .children(self.rules_foot(cx)),
            )
            .into_any_element()
    }

    /// Draws one line of the page.
    fn rules_line(&mut self, index: usize, cx: &mut Context<Self>) -> AnyElement {
        let content = match self.rules.lines.get(index) {
            Some(Line::Head) => return self.rules_head(cx),
            Some(Line::Tried(at)) => {
                let trying = self.rules.trying.as_ref();
                trying
                    .and_then(|trying| trying.found.get(*at))
                    .map(tried_card)
            }
            Some(Line::Nothing(text)) => Some(card().child(note(*text)).into_any_element()),
            Some(Line::Group(name, count)) => {
                let text = format!("{} ({})", clean(name), some(*count, "rule"));
                Some(div().pt(px(6.0)).child(heading(text)).into_any_element())
            }
            Some(Line::Rule(at)) => self.rule_line(*at, cx),
            None => None,
        };
        div()
            .w_full()
            .px(px(20.0))
            .pb(px(8.0))
            .children(content)
            .into_any_element()
    }

    /// Draws a rule: a line, or everything that can be changed when it is open.
    fn rule_line(&self, index: usize, cx: &mut Context<Self>) -> Option<AnyElement> {
        let open = self.rules.open.as_ref();
        match open.filter(|open| open.index == index) {
            Some(open) => self.open_card(open, cx),
            None => self.rule_row(index, cx),
        }
    }

    /// Draws the upper part of the page: the file, what can be done with its rules, and the try that is shown.
    fn rules_head(&self, cx: &mut Context<Self>) -> AnyElement {
        let rules = &self.rules;
        let folder = rules.file.as_ref().and_then(|file| file.parent());
        let name = rules
            .file
            .as_deref()
            .map_or_else(|| "none".into(), file_name);
        let state = match (&rules.problem, &rules.book) {
            (Some(problem), _) => Some(wrong(clean(problem))),
            (None, Some(book)) => Some(note(count_text(book))),
            (None, None) if rules.is_opening() => Some(note("Reading the file…")),
            _ => Some(note("Choose the malware file whose rules you want to see.")),
        };
        let file = div()
            .flex()
            .items_center()
            .gap(px(8.0))
            .child(note("Malware file").flex_none())
            .child(
                div()
                    .flex_none()
                    .max_w(px(260.0))
                    .truncate()
                    .font_weight(FontWeight::MEDIUM)
                    .child(name),
            )
            .child(
                note(folder.map_or_else(String::new, |folder| folder.display().to_string()))
                    .flex_1()
                    .min_w_0()
                    .truncate(),
            )
            .child(quiet_button(
                "choose rules file",
                "Choose…",
                cx.listener(|this, _: &ClickEvent, _, cx| this.pick_rules_file(cx)),
            ));
        let texts = row()
            .gap(px(4.0))
            .children(state.map(|state| state.flex_1().min_w(px(200.0))))
            .when(rules.book.is_some(), |line| {
                line.child(quiet_button(
                    "read rules",
                    "Read a text file…",
                    cx.listener(|this, _: &ClickEvent, _, cx| this.pick_rules_text(cx)),
                ))
                .child(quiet_button(
                    "write rules",
                    "Write a text file…",
                    cx.listener(|this, _: &ClickEvent, _, cx| this.export_rules(cx)),
                ))
            });
        let body = match &rules.trying {
            Some(trying) => Some(self.try_card(trying, cx)),
            None => rules.book.as_ref().map(|_| self.rules_actions(cx)),
        };
        div()
            .w_full()
            .p(px(20.0))
            .pb(px(12.0))
            .flex()
            .flex_col()
            .gap(px(12.0))
            .child(div().flex().child(self.tools(cx)))
            .child(note(INTRO))
            .child(card().child(file).child(texts))
            .children(body)
            .into_any_element()
    }

    /// Draws the search and the buttons that add rules and try them.
    fn rules_actions(&self, cx: &mut Context<Self>) -> AnyElement {
        let can_try = self.rules.can_try();
        let try_on = |id: &'static str, text: &'static str, files: bool, cx: &mut Context<Self>| {
            let listener = cx.listener(move |this, _: &ClickEvent, _, cx| this.pick_try(files, cx));
            button(
                id,
                text,
                Tone::Plain,
                can_try.then(|| press(listener)).flatten(),
            )
        };
        let last = self.rules.tried_last.first().map(|path| file_name(path));
        row()
            .child(
                div()
                    .flex_1()
                    .min_w(px(170.0))
                    .max_w(px(300.0))
                    .child(self.rules.search.clone()),
            )
            .child(button(
                "new rule",
                "New rule",
                Tone::Plain,
                press(cx.listener(|this, _: &ClickEvent, _, cx| this.add_rule(None, cx))),
            ))
            .child(try_on("try folder", "Try a folder…", false, cx))
            .child(try_on("try files", "Try .tgz files…", true, cx))
            .children(last.filter(|_| can_try).map(|name| {
                quiet_button(
                    "try again",
                    format!("Again on {name}"),
                    cx.listener(|this, _: &ClickEvent, _, cx| {
                        this.try_rules(this.rules.tried_last.clone(), cx);
                    }),
                )
                .max_w(px(240.0))
                .truncate()
            }))
            .into_any_element()
    }

    /// Draws what the rules are tried on, how far that is, and how it went.
    fn try_card(&self, trying: &Trying, cx: &mut Context<Self>) -> AnyElement {
        let target = match trying.paths.as_slice() {
            [one] => one.display().to_string(),
            several => some(several.len(), "file"),
        };
        let done = trying.found.len();
        let text = match (&trying.result, trying.total) {
            (None, 0) => note("Looking for packages…"),
            (None, total) => note(format!("{done} of {}", some(total, "package"))),
            (Some(Err(message)), _) if done == 0 => wrong(clean(message)),
            (Some(Err(message)), _) => wrong(format!("{} {}", try_text(trying), clean(message))),
            (Some(Ok(())), _) => note(try_text(trying)),
        };
        let is_running = trying.result.is_none();
        let share = done as f32 / trying.total.max(1) as f32;
        let paths = trying.paths.clone();
        let buttons = row()
            .child(button(
                "back to rules",
                "Back to the rules",
                Tone::Plain,
                press(cx.listener(|this, _: &ClickEvent, _, cx| this.close_try(cx))),
            ))
            .when(is_running, |row| {
                row.child(button(
                    "stop try",
                    "Stop",
                    Tone::Danger,
                    press(cx.listener(|this, _: &ClickEvent, _, cx| this.stop_try(cx))),
                ))
            })
            .when(!is_running, |row| {
                row.child(quiet_button(
                    "try the same",
                    "Try again",
                    cx.listener(move |this, _: &ClickEvent, _, cx| {
                        this.try_rules(paths.clone(), cx);
                    }),
                ))
            });
        card()
            .child(
                div()
                    .truncate()
                    .font_weight(FontWeight::MEDIUM)
                    .child(if is_running {
                        format!("Trying the rules on {target}")
                    } else {
                        format!("Tried on {target}")
                    }),
            )
            .child(text)
            .when(is_running, |card| card.child(progress_bar(share, ink())))
            .child(note(
                "Only the rules are tried here, with every change and without the counts of the malware file.",
            ))
            .child(buttons)
            .into_any_element()
    }

    /// Draws the switch of a rule.
    fn rule_switch(&self, index: usize, rule: &Rule, cx: &mut Context<Self>) -> AnyElement {
        let on = !rule.off;
        let flip = cx.listener(move |this, _: &ClickEvent, _, cx| this.switch_rule(index, cx));
        let knob = self.slid(&format!("rule {index}"), f32::from(u8::from(on)));
        switch(
            "in use",
            format!("Use {}", rule.name),
            on,
            knob,
            press(flip),
        )
        .into_any_element()
    }

    /// Draws a rule in one line, with a mistake below it. A press on it opens the rule.
    fn rule_row(&self, index: usize, cx: &mut Context<Self>) -> Option<AnyElement> {
        let book = self.rules.book.as_ref()?;
        let entry = book.entries().get(index)?;
        let rule = &entry.rule;
        let is_deleted = entry.is_deleted;
        let mistake = self.rules.mistake.as_ref();
        let mistake = mistake.filter(|(wrong, _)| *wrong == index);
        let name = if rule.name.trim().is_empty() {
            "(no name)".into()
        } else {
            clean(&rule.name)
        };
        let mark = match (is_deleted, book.is_rule_changed(index)) {
            (true, _) => Some("deleted when you save"),
            (false, true) => Some("not saved"),
            _ => None,
        };
        let about = Some(clean(&rule.about)).filter(|about| !about.trim().is_empty());
        let said = div()
            .flex_1()
            .min_w_0()
            .flex()
            .flex_col()
            .child(
                div()
                    .flex()
                    .gap(px(8.0))
                    .child(
                        div()
                            .min_w_0()
                            .truncate()
                            .font_weight(FontWeight::MEDIUM)
                            .when(is_deleted || rule.off, |name| name.text_color(soft()))
                            .when(is_deleted, |name| name.line_through())
                            .child(name),
                    )
                    .children(mark.map(|mark| note(mark).flex_none().text_color(ink()))),
            )
            .child(note(about.unwrap_or_else(|| "Says nothing about itself.".into())).truncate())
            .children(mistake.map(|(_, problem)| wrong(mistake_text(problem))));
        let line = div()
            .id(("rule", index))
            .px(px(14.0))
            .py(px(6.0))
            .rounded(px(14.0))
            .relative()
            .child(glass(PanelStyle::card(14.0)))
            .flex()
            .items_center()
            .gap(px(12.0));
        if is_deleted {
            let back = cx.listener(move |this, _: &ClickEvent, _, cx| this.delete_rule(index, cx));
            let line = line.child(said);
            return Some(
                line.child(quiet_button("put back", "Put back", back))
                    .into_any_element(),
            );
        }
        let open = cx.listener(move |this, _: &ClickEvent, _, cx| {
            this.open_rule(Some(index), cx);
        });
        let opener = reachable(div().id("open rule"))
            .role(gpui::Role::Button)
            .aria_label(format!("Change {}", rule.name))
            .flex_1()
            .min_w_0()
            .rounded(px(10.0))
            .px(px(4.0))
            .flex()
            .items_center()
            .gap(px(12.0))
            .cursor_pointer()
            .hover(|line| line.bg(rgba(0xffffff14)))
            .on_click(open)
            .child(said)
            .child(
                div()
                    .flex_none()
                    .w(px(66.0))
                    .text_color(if rule.points == 0 { ink() } else { soft() })
                    .child(strength_text(rule.points)),
            );
        Some(
            line.child(self.rule_switch(index, rule, cx))
                .child(opener)
                .into_any_element(),
        )
    }

    /// Draws everything that can be changed about the open rule.
    fn open_card(&self, open: &OpenRule, cx: &mut Context<Self>) -> Option<AnyElement> {
        let index = open.index;
        let rule = self.rules.open_rule()?;
        let mistake = self.rules.mistake.as_ref();
        let mistake = mistake.filter(|(wrong, _)| *wrong == index);
        let head = div()
            .flex()
            .items_center()
            .gap(px(8.0))
            .child(self.rule_switch(index, rule, cx))
            .child(note(if rule.off {
                "Off: kept, but not used"
            } else {
                "In use"
            }))
            .child(div().flex_1())
            .child(quiet_button(
                "copy rule",
                "Copy",
                cx.listener(move |this, _: &ClickEvent, _, cx| this.add_rule(Some(index), cx)),
            ))
            .child(self.hold_button("delete rule", "Hold to delete", Held::Rule(index), cx))
            .child(quiet_button(
                "close rule",
                "Close",
                cx.listener(|this, _: &ClickEvent, _, cx| this.open_rule(None, cx)),
            ));
        let on_pick = self.pick(cx, |this, points, cx| {
            this.edit_rule(|rule| rule.points = points as u8, cx);
        });
        let strength = segments(
            STRENGTH,
            &STRENGTHS,
            54.0,
            rule.points.into(),
            self.knob(STRENGTH),
            Some(on_pick),
        );
        let strength_note = if rule.points == 0 {
            "Flags a package alone, so it should match no harmless one.".to_owned()
        } else {
            format!(
                "Gives {}. A package is flagged from {POINTS_LIMIT} points on.",
                some(rule.points.into(), "point")
            )
        };
        let texts = rule
            .texts
            .iter()
            .zip(&open.texts)
            .enumerate()
            .map(|(at, (text, fields))| self.text_part(at, text, fields, cx))
            .collect::<Vec<_>>();
        let add_text = button(
            "add text",
            "Add a text",
            Tone::Plain,
            press(cx.listener(|this, _: &ClickEvent, _, cx| this.add_rule_text(cx))),
        );
        Some(
            card()
                .id(("open", index))
                .gap(px(12.0))
                .child(head)
                .children(mistake.map(|(_, problem)| wrong(mistake_text(problem))))
                .child(
                    row()
                        .gap(px(12.0))
                        .child(labeled("Name", open.name.clone()))
                        .child(labeled("Group", open.group.clone())),
                )
                .child(labeled("What it finds", open.about.clone()))
                .child(labeled("Strength", div().flex().child(strength)).child(note(strength_note)))
                .child(heading("Texts to look for"))
                .children(texts)
                .child(div().flex().child(add_text))
                .child(self.condition_part(open, rule, cx))
                .child(self.source_part(open))
                .into_any_element(),
        )
    }

    /// Makes what a choice between several values calls.
    fn pick(
        &self,
        cx: &mut Context<Self>,
        take: impl Fn(&mut Self, usize, &mut Context<Self>) + 'static,
    ) -> Pick {
        let view = cx.entity();
        Rc::new(move |index, _, cx| view.update(cx, |this, cx| take(this, index, cx)))
    }

    /// Draws one text of the open rule: its name, what it is, how that is meant, and where it is looked for.
    fn text_part(
        &self,
        at: usize,
        text: &RuleText,
        fields: &TextFields,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let kind = text.kind as usize;
        let place = text.place as usize;
        let same = f32::from(u8::from(text.nocase));
        let [kind_name, place_name, case_name] =
            ["kind", "place", "case"].map(|part| format!("{part} {at}"));
        let kind_knob = self.slid(&kind_name, kind as f32);
        let place_knob = self.slid(&place_name, place as f32);
        let case_knob = self.slid(&case_name, same);
        let on_kind = self.pick(cx, move |this, index, cx| {
            this.slide(kind_name.clone(), kind as f32, index as f32);
            this.set_text_kind(at, TextKind::ALL[index], cx);
        });
        let on_place = self.pick(cx, move |this, index, cx| {
            this.slide(place_name.clone(), place as f32, index as f32);
            this.edit_rule(|rule| rule.texts[at].place = Place::ALL[index], cx);
        });
        let nocase = switch(
            "both cases",
            "Capital and small letters are the same",
            text.nocase,
            case_knob,
            press(cx.listener(move |this, _: &ClickEvent, _, cx| {
                this.slide(case_name.clone(), same, 1.0 - same);
                this.edit_rule(|rule| rule.texts[at].nocase = !rule.texts[at].nocase, cx);
            })),
        );
        let help = match text.kind {
            TextKind::Plain => None,
            TextKind::Codes => Some(
                "In it, \\n is a line break, \\t a tab, \\x41 the byte 41, \\\\ a backslash and \\\" a quote.",
            ),
            TextKind::Pattern => Some(
                "In it, . is any sign, [a-z] one of these, (a|b) one or the other, + once or more, * any number of \
                 times, ? once or not, and \\. a dot.",
            ),
        };
        div()
            .id(("text", at))
            .p(px(10.0))
            .rounded(px(12.0))
            .bg(rgba(0xffffff0a))
            .flex()
            .flex_col()
            .gap(px(8.0))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(6.0))
                    .child(div().font_family(MONO).text_color(soft()).child("$"))
                    .child(div().flex_none().w(px(120.0)).child(fields.name.clone()))
                    .child(div().flex_1().min_w_0().child(fields.value.clone()))
                    .child(quiet_button(
                        "remove text",
                        "Remove",
                        cx.listener(move |this, _: &ClickEvent, _, cx| {
                            this.remove_rule_text(at, cx);
                        }),
                    )),
            )
            .child(
                row()
                    .child(segments(
                        "how it is meant",
                        &KINDS,
                        88.0,
                        kind,
                        kind_knob,
                        Some(on_kind),
                    ))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .gap(px(6.0))
                            .child(nocase)
                            .child(note("Capital and small letters are the same")),
                    ),
            )
            .child(div().flex().child(segments(
                "where to look",
                &PLACES,
                104.0,
                place,
                place_knob,
                Some(on_place),
            )))
            .child(note(match help {
                Some(help) => format!("{} {help}", PLACE_HELP[place]),
                None => PLACE_HELP[place].into(),
            }))
            .into_any_element()
    }

    /// Makes a small button that puts a word into the condition.
    fn word_button(
        &self,
        id: impl Into<gpui::ElementId>,
        text: String,
        word: String,
        joins: bool,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let insert = cx.listener(move |this, _: &ClickEvent, window, cx| {
            this.insert_in_condition(&word, joins, window, cx);
        });
        button(id, text, Tone::Plain, press(insert))
            .h(px(30.0))
            .px(px(11.0))
            .text_size(px(14.0))
    }

    /// Draws the condition of the open rule with the words that can be put into it, and what its actions are.
    fn condition_part(
        &self,
        open: &OpenRule,
        rule: &Rule,
        cx: &mut Context<Self>,
    ) -> impl IntoElement {
        let named = rule.texts.iter().filter(|text| !text.name.is_empty());
        let named: Vec<String> = named.map(|text| format!("${}", text.name)).collect();
        let words = JOINTS
            .iter()
            .filter(|(_, word, _)| !word.ends_with("of them") || !named.is_empty())
            .map(|(text, word, joins)| {
                self.word_button(*word, (*text).into(), (*word).into(), *joins, cx)
                    .into_any_element()
            })
            .collect::<Vec<_>>();
        let names = named
            .iter()
            .enumerate()
            .map(|(at, name)| {
                self.word_button(("text name", at), clean(name), name.clone(), true, cx)
                    .into_any_element()
            })
            .collect::<Vec<_>>();
        let said = rules::actions_in(&rule.condition)
            .into_iter()
            .map(|(name, text)| format!("{name} {text}"))
            .collect::<Vec<_>>();
        let is_picking = open.menu.as_ref().is_some_and(|menu| menu.is_open);
        let toggle = cx.listener(|this, event: &ClickEvent, window, cx| {
            this.toggle_actions(event.position(), window, cx);
        });
        labeled(
            "Condition",
            div().font_family(MONO).child(open.condition.clone()),
        )
        .gap(px(8.0))
        .child(
            row()
                .gap(px(4.0))
                .child(button(
                    "pick action",
                    if is_picking {
                        "Hide the actions"
                    } else {
                        "Add an action…"
                    },
                    Tone::Plain,
                    press(toggle),
                ))
                .children(names)
                .children(words),
        )
        .children((!said.is_empty()).then(|| note(format!("Here {}.", said.join("; ")))))
        .child(note(CONDITION_HELP))
    }

    /// Draws the menu with what a package can do, in words, growing out of the button that opened it. A press puts the
    /// action into the condition.
    pub(crate) fn action_menu(
        &self,
        window: &Window,
        cx: &mut Context<Self>,
    ) -> Option<AnyElement> {
        const WIDE: f32 = 520.0;
        const TALL: f32 = 316.0;
        let open = self.rules.open.as_ref().filter(|_| self.shows_rules())?;
        let menu = open.menu.as_ref()?;
        let view = window.viewport_size().map(f32::from);
        let left = PANEL_WIDTH + 2.0 * EDGE;
        let x = (f32::from(menu.origin.x) - 60.0).min(view.width - WIDE - EDGE);
        let y = (f32::from(menu.origin.y) + 22.0).min(view.height - TALL - EDGE);
        let wanted = open.search.read(cx).text().trim().to_lowercase();
        let known = self.rules.actions.iter().map(|name| {
            let text = actions::text(name).unwrap_or("is not known to this version of the app");
            (name.clone(), text)
        });
        let lines = known
            .filter(|(name, text)| name.contains(&wanted) || text.contains(&wanted))
            .enumerate()
            .map(|(at, (name, text))| {
                let word = name.clone();
                let insert = cx.listener(move |this, _: &ClickEvent, window, cx| {
                    this.insert_in_condition(&word, true, window, cx);
                });
                reachable(div().id(("action", at)))
                    .role(gpui::Role::Button)
                    .aria_label(text)
                    .flex_none()
                    .px(px(10.0))
                    .py(px(2.0))
                    .rounded(px(8.0))
                    .flex()
                    .gap(px(12.0))
                    .cursor_pointer()
                    .hover(|line| line.bg(rgba(0xffffff21)))
                    .on_click(insert)
                    .child(div().flex_1().min_w_0().truncate().child(text))
                    .child(
                        div()
                            .flex_none()
                            .font_family(MONO)
                            .text_size(px(12.5))
                            .text_color(soft())
                            .child(clean(&name)),
                    )
            })
            .collect::<Vec<_>>();
        let is_empty = lines.is_empty();
        let is_typing = open.search.focus_handle(cx).is_focused(window);
        let edge = rgba(if is_typing { 0xc0c5cdff } else { 0xffffff1f });
        let content = div()
            .id("menu of actions")
            .occlude()
            .size_full()
            .p(px(14.0))
            .flex()
            .flex_col()
            .gap(px(8.0))
            .child(note(
                "What a package does. A press puts it into the condition where the cursor is.",
            ))
            .child(
                div()
                    .relative()
                    .child(growing(menu, move |bounds, scale, window| {
                        let style = PanelStyle::well(12.0 * scale);
                        paint_panel(window, bounds, PanelStyle { scale, ..style });
                        let edge = outline(bounds, edge, BorderStyle::Solid);
                        window.paint_quad(edge.corner_radii(px(12.0 * scale)));
                    }))
                    .child(open.search.clone()),
            )
            .child(
                div()
                    .id("actions")
                    .flex_1()
                    .min_h_0()
                    .overflow_y_scroll()
                    .flex()
                    .flex_col()
                    .children(lines)
                    .when(is_empty, |lines| {
                        lines.child(note("No action has this text."))
                    }),
            );
        let grown = menu.grown.value.max(0.0);
        let mut style = PanelStyle::new(20.0, 7.0).opacity((grown * 3.0).min(1.0));
        style.tint[3] = 0.6;
        Some(
            div()
                .absolute()
                .left(px(x.max(left)))
                .top(px(y.max(EDGE)))
                .w(px(WIDE))
                .h(px(TALL))
                .child(grow(content, style, menu.origin, grown))
                .into_any_element(),
        )
    }

    /// Shows the open rule as the file has it, with its lines counted as in the messages and the wrong one marked.
    fn source_part(&self, open: &OpenRule) -> impl IntoElement + use<> {
        let index = open.index;
        let book = self.rules.book.as_ref();
        let entry = book.and_then(|book| Some((book, book.entries().get(index)?)));
        let mistake = self.rules.mistake.as_ref();
        let wrong = mistake
            .filter(|(own, _)| *own == index)
            .map(|(_, problem)| problem.line);
        let lines = entry.map(|(book, entry)| {
            let first = book.line_of(index);
            let lines = entry.written().lines().enumerate();
            lines
                .map(|(at, line)| {
                    let number = first + at;
                    div()
                        .flex()
                        .gap(px(10.0))
                        .when(wrong == Some(number), |line| line.bg(rgb(0x4a2320)))
                        .child(
                            div()
                                .flex_none()
                                .w(px(38.0))
                                .text_color(rgb(0x9aa1ac))
                                .text_right()
                                .child(number.to_string()),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .min_h(px(18.0))
                                .child(source_line(line)),
                        )
                })
                .collect::<Vec<_>>()
        });
        labeled(
            "As the file has it",
            div()
                .p(px(10.0))
                .rounded(px(12.0))
                .bg(code_ground())
                .font_family(MONO)
                .text_size(px(12.5))
                .line_height(px(18.0))
                .children(lines.into_iter().flatten()),
        )
    }

    /// Draws the lower edge of the page while there is something to save, to answer or to put right.
    fn rules_foot(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        let rules = &self.rules;
        let least = if rules.failure.is_some() && rules.question.is_none() {
            relative(1.0)
        } else {
            px(220.0).into()
        };
        let foot = |text: Div, buttons: Vec<AnyElement>| {
            row()
                .flex_none()
                .px(px(20.0))
                .py(px(10.0))
                .border_t_1()
                .border_color(rgba(0xffffff1c))
                .justify_end()
                .child(text.flex_1().min_w(least))
                .children(buttons)
                .into_any_element()
        };
        if let Some(question) = &rules.question {
            let (text, buttons) = self.question_part(question, cx);
            return Some(foot(div().child(text), buttons));
        }
        let book = rules.book.as_ref().filter(|book| book.is_changed())?;
        let undo = quiet_button(
            "undo rules",
            "Undo all",
            cx.listener(|this, _: &ClickEvent, _, cx| {
                this.rules.question = Some(Question::Revert);
                cx.notify();
            }),
        );
        let can_save = rules.can_save();
        let save_as = cx.listener(|this, _: &ClickEvent, _, cx| this.save_rules_as(cx));
        let save = cx.listener(|this, _: &ClickEvent, _, cx| this.save_rules(cx));
        let mut buttons = vec![undo.into_any_element()];
        let changes = some(book.changes().max(1), "change");
        let text = if let Some(failure) = &rules.failure {
            let again = cx.listener(|this, _: &ClickEvent, _, cx| this.check_rules(cx));
            buttons.push(quiet_button("check again", "Check again", again).into_any_element());
            wrong(clean(failure))
        } else if let Some((index, problem)) = &rules.mistake {
            let index = *index;
            let show = cx.listener(move |this, _: &ClickEvent, _, cx| {
                this.open_rule(Some(index), cx);
            });
            buttons.push(quiet_button("show mistake", "Show it", show).into_any_element());
            let name = book.entries().get(index).map(|entry| &entry.rule.name);
            let name = clean(name.map_or("", |name| name.trim()));
            wrong(format!("Mistake in {name}. {}", mistake_text(problem)))
        } else if rules.is_saving() {
            note("Saving…")
        } else if can_save {
            note(format!("{changes} not saved yet.")).text_color(ink())
        } else {
            note(format!("{changes} not saved yet. Checking…")).text_color(ink())
        };
        buttons.push(
            button(
                "save rules as",
                "Save as…",
                Tone::Plain,
                can_save.then(|| press(save_as)).flatten(),
            )
            .into_any_element(),
        );
        buttons.push(
            button(
                "save rules",
                "Save",
                Tone::Main,
                can_save.then(|| press(save)).flatten(),
            )
            .into_any_element(),
        );
        Some(foot(text, buttons))
    }

    /// Returns what a question asks, with its answers.
    fn question_part(
        &self,
        question: &Question,
        cx: &mut Context<Self>,
    ) -> (String, Vec<AnyElement>) {
        let agree = |text: &'static str, tone: Tone, cx: &mut Context<Self>| {
            let agree = cx.listener(|this, _: &ClickEvent, window, cx| this.agree(window, cx));
            button("agree", text, tone, press(agree)).into_any_element()
        };
        let take = |id: &'static str, text: &'static str, adds: bool, cx: &mut Context<Self>| {
            let take = cx.listener(move |this, _: &ClickEvent, _, cx| {
                this.take_text_rules(adds, cx);
            });
            button(id, text, Tone::Plain, press(take)).into_any_element()
        };
        let (text, mut buttons, stay) = match question {
            Question::Open(file) => (
                format!(
                    "The changes to the rules are not saved. Open {} without them?",
                    file_name(file)
                ),
                vec![agree("Drop the changes", Tone::Danger, cx)],
                "Keep them",
            ),
            Question::Revert => (
                "Undo every change since the file was opened or saved?".into(),
                vec![agree("Undo all", Tone::Danger, cx)],
                "Keep them",
            ),
            Question::Close => (
                "The changes to the rules are not saved. Close the app without them?".into(),
                vec![agree("Close without saving", Tone::Danger, cx)],
                "Stay here",
            ),
            Question::Overwrite => (
                "Another program changed this file since it was opened. Put these rules in place of those it has now?"
                    .into(),
                vec![agree("Save anyway", Tone::Danger, cx)],
                "Not now",
            ),
            Question::Import(file, reading) => {
                let count = RuleBook::new((**reading).clone()).map_or(0, |it| it.entries().len());
                (
                    format!(
                        "{} has {}. Add them to those here, or take them in place of all that are here?",
                        file_name(file),
                        some(count, "rule")
                    ),
                    vec![
                        take("add rules", "Add", true, cx),
                        take("replace rules", "Replace all", false, cx),
                    ],
                    "Cancel",
                )
            }
        };
        let no = cx.listener(|this, _: &ClickEvent, _, cx| {
            this.rules.question = None;
            cx.notify();
        });
        buttons.push(quiet_button("no", stay, no).into_any_element());
        (text, buttons)
    }
}

/// Draws a package that rules were tried on: what they make of it, which ones match, and what the package does.
fn tried_card(tried: &Tried) -> AnyElement {
    let (outcome, fate) = outcome_text(&tried.outcome);
    let lines = match &tried.outcome {
        Err(message) => vec![wrong(clean(message))],
        Ok(found) => {
            let does: Vec<String> = found
                .actions
                .iter()
                .map(|name| actions::text(name).map_or_else(|| clean(name), str::to_owned))
                .collect();
            let does = if does.is_empty() {
                "Does nothing that rules can ask for.".into()
            } else {
                format!("The package {}.", does.join(", "))
            };
            let matched = (!found.matched.is_empty()).then(|| {
                let rules = found.matched.join(", ");
                note(format!("Matching: {}", clean(&rules))).text_color(ink())
            });
            matched.into_iter().chain([note(does)]).collect()
        }
    };
    card()
        .gap(px(2.0))
        .py(px(10.0))
        .child(
            div()
                .flex()
                .gap(px(8.0))
                .child(
                    div()
                        .min_w_0()
                        .truncate()
                        .font_weight(FontWeight::MEDIUM)
                        .child(tried.name.clone()),
                )
                .child(
                    div()
                        .flex_none()
                        .text_color(soft())
                        .child(tried.version.clone()),
                )
                .child(div().flex_1())
                .child(
                    div()
                        .flex_none()
                        .text_color(text_color(fate))
                        .child(outcome),
                ),
        )
        .children(lines)
        .into_any_element()
}
