use std::rc::Rc;

use gpui::{
    AnyElement, App, Bounds, ClickEvent, Context, Div, ExternalPaths, FontWeight, IntoElement,
    MouseButton, MouseDownEvent, Pixels, Render, Rgba, ScrollEvent, SharedString, Stateful, Window,
    canvas, div, prelude::*, px, rgb, rgba,
};
use packguard_core::options::{Command, Kind, OPTIONS, OptionInfo, Value};
use packguard_glass::{PanelStyle, paint_ground, paint_panel};

use crate::{
    MONO, SANS,
    app::{
        BAR_HEIGHT, EDGE, MODEL_PAGE, NEAR_FLAG, PANEL_WIDTH, PackGuard, Phase, STAGE2,
        Stage2State, TABS, VIEWS, View,
    },
    background,
    controls::{
        Tone, button, glass, heading, note, paint_highlight, quiet_button, segments, some, switch,
    },
    flow::{Fate, GATE_WIDTH},
    ink,
    intro::{Intro, mix},
    lively::{Scroller, elastic, fill_up},
    soft,
};

const PANEL_FLAGS: [&str; 12] = [
    "-n",
    NEAR_FLAG,
    "--script-rule",
    "--count-model",
    "--grammar",
    "--trace",
    "--script-model",
    "--fixed-names",
    "--word-points",
    "-x",
    "-b",
    "-B",
];
const PANEL_SEGMENTS: [&str; 3] = ["--clean", "-c", "-e"];

/// Returns a fate's colour for text, lighter than its point so that it stays readable on glass.
pub fn text_color(fate: Fate) -> Rgba {
    let [r, g, b] = fate.color().map(|part| part * 0.72 + 0.28);
    Rgba { r, g, b, a: 1.0 }
}

/// Returns the entry of a scan option in the core's table.
pub fn scan_option(flag: &str) -> &'static OptionInfo {
    OPTIONS
        .iter()
        .find(|info| info.command == Command::Scan && info.flag == flag)
        .expect("the table has every option the panel shows")
}

impl Render for PackGuard {
    /// Draws the window from back to front: the ground, the gates, the panels, the box, and the opening screen.
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        self.set_up(window, cx);
        self.advance(window, cx);
        let root = div()
            .size_full()
            .relative()
            .overflow_hidden()
            .track_focus(&self.focus)
            .on_key_down(cx.listener(Self::on_key))
            .capture_key_up(cx.listener(|this, _, _, cx| this.release_hold(cx)))
            .on_drop(cx.listener(|this, paths: &ExternalPaths, _, cx| {
                this.set_targets(paths.paths().to_vec(), cx);
            }))
            .bg(background())
            .font_family(SANS)
            .text_size(px(15.0))
            .line_height(px(20.0))
            .text_color(ink());
        if self.intro.as_ref().is_some_and(Intro::hides_app) {
            return root.children(self.opening(cx));
        }
        root.child(self.ground(cx))
            .when(self.view == View::Gates, |root| {
                root.child(self.gates(window, cx))
            })
            .child(self.run_panel(cx))
            .child(self.bar(cx))
            .children(self.page(cx))
            .children(self.action_menu(window, cx))
            .children(self.detail_box(window, cx))
            .children(self.notice_box(cx))
            .children(self.opening(cx))
    }
}

impl PackGuard {
    /// Covers the window with the opening screen, which takes clicks while it is in front.
    fn opening(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        let intro = self.intro.clone()?;
        let is_in_front = intro.is_in_front();
        let picture = canvas(
            |_, _, _| {},
            move |bounds, _, window, cx| intro.paint(bounds, window, cx),
        );
        Some(
            div()
                .absolute()
                .inset_0()
                .when(is_in_front, |cover| {
                    cover.occlude().on_mouse_down(
                        MouseButton::Left,
                        cx.listener(|this, _, _, cx| {
                            this.skip_intro();
                            cx.notify();
                        }),
                    )
                })
                .child(picture.size_full())
                .into_any_element(),
        )
    }

    /// Draws the shield behind the second gate that says what a finished scan came to.
    fn shield_part(&self, gate: f32, area: crate::flow::Area) -> Option<AnyElement> {
        let shield = self.shield.clone()?;
        let (text, color) = (shield.text.clone(), text_color(shield.fate));
        let left = gate + GATE_WIDTH / 2.0;
        let room = area.right - left;
        let tall = (room * 0.78).min(170.0);
        let picture = canvas(
            |_, _, _| {},
            move |bounds: Bounds<Pixels>, _, window, _| shield.paint(bounds, window),
        );
        Some(
            div()
                .absolute()
                .left(px(left))
                .w(px(room))
                .top(px((area.top + area.bottom - tall) / 2.0 - 20.0))
                .flex()
                .flex_col()
                .items_center()
                .gap(px(10.0))
                .child(picture.w(px(tall)).h(px(tall)))
                .child(
                    div()
                        .px(px(6.0))
                        .text_center()
                        .font_weight(FontWeight::MEDIUM)
                        .text_color(color)
                        .child(text),
                )
                .into_any_element(),
        )
    }

    /// Draws the ground with the points on it. A click on a point opens its box.
    fn ground(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let has_gates = self.view == View::Gates;
        let dots = if has_gates {
            self.flow.dots(self.picked)
        } else {
            Vec::new()
        };
        let picture = canvas(
            |_, _, _| {},
            move |bounds: Bounds<Pixels>, _, window, _| paint_ground(window, bounds, &dots),
        );
        div()
            .absolute()
            .inset_0()
            .child(picture.size_full())
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(|this, event: &MouseDownEvent, window, cx| {
                    this.focus.focus(window, cx);
                    let at = [f32::from(event.position.x), f32::from(event.position.y)];
                    match this
                        .flow
                        .package_at(at)
                        .filter(|_| this.view == View::Gates)
                    {
                        Some(row) => this.open_detail(row, event.position, cx),
                        None => this.close_detail(cx),
                    }
                }),
            )
    }

    /// Draws the gates with their counts, the names of what they stopped, and what to do when nothing is there.
    fn gates(&self, window: &Window, cx: &mut Context<Self>) -> impl IntoElement {
        let size = window.viewport_size();
        let (width, height) = (f32::from(size.width), f32::from(size.height));
        let area = crate::flow::Area::new(
            PANEL_WIDTH + 2.0 * EDGE,
            BAR_HEIGHT + 96.0,
            width - EDGE,
            height - 40.0,
        );
        let counts = self.counts;
        let style = PanelStyle::gate(GATE_WIDTH / 2.0);
        let gate = move |x: f32| {
            canvas(
                |_, _, _| {},
                move |bounds: Bounds<Pixels>, _, window, _| paint_panel(window, bounds, style),
            )
            .absolute()
            .left(px(x - GATE_WIDTH / 2.0))
            .top(px(area.top - 8.0))
            .w(px(GATE_WIDTH))
            .h(px(area.bottom - area.top + 16.0))
        };
        let caption = |x: f32, title: &'static str, lines: Vec<(String, Rgba)>| {
            div()
                .absolute()
                .left(px(x - 130.0))
                .top(px(BAR_HEIGHT + 22.0))
                .w(px(260.0))
                .flex()
                .flex_col()
                .items_center()
                .gap(px(2.0))
                .child(div().font_weight(FontWeight::BOLD).child(title))
                .child(
                    div().flex().gap(px(12.0)).text_size(px(14.0)).children(
                        lines
                            .into_iter()
                            .map(|(text, color)| div().text_color(color).child(text)),
                    ),
                )
        };
        let stage2_off = !self.settings.stage2;
        let first_gate = if self.is_light() {
            "Stage 1: model files"
        } else {
            "Stage 1: known malware"
        };
        let counted = |count: usize, what: &str, fate: Fate| {
            let color = if count > 0 { text_color(fate) } else { soft() };
            (format!("{count} {what}"), color)
        };
        let second = vec![
            (format!("{} in", counts.asked), soft()),
            counted(counts.malicious, "malicious", Fate::Malicious),
            counted(counts.flagged, "flagged", Fate::Flagged),
        ];
        let mut first = vec![
            (format!("{} in", counts.found), soft()),
            counted(counts.suspect, "flagged", Fate::Flagged),
        ];
        if counts.failed > 0 {
            first.push((
                format!("{} not judged", counts.failed),
                text_color(Fate::Failed),
            ));
        }
        let missed = counts.found.saturating_sub(counts.done());
        if self.phase == Phase::Cancelled && missed > 0 {
            first.push((format!("{missed} not scanned"), text_color(Fate::Queued)));
        }
        let mut passed = Vec::new();
        if counts.not_flagged > 0 {
            let text = format!("{} not flagged", counts.not_flagged);
            passed.push((text, text_color(Fate::NotFlagged)));
        }
        if counts.harmless > 0 || passed.is_empty() {
            passed.push(counted(counts.harmless, "harmless", Fate::Harmless));
        }
        div()
            .absolute()
            .inset_0()
            .child(gate(area.gates[0]))
            .child(gate(area.gates[1]))
            .child(caption(area.gates[0], first_gate, first))
            .child(caption(
                area.gates[1],
                if stage2_off {
                    "Stage 2: AI check (off)"
                } else {
                    "Stage 2: AI check"
                },
                second,
            ))
            .child(
                div()
                    .absolute()
                    .right(px(EDGE + 14.0))
                    .bottom(px(10.0))
                    .flex()
                    .gap(px(14.0))
                    .font_weight(FontWeight::MEDIUM)
                    .children(
                        passed
                            .into_iter()
                            .map(|(text, color)| div().text_color(color).child(text)),
                    ),
            )
            .when(self.flow.group() > 1, |gates| {
                gates.child(
                    div()
                        .absolute()
                        .left(px(PANEL_WIDTH + 2.0 * EDGE))
                        .bottom(px(10.0))
                        .child(note(format!(
                            "One plain point stands for up to {} packages",
                            self.flow.group()
                        ))),
                )
            })
            .children(self.shield_part(area.gates[1], area))
            .children(self.names(area.gates[0], cx))
            .children(self.middle_text(area.gates, height))
    }

    /// Writes the name of every stopped package that has room beside its point.
    fn names(&self, first_gate: f32, cx: &mut Context<Self>) -> Vec<AnyElement> {
        let stopped = self.flow.stopped();
        let mut last = [f32::MIN; 2];
        let mut names = Vec::new();
        for crate::flow::Stopped {
            package: row,
            gate,
            at: [x, y],
            fate,
        } in stopped
        {
            let room = if gate == 1 {
                x - first_gate - GATE_WIDTH
            } else {
                x - PANEL_WIDTH - 60.0
            };
            if y - last[gate] < 23.0 || room < 90.0 {
                continue;
            }
            last[gate] = y;
            let Some(package) = self.rows.get(row) else {
                continue;
            };
            let tint = if self.picked == Some(row) {
                [1.0, 1.0, 1.0, 0.24]
            } else {
                [0.04, 0.045, 0.06, 0.50]
            };
            let text = if package.version.is_empty() {
                package.name.clone()
            } else {
                format!("{}@{}", package.name, package.version)
            };
            names.push(
                div()
                    .id(("name", row))
                    .absolute()
                    .right(gpui::relative(1.0))
                    .mr(px(-(x - 14.0)))
                    .top(px(y - 11.0))
                    .h(px(22.0))
                    .max_w(px(room.min(330.0)))
                    .px(px(10.0))
                    .rounded(px(11.0))
                    .text_size(px(13.5))
                    .text_color(text_color(fate))
                    .cursor_pointer()
                    .child(glass(PanelStyle::control(11.0, tint)))
                    .hover(|name| name.text_color(ink()))
                    .on_click(cx.listener(move |this, event: &ClickEvent, _, cx| {
                        this.open_detail(row, event.position(), cx);
                    }))
                    .child(div().relative().truncate().child(text))
                    .into_any_element(),
            );
        }
        names
    }

    /// Says what is going on, between the two gates, while there are no points to look at.
    fn middle_text(&self, gates: [f32; 2], height: f32) -> Option<AnyElement> {
        let (title, text) = if let Some((name, done, total)) = &self.downloading {
            let share = if *total > 0 {
                format!("{} of {} KB", done / 1024, total / 1024)
            } else {
                format!("{} KB", done / 1024)
            };
            (format!("Downloading {name}"), share)
        } else if !self.rows.is_empty() {
            return None;
        } else if self.is_running() {
            match &self.loading {
                Some((share, step)) => (
                    format!("Loading references: {:.0}%", share * 100.0),
                    format!("{step}. This happens once; later scans start right away."),
                ),
                None => ("Looking for packages".into(), String::new()),
            }
        } else {
            let has_failed = matches!(self.notice, Some((_, true)));
            match self.phase {
                Phase::Cancelled | Phase::Finished if has_failed => (
                    "The scan failed".into(),
                    "The message in this window says why. Nothing was judged.".into(),
                ),
                Phase::Cancelled => ("Scan stopped".into(), "Nothing was judged yet.".into()),
                Phase::Finished => (
                    "No packages found".into(),
                    "The folder holds no package and no node_modules.".into(),
                ),
                _ => (
                    "What should be checked?".into(),
                    "Choose a project folder or type an npm name on the left, then press Scan. You can \
                     also drop folders here."
                        .into(),
                ),
            }
        };
        let room = gates[1] - gates[0] - GATE_WIDTH - 24.0;
        let wide = room.clamp(180.0, 380.0);
        Some(
            div()
                .absolute()
                .left(px((gates[0] + gates[1] - wide) / 2.0))
                .top(px(height / 2.0 - 40.0))
                .w(px(wide))
                .p(px(18.0))
                .child(glass(PanelStyle::new(22.0, 7.0)))
                .flex()
                .flex_col()
                .items_center()
                .gap(px(6.0))
                .child(
                    div()
                        .text_size(px(19.0))
                        .line_height(px(24.0))
                        .font_weight(FontWeight::BOLD)
                        .text_center()
                        .child(title),
                )
                .when(!text.is_empty(), |text_box| {
                    text_box.child(note(text).text_center())
                })
                .into_any_element(),
        )
    }

    /// Draws the bar with the parts of the app.
    fn bar(&self, cx: &mut Context<Self>) -> impl IntoElement {
        const TAB: f32 = 98.0;
        let knob = self.knob(TABS);
        let tabs = VIEWS.map(|(view, name)| {
            let near = 1.0 - (knob.middle() - view as usize as f32).abs();
            quiet_button(
                name,
                name,
                cx.listener(move |this, _: &ClickEvent, _, cx| this.show(view, cx)),
            )
            .role(gpui::Role::Tab)
            .aria_selected(self.view == view)
            .w(px(TAB))
            .h(px(32.0))
            .rounded(px(16.0))
            .font_weight(FontWeight::MEDIUM)
            .text_color(mix(soft(), rgb(0xffffff), near.clamp(0.0, 1.0)))
        });
        let highlight = canvas(
            |_, _, _| {},
            move |bounds: Bounds<Pixels>, _, window, _| {
                paint_highlight(bounds, TAB, knob, window);
            },
        );
        div()
            .absolute()
            .left(px(PANEL_WIDTH + 2.0 * EDGE))
            .right(px(EDGE))
            .top(px(EDGE))
            .flex()
            .justify_center()
            .child(
                div()
                    .relative()
                    .occlude()
                    .p(px(4.0))
                    .rounded(px(20.0))
                    .child(glass(PanelStyle::new(20.0, 6.0)))
                    .child(
                        div()
                            .relative()
                            .flex()
                            .child(highlight.absolute().inset_0())
                            .children(tabs),
                    ),
            )
    }

    /// Draws the page that lies over the ground, if the shown part has one.
    fn page(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        match self.view {
            View::Gates => None,
            View::List => Some(self.list_page(cx)),
            View::Advanced => Some(self.advanced_page(cx)),
            View::Setup => Some(self.setup_page(cx)),
            View::History => Some(self.history_page(cx)),
        }
    }

    /// Draws the panel where the user chooses what to scan and how.
    fn run_panel(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let is_light = self.is_light();
        let model = is_light.then(|| self.model_choice(cx));
        let switches = PANEL_FLAGS.map(|flag| self.option_row(flag, cx));
        let choices = PANEL_SEGMENTS.map(|flag| {
            div()
                .flex()
                .flex_col()
                .gap(px(4.0))
                .child(div().child(scan_option(flag).name))
                .child(self.option_control(scan_option(flag), 84.0, cx))
        });
        let stage2_row = self.switch_row(
            "Stage 2 (AI check)",
            switch(
                STAGE2,
                "Stage 2",
                self.settings.stage2,
                self.knob(STAGE2),
                Some(Box::new(cx.listener(|this, _: &ClickEvent, _, cx| {
                    this.press_stage2(cx);
                }))),
            ),
            None,
            self.stage2_note().filter(|_| self.settings.stage2),
        );
        let mode = self.option_control(scan_option("--mode"), 90.0, cx);
        let mut parts = vec![
            heading("What to scan").into_any_element(),
            self.target_buttons(cx).into_any_element(),
            self.target_text().into_any_element(),
            self.npm.clone().into_any_element(),
            heading("How to scan").mt(px(6.0)).into_any_element(),
            mode,
        ];
        parts.extend(model);
        parts.push(stage2_row.into_any_element());
        parts.extend(switches);
        parts.extend(choices.map(IntoElement::into_any_element));
        div()
            .absolute()
            .left(px(EDGE))
            .top(px(EDGE))
            .bottom(px(EDGE))
            .w(px(PANEL_WIDTH))
            .occlude()
            .child(glass(PanelStyle::new(24.0, 6.0)))
            .child(
                div()
                    .relative()
                    .size_full()
                    .flex()
                    .flex_col()
                    .child(
                        div()
                            .id("run panel")
                            .flex_1()
                            .min_h_0()
                            .overflow_y_scroll()
                            .track_scroll(&self.panel_scroll)
                            .on_scroll(cx.listener(|this, event: &ScrollEvent, window, _| {
                                let scroll = &this.panel_scroll;
                                let (offset, most) = (scroll.offset(), scroll.max_offset());
                                this.wheel(Scroller::Panel, event, offset, most, window);
                            }))
                            .px(px(18.0))
                            .pt(px(16.0))
                            .pb(px(10.0))
                            .flex()
                            .flex_col()
                            .child(elastic(parts, 9.0, self.pull.of(Scroller::Panel))),
                    )
                    .child(self.run_foot(cx)),
            )
    }

    /// Says why Stage 2 would not run although it is switched on.
    fn stage2_note(&self) -> Option<String> {
        match &self.stage2 {
            Stage2State::Installed { .. } => None,
            Stage2State::Installing { .. } => Some("Stage 2 is being set up.".to_owned()),
            _ => Some("Not installed yet: see Setup.".to_owned()),
        }
    }

    /// Draws the model files of light mode and its level of false alarms in the panel, with what the files mean for
    /// the options below.
    fn model_choice(&self, cx: &mut Context<Self>) -> AnyElement {
        div()
            .flex()
            .flex_col()
            .gap(px(4.0))
            .child(
                div()
                    .flex()
                    .items_center()
                    .justify_between()
                    .child(scan_option("--model").name)
                    .child(quiet_button(
                        "panel build",
                        "Build…",
                        cx.listener(|this, _: &ClickEvent, _, cx| {
                            this.page = MODEL_PAGE;
                            this.show(View::Advanced, cx);
                        }),
                    )),
            )
            .child(self.model_line(false, false, false, cx))
            .child(self.model_line(true, false, false, cx))
            .child(div().mt(px(4.0)).child(scan_option("--false-alarms").name))
            .child(self.option_control(scan_option("--false-alarms"), 38.0, cx))
            .child(
                note("Lower means fewer false alarms and less malware caught; 2 is the usual one.")
                    .text_size(px(12.5)),
            )
            .child(
                note("No references are needed. The model files decide the options below.")
                    .text_size(px(12.5)),
            )
            .into_any_element()
    }

    /// Draws the buttons that ask for folders. As long as nothing is chosen, the first of them is the next click.
    fn target_buttons(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let is_first_step = !self.is_running()
            && self.targets.is_empty()
            && self.npm.read(cx).text().trim().is_empty();
        div()
            .flex()
            .gap(px(8.0))
            .child(button(
                "pick project",
                "Project…",
                if is_first_step {
                    Tone::Main
                } else {
                    Tone::Plain
                },
                Some(Box::new(cx.listener(|this, _: &ClickEvent, _, cx| {
                    this.pick_targets(false, cx);
                }))),
            ))
            .child(button(
                "pick packages",
                "Packages…",
                Tone::Plain,
                Some(Box::new(cx.listener(|this, _: &ClickEvent, _, cx| {
                    this.pick_targets(true, cx);
                }))),
            ))
            .when(!self.targets.is_empty(), |row| {
                row.child(quiet_button(
                    "no folder",
                    "Clear",
                    cx.listener(|this, _: &ClickEvent, _, cx| {
                        this.targets.clear();
                        cx.notify();
                    }),
                ))
            })
    }

    /// Names the folders that were chosen.
    fn target_text(&self) -> impl IntoElement {
        let text = match self.targets.as_slice() {
            [] => "No folder chosen. A project's packages are found in its node_modules.".into(),
            [one] => one.display().to_string(),
            several => format!("{} folders", several.len()),
        };
        note(text).line_clamp(2)
    }

    /// Draws one line with an option's name, a field if it needs a number, and its switch.
    pub(crate) fn switch_row(
        &self,
        name: impl Into<SharedString>,
        control: impl IntoElement,
        field: Option<AnyElement>,
        problem: Option<String>,
    ) -> gpui::Div {
        div()
            .flex()
            .flex_col()
            .child(
                div()
                    .flex()
                    .items_center()
                    .min_h(px(32.0))
                    .gap(px(8.0))
                    .child(div().flex_1().min_w_0().child(name.into()))
                    .children(field.map(|field| div().w(px(74.0)).child(field)))
                    .child(control),
            )
            .children(problem.map(|problem| note(problem).text_size(px(12.5))))
    }

    /// Draws the row of a scan option that is a switch in the panel.
    fn option_row(&self, flag: &'static str, cx: &mut Context<Self>) -> AnyElement {
        let info = scan_option(flag);
        let reason = self
            .settings
            .options
            .unavailable(flag, self.has_benign)
            .map(str::to_owned);
        let is_light = self.is_light();
        let field = self
            .fields
            .get(flag)
            .filter(|_| {
                reason.is_none()
                    && matches!(
                        self.settings.options.value(flag),
                        Some(Value::Number(Some(_)))
                    )
            })
            .map(|field| field.clone().into_any_element());
        let problem = field
            .is_some()
            .then(|| self.number_problem(info.kind, self.fields[flag].read(cx).text()));
        let text = reason.filter(|_| !is_light).or(problem.flatten());
        self.switch_row(info.name, self.option_switch(info, cx), field, text)
            .into_any_element()
    }

    /// Draws the switch of a scan option, dimmed when the option cannot be used with the others.
    pub(crate) fn option_switch(
        &self,
        info: &'static OptionInfo,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let options = &self.settings.options;
        let blocked = options.unavailable(info.flag, self.has_benign).is_some();
        let on = match options.value(info.flag) {
            Some(Value::Switch(on)) => on,
            Some(Value::Number(value)) => value.is_some(),
            _ => false,
        };
        let flag = info.flag;
        let on_press = (!blocked).then(|| {
            let press = cx.listener(move |this: &mut Self, _: &ClickEvent, _, cx| {
                this.press_switch(flag, cx);
            });
            Box::new(press) as Box<dyn Fn(&ClickEvent, &mut Window, &mut App)>
        });
        switch(flag, info.name, on, self.knob(flag), on_press).into_any_element()
    }

    /// Draws the control of a scan option: a switch, segments, or a number field.
    pub(crate) fn option_control(
        &self,
        info: &'static OptionInfo,
        wide: f32,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let flag = info.flag;
        let wide = if flag == "--false-alarms" { 38.0 } else { wide };
        match info.kind {
            Kind::Segments(labels) => {
                let picked = match self.settings.options.value(flag) {
                    Some(Value::Segment(index)) => index,
                    _ => 0,
                };
                let view = cx.entity();
                let blocked = self
                    .settings
                    .options
                    .unavailable(flag, self.has_benign)
                    .is_some();
                let on_pick = Rc::new(move |index: usize, _: &mut Window, cx: &mut App| {
                    view.update(cx, |this, cx| {
                        this.set_option(flag, Value::Segment(index), cx);
                    });
                });
                let on_pick = (!blocked).then_some(on_pick as Rc<_>);
                segments(flag, labels, wide, picked, self.knob(flag), on_pick).into_any_element()
            }
            Kind::Number { .. } if flag != NEAR_FLAG => {
                let reason = self.settings.options.unavailable(flag, self.has_benign);
                div()
                    .w(px(130.0))
                    .when(reason.is_some(), |field| field.opacity(0.45))
                    .children(self.fields.get(flag).cloned())
                    .into_any_element()
            }
            _ => self.option_switch(info, cx),
        }
    }

    /// Makes the button that starts a scan. While one runs it is the loading bar, and a press on it stops the scan.
    fn scan_button(&self, can_start: bool, cx: &mut Context<Self>) -> Stateful<Div> {
        let is_running = self.is_running();
        let share = self.filling.value;
        let text = if is_running { "Stop" } else { "Scan" };
        let press = cx.listener(|this: &mut Self, _: &ClickEvent, _, cx| {
            if this.is_running() {
                this.cancel_scan(cx);
            } else {
                this.start_scan(cx);
            }
        });
        let press = (is_running || can_start)
            .then(|| Box::new(press) as Box<dyn Fn(&ClickEvent, &mut Window, &mut App)>);
        if !is_running && (share > 0.995 || !can_start) {
            return button("scan", text, Tone::Main, press);
        }
        let white = Rgba {
            a: 0.95,
            ..rgb(0xf2f5f2)
        };
        button("scan", text, Tone::Plain, press).child(fill_up(
            share,
            white,
            text,
            background(),
            15.0,
        ))
    }

    /// Draws the foot of the panel: the state of the references, progress, and the button that starts or stops.
    fn run_foot(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let problem = self.cannot_scan(cx);
        let state = match (&self.loading, self.loaded) {
            _ if self.is_light() => "Light mode: no references".to_owned(),
            (Some((share, step)), _) => format!("{step}: {:.0}%", share * 100.0),
            (None, Some((malware, 0))) => {
                format!("Ready: {malware} malware packages, no benign ones")
            }
            (None, Some((malware, benign))) => {
                format!("Ready: {malware} malware and {benign} benign packages")
            }
            _ => format!("References: {}", self.settings.references.label()),
        };
        let done = self.counts.done();
        let summary = match self.phase {
            Phase::Running(_) if self.counts.found > 0 => {
                Some(format!("{done} of {}", some(self.counts.found, "package")))
            }
            Phase::Finished if self.counts.found > 0 => {
                Some(format!("Finished: {}", some(self.counts.found, "package")))
            }
            Phase::Cancelled => Some(format!(
                "Stopped after {done} of {}",
                some(self.counts.found, "package")
            )),
            _ => None,
        };
        let action = self.scan_button(problem.is_none(), cx);
        div()
            .flex_none()
            .px(px(18.0))
            .pt(px(10.0))
            .pb(px(16.0))
            .border_t_1()
            .border_color(rgba(0xffffff1c))
            .flex()
            .flex_col()
            .gap(px(8.0))
            .child(note(state).text_size(px(12.5)))
            .children(summary.map(note))
            .children(
                problem
                    .filter(|_| !self.is_running())
                    .map(|problem| note(problem).text_size(px(12.5))),
            )
            .child(action.w_full())
    }

    /// Shows a message, or the first warning of a scan, at the lower edge.
    fn notice_box(&self, cx: &mut Context<Self>) -> Option<AnyElement> {
        let (text, is_problem) = match (&self.notice, self.warnings.as_slice()) {
            (Some((text, is_problem)), _) => (text.clone(), *is_problem),
            (None, []) => return None,
            (None, [one]) => (one.clone(), false),
            (None, [first, rest @ ..]) => (format!("{first} (and {} more)", rest.len()), false),
        };
        let close = cx.listener(|this: &mut Self, _: &ClickEvent, _, cx| {
            if this.notice.take().is_none() && !this.warnings.is_empty() {
                this.warnings.remove(0);
            }
            cx.notify();
        });
        let above = if self.shows_rules_foot() { 108.0 } else { 24.0 };
        let tint = if is_problem {
            [0.42, 0.10, 0.08, 0.66]
        } else {
            [0.15, 0.17, 0.21, 0.55]
        };
        Some(
            div()
                .absolute()
                .left(px(PANEL_WIDTH + 2.0 * EDGE))
                .right(px(EDGE))
                .bottom(px(EDGE + above))
                .flex()
                .justify_center()
                .child(
                    div()
                        .occlude()
                        .max_w(px(640.0))
                        .pl(px(18.0))
                        .pr(px(8.0))
                        .py(px(8.0))
                        .relative()
                        .child(glass(PanelStyle {
                            tint,
                            ..PanelStyle::new(20.0, 9.0)
                        }))
                        .flex()
                        .items_center()
                        .gap(px(12.0))
                        .child(div().min_w_0().child(text))
                        .child(quiet_button("close notice", "Close", close)),
                )
                .into_any_element(),
        )
    }

    /// Writes an option's flag in the font of code.
    pub(crate) fn flag_text(flag: &'static str) -> gpui::Div {
        div()
            .font_family(MONO)
            .text_size(px(12.5))
            .text_color(rgb(0x9aa1ac))
            .child(flag)
    }
}
