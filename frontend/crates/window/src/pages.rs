use std::rc::Rc;

use gpui::{
    AnyElement, App, ClickEvent, Context, Div, FontWeight, IntoElement, ScrollEvent, Window, div,
    prelude::*, px, uniform_list,
};
use packguard_core::{
    history::ScanRecord,
    options::{CleanMode, Command, Kind, LightView, OPTIONS, OptionInfo, Value},
    references::{FULL_NEEDS_BYTES, HALF_NEEDS_BYTES, ReferenceSet},
    tools::Training,
};
use packguard_glass::PanelStyle;

use crate::{
    MONO,
    app::{MODEL_PAGE, MOTION, PackGuard, RULES_PAGE, Stage2State, TOOL, Tool, fate_of},
    code_ground,
    controls::{
        Tone, button, glass, heading, note, progress_bar, quiet_button, segments, some, switch,
        title,
    },
    flow::Fate,
    ink,
    lively::{Held, Scroller, elastic},
    results::{code_rows, page_frame, verdict_text},
    rules::file_name,
    show::text_color,
    soft,
};

const TOOLS: [&str; 5] = ["Scan", "Calibrate", "Rules", "Light model", "Clean"];

type Press = Box<dyn Fn(&ClickEvent, &mut Window, &mut App)>;

/// Boxes a listener for the controls that may have none.
pub(crate) fn press(
    listener: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Option<Press> {
    Some(Box::new(listener))
}

/// Makes a glass box on a page for things that belong together.
pub(crate) fn card() -> Div {
    div()
        .relative()
        .p(px(16.0))
        .rounded(px(18.0))
        .child(glass(PanelStyle::card(18.0)))
        .flex()
        .flex_col()
        .gap(px(8.0))
}

/// Returns a number of bytes in GB with one decimal.
fn gigabytes(bytes: u64) -> String {
    format!("{:.1} GB", bytes as f64 / 1e9)
}

/// Returns a moment, given in seconds since 1970, as a date and time in UTC.
pub fn date_text(seconds: u64) -> String {
    let days = (seconds / 86_400) as i64 + 719_468;
    let era = days.div_euclid(146_097);
    let day_of_era = days.rem_euclid(146_097);
    let year_of_era =
        (day_of_era - day_of_era / 1_460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted + 2) / 5 + 1;
    let month = if shifted < 10 {
        shifted + 3
    } else {
        shifted - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    let (hour, minute) = (seconds / 3_600 % 24, seconds / 60 % 60);
    format!("{year}-{month:02}-{day:02} {hour:02}:{minute:02} UTC")
}

impl PackGuard {
    /// Makes a page that scrolls, and stretches when it is pulled past its ends.
    fn scrolling_page(
        &self,
        name: &'static str,
        content: Vec<AnyElement>,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        page_frame()
            .child(
                div()
                    .id(name)
                    .relative()
                    .size_full()
                    .overflow_y_scroll()
                    .track_scroll(&self.page_scroll)
                    .on_scroll(cx.listener(|this, event: &ScrollEvent, window, _| {
                        let scroll = &this.page_scroll;
                        let (offset, most) = (scroll.offset(), scroll.max_offset());
                        this.wheel(Scroller::Page, event, offset, most, window);
                    }))
                    .p(px(20.0))
                    .flex()
                    .flex_col()
                    .child(elastic(content, 12.0, self.pull.of(Scroller::Page))),
            )
            .into_any_element()
    }

    /// Draws the choice between the parts of the page with the scanner's commands.
    pub(crate) fn tools(&self, cx: &mut Context<Self>) -> AnyElement {
        let view = cx.entity();
        let on_pick = Rc::new(move |index: usize, _: &mut Window, cx: &mut App| {
            view.update(cx, |this, cx| {
                this.page = index;
                this.look_at_rules(cx);
                cx.notify();
            });
        });
        segments(
            TOOL,
            &TOOLS,
            100.0,
            self.page,
            self.knob(TOOL),
            Some(on_pick),
        )
        .into_any_element()
    }

    /// Draws the page with every option of the scanner, and its other commands.
    pub(crate) fn advanced_page(&self, cx: &mut Context<Self>) -> AnyElement {
        if self.page == RULES_PAGE {
            return self.rules_page(cx);
        }
        let mut content = vec![self.tools(cx)];
        match self.page {
            1 => content.extend(self.calibrate_part(cx)),
            MODEL_PAGE => content.extend(self.model_part(cx)),
            4 => content.extend(self.clean_part(cx)),
            _ => content.extend(self.scan_part(cx)),
        }
        self.scrolling_page("advanced", content, cx)
    }

    /// Lists every option of a scan with its explanation, those the user sets first.
    fn scan_part(&self, cx: &mut Context<Self>) -> Vec<AnyElement> {
        let mut content = vec![
            note("Every option of packguard scan. They start at the scanner's defaults for the mode.")
                .into_any_element(),
            div()
                .flex()
                .child(button(
                    "defaults",
                    "Back to the defaults",
                    Tone::Plain,
                    press(cx.listener(|this, _: &ClickEvent, _, cx| this.restore_defaults(cx))),
                ))
                .into_any_element(),
        ];
        let options = || OPTIONS.iter().filter(|info| info.command == Command::Scan);
        let mut own = card();
        for info in options().filter(|info| info.handled.is_none() || info.flag == "-B") {
            let control = self.scan_control(info, cx);
            let reason = self
                .settings
                .options
                .unavailable(info.flag, self.has_benign);
            let problem = self.fields.get(info.flag).and_then(|field| {
                let is_off = info.flag == crate::app::NEAR_FLAG
                    && self.settings.options.ast_threshold.is_none();
                self.number_problem(info.kind, field.read(cx).text())
                    .filter(|_| !is_off)
            });
            own = own.child(option_line(info, control, reason, problem));
        }
        content.push(own.into_any_element());
        content.push(heading("Set elsewhere in the app").into_any_element());
        let mut others = card();
        for info in options().filter(|info| info.handled.is_some() && info.flag != "-B") {
            let by = note(format!("Set by {}", info.handled.unwrap_or_default()));
            let by = by.w(px(260.0)).into_any_element();
            others = others.child(option_line(info, by, None, None));
        }
        content.push(others.into_any_element());
        content
    }

    /// Draws the control of a scan option on the page: as in the panel, plus the field of the AST view and the files
    /// of a calibration and a model.
    fn scan_control(&self, info: &'static OptionInfo, cx: &mut Context<Self>) -> AnyElement {
        if info.flag == "--model" {
            let blocked = self.settings.options.unavailable(info.flag, true).is_some();
            return div()
                .w(px(300.0))
                .flex()
                .flex_col()
                .gap(px(2.0))
                .child(self.model_line(false, blocked, true, cx))
                .child(self.model_line(true, blocked, true, cx))
                .into_any_element();
        }
        if info.kind == Kind::Path {
            let flag = info.flag;
            let file = match self.settings.options.value(flag) {
                Some(Value::Path(file)) => file,
                _ => None,
            };
            let blocked = self
                .settings
                .options
                .unavailable(flag, self.has_benign)
                .is_some();
            let name = file.as_ref().map_or_else(
                || "none".to_owned(),
                |file| {
                    let name = file.file_name().unwrap_or_default();
                    name.to_string_lossy().into_owned()
                },
            );
            return div()
                .flex()
                .items_center()
                .gap(px(8.0))
                .child(note(name).max_w(px(160.0)).truncate())
                .when(blocked, |line| {
                    line.child(button(flag, "Choose…", Tone::Plain, None))
                })
                .when(!blocked, |line| {
                    line.child(quiet_button(
                        flag,
                        "Choose…",
                        cx.listener(|this, _: &ClickEvent, _, cx| this.pick_calibration(cx)),
                    ))
                })
                .when(file.is_some() && !blocked, |line| {
                    line.child(quiet_button(
                        info.name,
                        "Clear",
                        cx.listener(move |this, _: &ClickEvent, _, cx| {
                            this.set_option(flag, Value::Path(None), cx);
                        }),
                    ))
                })
                .into_any_element();
        }
        let is_on = self.settings.options.ast_threshold.is_some();
        let field = self
            .fields
            .get(info.flag)
            .filter(|_| info.flag == crate::app::NEAR_FLAG && is_on);
        div()
            .flex()
            .items_center()
            .gap(px(8.0))
            .children(field.map(|field| div().w(px(90.0)).child(field.clone())))
            .child(self.option_control(info, 92.0, cx))
            .into_any_element()
    }

    /// Puts every option of a scan back to the scanner's default for the mode. The chosen model files stay.
    fn restore_defaults(&mut self, cx: &mut Context<Self>) {
        let mode = self.settings.options.mode;
        let malware = self.settings.options.malware_model.take();
        let harmless = self.settings.options.harmless_model.take();
        self.settings.options = packguard_core::options::ScanOptions::for_mode(mode);
        self.settings.options.malware_model = malware;
        self.settings.options.harmless_model = harmless;
        self.set_option("--mode", mode_value(mode), cx);
    }

    /// Draws one of the two model files that light mode reads: its name and the buttons that change it, with one that
    /// forgets the file when `clearable` is set. The buttons do nothing when `blocked` is set.
    pub(crate) fn model_line(
        &self,
        harmless: bool,
        blocked: bool,
        clearable: bool,
        cx: &mut Context<Self>,
    ) -> AnyElement {
        let options = &self.settings.options;
        let (label, file, choose, clear) = if harmless {
            (
                "Harmless",
                &options.harmless_model,
                "choose harmless model",
                "clear harmless model",
            )
        } else {
            (
                "Malware",
                &options.malware_model,
                "choose malware model",
                "clear malware model",
            )
        };
        let is_shipped = self.light_files()[usize::from(harmless)].is_some();
        let name = match file {
            Some(file) => file_name(file),
            None if is_shipped => "comes with PackGuard".to_owned(),
            None => "none".to_owned(),
        };
        div()
            .flex()
            .items_center()
            .gap(px(4.0))
            .child(note(label).w(px(66.0)).flex_none())
            .child(note(name).flex_1().min_w_0().truncate())
            .when(blocked, |line| {
                line.child(button(choose, "Choose…", Tone::Plain, None))
            })
            .when(!blocked, |line| {
                line.child(quiet_button(
                    choose,
                    "Choose…",
                    cx.listener(move |this, _: &ClickEvent, _, cx| this.pick_model(harmless, cx)),
                ))
            })
            .when(clearable && file.is_some() && !blocked, |line| {
                line.child(quiet_button(
                    clear,
                    "Clear",
                    cx.listener(move |this, _: &ClickEvent, _, cx| {
                        this.set_model(harmless, None, cx);
                    }),
                ))
            })
            .into_any_element()
    }

    /// Asks for a calibration file.
    fn pick_calibration(&mut self, cx: &mut Context<Self>) {
        let answer = cx.prompt_for_paths(gpui::PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("Use".into()),
        });
        self.take_paths(
            answer,
            |this, mut paths, cx| {
                let file = packguard_core::options::Value::Path(paths.pop());
                this.set_option("-C", file, cx);
            },
            cx,
        );
    }

    /// Draws the page of `packguard calibrate`.
    fn calibrate_part(&self, cx: &mut Context<Self>) -> Vec<AnyElement> {
        let is_running = self.calibration.task.is_some();
        let mut options = card();
        for info in OPTIONS
            .iter()
            .filter(|info| info.command == Command::Calibrate)
        {
            let problem = self
                .tool_fields
                .get(info.flag)
                .and_then(|field| self.number_problem(info.kind, field.read(cx).text()));
            let control = self.calibrate_control(info, cx);
            options = options.child(option_line(info, control, None, problem));
        }
        let start = button(
            "calibrate",
            if is_running { "Stop" } else { "Calibrate…" },
            if is_running { Tone::Danger } else { Tone::Main },
            press(cx.listener(|this, _: &ClickEvent, _, cx| this.press_calibrate(cx))),
        );
        vec![
            note(
                "Measures, on the references alone, how many close matches a chunk should need, and \
                 writes the answer to a file for a scan. With the full references this takes long.",
            )
            .into_any_element(),
            options.into_any_element(),
            div().flex().child(start).into_any_element(),
            tool_text(&self.calibration, "Written to ", "Use it for scans", cx, |this, cx| {
                if let Some(Ok(file)) = &this.calibration.result {
                    let file = packguard_core::options::Value::Path(Some(file.into()));
                    this.set_option("-C", file, cx);
                    this.notice = Some(("The next scans use this calibration.".into(), false));
                }
            })
            .into_any_element(),
        ]
    }

    /// Draws the control of an option of calibrate.
    fn calibrate_control(&self, info: &'static OptionInfo, cx: &mut Context<Self>) -> AnyElement {
        if let Some(by) = info.handled {
            return note(format!("Set by {by}")).w(px(260.0)).into_any_element();
        }
        match (info.kind, info.flag) {
            (Kind::Switch, "--fixed-names") => switch(
                "calibrate fixed names",
                info.name,
                self.calibrate.fixed_names,
                self.knob("calibrate --fixed-names"),
                press(cx.listener(|this, _: &ClickEvent, _, cx| {
                    this.calibrate.fixed_names = !this.calibrate.fixed_names;
                    cx.notify();
                })),
            )
            .into_any_element(),
            (Kind::Switch, _) => switch(
                "calibrate ast",
                info.name,
                self.calibrate.ast,
                self.knob("calibrate --ast"),
                press(cx.listener(|this, _: &ClickEvent, _, cx| {
                    this.calibrate.ast = !this.calibrate.ast;
                    cx.notify();
                })),
            )
            .into_any_element(),
            (Kind::Segments(labels), _) => {
                let view = cx.entity();
                let on_pick = Rc::new(move |index: usize, _: &mut Window, cx: &mut App| {
                    view.update(cx, |this, cx| {
                        let modes = [CleanMode::Off, CleanMode::Only, CleanMode::Both];
                        this.calibrate.clean = modes[index];
                        cx.notify();
                    });
                });
                segments(
                    "calibrate clean",
                    labels,
                    84.0,
                    self.calibrate.clean as usize,
                    self.knob("calibrate --clean"),
                    Some(on_pick),
                )
                .into_any_element()
            }
            (Kind::Path, _) => {
                let file = &self.calibrate.packages_csv;
                let name = file
                    .as_ref()
                    .map_or_else(|| "none".to_owned(), |file| file.display().to_string());
                div()
                    .flex()
                    .items_center()
                    .gap(px(8.0))
                    .child(note(name).max_w(px(200.0)).truncate())
                    .child(quiet_button(
                        "pick table",
                        if file.is_some() { "Clear" } else { "Choose…" },
                        cx.listener(|this, _: &ClickEvent, _, cx| this.press_table(cx)),
                    ))
                    .into_any_element()
            }
            _ => div()
                .w(px(130.0))
                .children(self.tool_fields.get(info.flag).cloned())
                .into_any_element(),
        }
    }

    /// Asks where calibrate writes its table, or stops it from writing one.
    fn press_table(&mut self, cx: &mut Context<Self>) {
        if self.calibrate.packages_csv.take().is_some() {
            cx.notify();
            return;
        }
        let answer = cx.prompt_for_new_path(&self.data_dir, Some("calibration-packages.csv"));
        cx.spawn(async move |this, cx| {
            if let Ok(Ok(Some(file))) = answer.await {
                this.update(cx, |this, cx| {
                    this.calibrate.packages_csv = Some(file);
                    cx.notify();
                })
                .ok();
            }
        })
        .detach();
    }

    /// Draws the page of `packguard light`, which counts packages into a model file.
    fn model_part(&self, cx: &mut Context<Self>) -> Vec<AnyElement> {
        let is_running = self.building.task.is_some();
        let light = &self.settings.light;
        let has_own = !light.malware.is_empty() || !light.benign.is_empty();
        let packages = card()
            .child(self.source_line(false, cx))
            .child(self.source_line(true, cx))
            .when(has_own, |card| {
                card.child(
                    div()
                        .flex()
                        .items_center()
                        .gap(px(10.0))
                        .child(note("Password of the zips"))
                        .child(div().w(px(180.0)).child(self.light_password.clone())),
                )
            });
        let mut options = card();
        for info in OPTIONS
            .iter()
            .filter(|info| info.command == Command::Light)
            .filter(|info| info.handled.is_none() || info.flag == "-o")
        {
            let problem = self.light_fields.get(info.flag).and_then(|field| {
                let typed = self.number_problem(info.kind, field.read(cx).text());
                typed.or_else(|| light.conflict(info.flag).map(str::to_owned))
            });
            let is_raw = info.flag == "--fixed-names" && light.view == LightView::Raw;
            let reason = is_raw.then_some("Has no effect on the raw view.");
            let control = self.model_control(info, cx);
            options = options.child(option_line(info, control, reason, problem));
        }
        let start = |id: &'static str,
                     text: &'static str,
                     tone: Tone,
                     training: Training,
                     cx: &mut Context<Self>| {
            let listener = cx.listener(move |this, _: &ClickEvent, _, cx| {
                this.press_build(training.clone(), cx);
            });
            button(id, text, tone, press(listener))
        };
        let buttons = div().flex().flex_wrap().gap(px(8.0));
        let buttons = if is_running {
            buttons.child(button(
                "stop model",
                "Stop",
                Tone::Danger,
                press(cx.listener(|this, _: &ClickEvent, _, cx| {
                    this.press_build(Training::Both, cx);
                })),
            ))
        } else {
            buttons
                .child(start(
                    "build model",
                    "Train both files…",
                    Tone::Main,
                    Training::Both,
                    cx,
                ))
                .child(start(
                    "build malware",
                    "Only the malware file…",
                    Tone::Plain,
                    Training::Malware,
                    cx,
                ))
                .child(start(
                    "build harmless",
                    "Only the harmless file…",
                    Tone::Plain,
                    Training::Harmless,
                    cx,
                ))
        };
        let measure = button(
            "measure limits",
            "Measure limits",
            Tone::Plain,
            (!is_running)
                .then(|| press(cx.listener(|this, _: &ClickEvent, _, cx| this.press_limits(cx))))
                .flatten(),
        );
        let limits = card()
            .child(self.model_line(false, false, true, cx))
            .child(self.model_line(true, false, true, cx))
            .child(note(
                "Measure limits finds from which score a package is flagged, for these two files, and writes that \
                 into the malware file. Choose packages above that neither file counted.",
            ))
            .child(div().flex().child(measure));
        vec![
            note(
                "Counts what malware and harmless packages look like, into one model file for each. A scan in \
                 light mode needs those two files, without any references. With the full references this takes \
                 a few minutes.",
            )
            .into_any_element(),
            packages.into_any_element(),
            options.into_any_element(),
            buttons.into_any_element(),
            note(
                "Training both writes name-malware.model and name-harmless.model. Training one side leaves the \
                 other file as it is: measure the limits again before a scan, for a new malware file has none and a \
                 new harmless file does not fit the old ones.",
            )
            .into_any_element(),
            tool_text(
                &self.building,
                "Written to ",
                "Use it for scans",
                cx,
                |this, cx| this.use_built(cx),
            )
            .into_any_element(),
            heading("Limits of the two files").into_any_element(),
            limits.into_any_element(),
        ]
    }

    /// Draws one side of the packages a model counts: where they come from and the buttons that change it.
    fn source_line(&self, benign: bool, cx: &mut Context<Self>) -> AnyElement {
        let light = &self.settings.light;
        let (name, own) = if benign {
            ("Harmless packages", &light.benign)
        } else {
            ("Malware packages", &light.malware)
        };
        let is_missing = if benign {
            !self.has_benign
        } else {
            self.offer.suggested.is_none()
                && !matches!(self.settings.references, ReferenceSet::Custom { .. })
        };
        let text = match own.as_slice() {
            [] if is_missing => {
                "The reference set chosen on Setup has none. Choose zips or a folder.".to_owned()
            }
            [] => format!(
                "From the reference set chosen on Setup ({}).",
                self.settings.references.label()
            ),
            [one] => one.display().to_string(),
            several => some(several.len(), "file"),
        };
        let pick = |id: &'static str, text: &'static str, files: bool, cx: &mut Context<Self>| {
            quiet_button(
                id,
                text,
                cx.listener(move |this, _: &ClickEvent, _, cx| {
                    this.pick_model_packages(benign, files, cx);
                }),
            )
        };
        let ids = if benign {
            [
                "count benign zips",
                "count benign folder",
                "count benign set",
            ]
        } else {
            [
                "count malware zips",
                "count malware folder",
                "count malware set",
            ]
        };
        div()
            .flex()
            .flex_col()
            .gap(px(4.0))
            .child(div().font_weight(FontWeight::MEDIUM).child(name))
            .child(note(text))
            .child(
                div()
                    .flex()
                    .flex_wrap()
                    .gap(px(4.0))
                    .child(pick(ids[0], "Zips…", true, cx))
                    .child(pick(ids[1], "Folder…", false, cx))
                    .when(!own.is_empty(), |line| {
                        line.child(quiet_button(
                            ids[2],
                            "Use the reference set",
                            cx.listener(move |this, _: &ClickEvent, _, cx| {
                                this.set_model_packages(benign, Vec::new(), cx);
                            }),
                        ))
                    }),
            )
            .into_any_element()
    }

    /// Draws the control of an option of a model.
    fn model_control(&self, info: &'static OptionInfo, cx: &mut Context<Self>) -> AnyElement {
        if info.handled.is_some() {
            return note("Chosen when you press a Train button")
                .w(px(260.0))
                .into_any_element();
        }
        let light = &self.settings.light;
        match info.kind {
            Kind::Switch => {
                let has_names = light.view != LightView::Raw;
                let on_press = has_names
                    .then(|| {
                        press(cx.listener(|this, _: &ClickEvent, _, cx| {
                            this.set_light(|light| light.fixed_names = !light.fixed_names, cx);
                        }))
                    })
                    .flatten();
                switch(
                    "light fixed names",
                    info.name,
                    light.fixed_names && has_names,
                    self.knob("light --fixed-names"),
                    on_press,
                )
                .into_any_element()
            }
            Kind::Segments(labels) => {
                let is_view = info.flag == "--view";
                let (id, picked) = if is_view {
                    ("light --view", light.view as usize)
                } else {
                    ("light --clean", light.clean as usize)
                };
                let view = cx.entity();
                let on_pick = Rc::new(move |index: usize, _: &mut Window, cx: &mut App| {
                    view.update(cx, |this, cx| {
                        this.set_light(
                            |light| {
                                if is_view {
                                    let views =
                                        [LightView::Raw, LightView::Normalised, LightView::Ast];
                                    light.view = views[index];
                                } else {
                                    let modes = [CleanMode::Off, CleanMode::Only, CleanMode::Both];
                                    light.clean = modes[index];
                                }
                            },
                            cx,
                        );
                    });
                });
                let wide = if is_view { 96.0 } else { 84.0 };
                segments(id, labels, wide, picked, self.knob(id), Some(on_pick)).into_any_element()
            }
            _ => div()
                .w(px(130.0))
                .children(self.light_fields.get(info.flag).cloned())
                .into_any_element(),
        }
    }

    /// Draws the page of `packguard clean`. The code is only shown.
    fn clean_part(&self, cx: &mut Context<Self>) -> Vec<AnyElement> {
        let mut content = vec![
            note(
                "Takes the work of a JavaScript obfuscator off one file and shows the result. The code is \
                 never run, and nothing is written.",
            )
            .into_any_element(),
            div()
                .flex()
                .child(button(
                    "clean",
                    "Choose a file…",
                    Tone::Main,
                    press(cx.listener(|this, _: &ClickEvent, _, cx| this.pick_clean(cx))),
                ))
                .into_any_element(),
        ];
        match &self.cleaning.result {
            Some(Ok(code)) => {
                let rows = Rc::new(code_rows(code));
                let list = uniform_list("cleaned", rows.len(), move |range, _, _| {
                    range
                        .map(|index| {
                            div()
                                .h(px(18.0))
                                .whitespace_nowrap()
                                .child(rows[index].clone())
                        })
                        .collect::<Vec<_>>()
                });
                content.push(note(self.cleaning.summary.clone()).into_any_element());
                content.push(
                    div()
                        .h(px(460.0))
                        .flex_none()
                        .p(px(14.0))
                        .rounded(px(14.0))
                        .bg(code_ground())
                        .font_family(MONO)
                        .text_size(px(12.5))
                        .line_height(px(18.0))
                        .overflow_hidden()
                        .child(list.size_full())
                        .into_any_element(),
                );
            }
            Some(Err(message)) => content.push(
                div()
                    .text_color(text_color(Fate::Malicious))
                    .child(message.clone())
                    .into_any_element(),
            ),
            None if self.cleaning.task.is_some() => {
                content.push(note("Reading the file…").into_any_element());
            }
            None => {}
        }
        content
    }

    /// Draws the page for references, Stage 2 and motion.
    pub(crate) fn setup_page(&self, cx: &mut Context<Self>) -> AnyElement {
        let content = vec![
            title("References").into_any_element(),
            self.references_card(cx).into_any_element(),
            title("Stage 2: the AI check").into_any_element(),
            self.stage2_card(cx).into_any_element(),
            title("Motion").into_any_element(),
            card()
                .child(self.switch_row(
                    "Reduced motion: points and boxes fade instead of travelling",
                    switch(
                        MOTION,
                        "Reduced motion",
                        self.calm,
                        self.knob(MOTION),
                        press(cx.listener(|this, _: &ClickEvent, _, cx| this.press_motion(cx))),
                    ),
                    None,
                    None,
                ))
                .into_any_element(),
        ];
        self.scrolling_page("setup", content, cx)
    }

    /// Draws the choice between the full set, the half set and the user's own files.
    fn references_card(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let offer = &self.offer;
        let chosen = &self.settings.references;
        let free = offer.free_bytes.map_or_else(|| "unknown".into(), gigabytes);
        let is_light = self.is_light();
        let mut choices = card()
            .when(is_light, |card| {
                card.child(note(
                    "Scans are in light mode and need no references. Calibrate and building a model \
                     still use the set chosen here.",
                ))
            })
            .child(note(format!("Free memory: {free}. {}", offer.note)));
        for (set, is_there, name, text) in [
            (
                ReferenceSet::Full,
                offer.full,
                "Full set",
                format!(
                    "8,440 malware and 1,949 benign packages. Needs about {}.",
                    gigabytes(FULL_NEEDS_BYTES)
                ),
            ),
            (
                ReferenceSet::Half,
                offer.half,
                "Half set",
                format!(
                    "4,240 malware and 974 benign packages. Needs about {}. It catches less: 94.7% instead \
                     of 98.0% of the test malware.",
                    gigabytes(HALF_NEEDS_BYTES)
                ),
            ),
        ] {
            let is_chosen = *chosen == set;
            let is_suggested = offer.suggested.as_ref() == Some(&set);
            let text = match (is_there, is_suggested) {
                (false, _) => format!("{text} Not on this PC."),
                (true, true) => format!("{text} Suggested for this PC."),
                (true, false) => text,
            };
            let listener = cx.listener(move |this: &mut Self, _: &ClickEvent, _, cx| {
                this.choose_references(set.clone(), cx);
            });
            choices = choices.child(choice_line(
                name,
                text,
                is_chosen,
                is_there,
                press(listener),
            ));
        }
        let (malware, benign) = match chosen {
            ReferenceSet::Custom {
                malware, benign, ..
            } => (malware.len(), benign.len()),
            _ => (0, 0),
        };
        let is_custom = matches!(chosen, ReferenceSet::Custom { .. });
        let own = if is_custom {
            format!(
                "{} with malware, {} with harmless packages.",
                some(malware, "file or folder"),
                benign
            )
        } else {
            "Zip files, or folders of zip files. They are read in memory and never unpacked.".into()
        };
        let pick = |id: &'static str,
                    text: &'static str,
                    benign: bool,
                    files: bool,
                    cx: &mut Context<Self>| {
            quiet_button(
                id,
                text,
                cx.listener(move |this, _: &ClickEvent, _, cx| {
                    this.pick_references(benign, files, cx);
                }),
            )
        };
        choices
            .child(
                div()
                    .flex()
                    .flex_col()
                    .gap(px(4.0))
                    .child(choice_name("Your own", is_custom))
                    .child(note(own))
                    .child(
                        div()
                            .flex()
                            .flex_wrap()
                            .gap(px(4.0))
                            .child(pick("malware zips", "Malware zips…", false, true, cx))
                            .child(pick("malware folder", "Malware folder…", false, false, cx))
                            .child(pick("benign zips", "Benign zips…", true, true, cx))
                            .child(pick("benign folder", "Benign folder…", true, false, cx)),
                    )
                    .when(is_custom, |own| {
                        own.child(
                            div()
                                .flex()
                                .items_center()
                                .gap(px(10.0))
                                .child(note("Password of the zips"))
                                .child(div().w(px(180.0)).child(self.password.clone())),
                        )
                    }),
            )
            .when(!self.has_benign && !is_light, |choices| {
                choices.child(
                    div()
                        .text_color(text_color(Fate::Flagged))
                        .child("Without benign references, known mode gives many false alarms."),
                )
            })
            .child(self.memory_buttons(cx))
    }

    /// Draws the buttons that load the references ahead of a scan or free their memory.
    fn memory_buttons(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let is_busy = self.loading.is_some();
        let text = match (&self.loading, self.loaded) {
            (Some((share, step)), _) => format!("{step}: {:.0}%", share * 100.0),
            (None, Some((malware, benign))) => {
                format!("Loaded: {malware} malware and {benign} benign packages.")
            }
            _ if self.is_light() => "Not loaded. Light mode does not need them.".into(),
            _ => "Not loaded. The first scan loads them, which can take a minute or more.".into(),
        };
        div()
            .flex()
            .flex_col()
            .gap(px(8.0))
            .child(note(text))
            .children(
                self.loading
                    .as_ref()
                    .map(|(share, _)| progress_bar(*share, ink())),
            )
            .child(
                div()
                    .flex()
                    .gap(px(8.0))
                    .when(
                        !is_busy && self.loaded.is_none() && !self.is_light(),
                        |line| {
                            line.child(button(
                                "load",
                                "Load now",
                                Tone::Plain,
                                press(cx.listener(|this, _: &ClickEvent, _, cx| this.load_now(cx))),
                            ))
                        },
                    )
                    .when(
                        (is_busy || self.loaded.is_some()) && !self.is_running(),
                        |line| {
                            line.child(button(
                                "unload",
                                "Free the memory",
                                Tone::Plain,
                                press(cx.listener(|this, _: &ClickEvent, _, cx| this.unload(cx))),
                            ))
                        },
                    ),
            )
    }

    /// Draws the state of Stage 2 and the button that sets it up, repairs it or stops the setup.
    fn stage2_card(&self, cx: &mut Context<Self>) -> impl IntoElement {
        let (state, text, action) = match &self.stage2 {
            Stage2State::Missing(message) => ("Not installed", message.clone(), "Set up"),
            Stage2State::Installing { message, .. } => ("Setting up", message.clone(), "Stop"),
            Stage2State::Failed(message) => ("The setup failed", message.clone(), "Try again"),
            Stage2State::Installed { note } => ("Ready", note.clone(), "Repair"),
        };
        let share = match &self.stage2 {
            Stage2State::Installing { fraction, .. } => Some(*fraction),
            _ => None,
        };
        let is_stop = share.is_some();
        card()
            .child(note(
                "Stage 2 reads the code of every package, flagged by Stage 1 or not. What both flag is \
                 malicious, what only one flags is flagged, and what neither flags is harmless. It takes a few \
                 seconds for each package. It runs on this PC with Python in a folder of its own. The setup \
                 downloads the model (147 MB) and its libraries. While it runs it needs up to 1 GB of memory.",
            ))
            .child(div().font_weight(FontWeight::MEDIUM).child(state))
            .child(note(text))
            .children(share.map(|share| progress_bar(share, ink())))
            .child(div().flex().child(button(
                "setup stage 2",
                action,
                if is_stop { Tone::Danger } else { Tone::Plain },
                press(cx.listener(|this, _: &ClickEvent, _, cx| this.press_setup(cx))),
            )))
    }

    /// Draws past scans, or one of them.
    pub(crate) fn history_page(&self, cx: &mut Context<Self>) -> AnyElement {
        let shown = self.shown_past.as_ref();
        if let Some(record) = shown.and_then(|id| self.past.iter().find(|past| past.id == *id)) {
            return self.past_scan(record, cx);
        }
        let mut content = vec![
            title("Past scans").into_any_element(),
            note("Kept on this PC only, without any package code.").into_any_element(),
        ];
        if self.past.is_empty() {
            content.push(card().child(note("No scans yet.")).into_any_element());
            return self.scrolling_page("history", content, cx);
        }
        let lines = self.past.iter().enumerate().map(|(index, record)| {
            let bad = count(record, Fate::Malicious);
            let flagged = count(record, Fate::Flagged);
            let id = record.id.clone();
            let opened = record.id.clone();
            div()
                .id(("past", index))
                .flex()
                .items_center()
                .gap(px(12.0))
                .child(
                    quiet_button(
                        "open",
                        date_text(record.meta.date),
                        cx.listener(move |this, _: &ClickEvent, _, cx| {
                            this.shown_past = Some(opened.clone());
                            this.page_scroll.set_offset(Default::default());
                            cx.notify();
                        }),
                    )
                    .text_color(ink()),
                )
                .child(
                    div()
                        .flex_1()
                        .min_w_0()
                        .truncate()
                        .child(record.meta.target.clone()),
                )
                .child(
                    div()
                        .flex_none()
                        .text_color(soft())
                        .child(some(record.packages.len(), "package")),
                )
                .when(flagged > 0, |line| {
                    line.child(
                        div()
                            .flex_none()
                            .text_color(text_color(Fate::Flagged))
                            .child(format!("{flagged} flagged")),
                    )
                })
                .child(
                    div()
                        .flex_none()
                        .text_color(if bad > 0 {
                            text_color(Fate::Malicious)
                        } else {
                            soft()
                        })
                        .child(format!("{bad} malicious")),
                )
                .child(self.hold_button("delete", "Hold to delete", Held::Past(id), cx))
        });
        content.push(card().children(lines).into_any_element());
        let clear = self.hold_button("clear history", "Hold to delete all", Held::History, cx);
        content.push(div().flex().child(clear).into_any_element());
        self.scrolling_page("history", content, cx)
    }

    /// Draws one past scan with its results, worst first.
    fn past_scan(&self, record: &ScanRecord, cx: &mut Context<Self>) -> AnyElement {
        let mut packages: Vec<_> = record.packages.iter().collect();
        packages.sort_by_key(|package| std::cmp::Reverse(package.verdict.severity()));
        let packages: Rc<Vec<_>> = Rc::new(packages.into_iter().cloned().collect());
        let rows = packages.clone();
        let list = uniform_list("past packages", rows.len(), move |range, _, _| {
            range
                .map(|index| {
                    let package = &rows[index];
                    let score = package.score.map(|score| format!("{score:.3}"));
                    let claims = package.claims.as_ref();
                    let claims = claims.map(|name| format!(", calls itself {name}"));
                    let claims = claims.unwrap_or_default();
                    div()
                        .w_full()
                        .h(px(34.0))
                        .px(px(14.0))
                        .flex()
                        .items_center()
                        .gap(px(12.0))
                        .child(
                            div()
                                .flex_1()
                                .min_w_0()
                                .truncate()
                                .child(format!("{} {}{claims}", package.name, package.version)),
                        )
                        .child(
                            div()
                                .flex_none()
                                .w(px(180.0))
                                .text_color(text_color(fate_of(&package.verdict)))
                                .child(verdict_text(&package.verdict)),
                        )
                        .child(
                            div()
                                .flex_none()
                                .w(px(60.0))
                                .child(score.unwrap_or_else(|| "–".into())),
                        )
                })
                .collect::<Vec<_>>()
        });
        let meta = &record.meta;
        let stage2 = if meta.stage2 { "on" } else { "off" };
        page_frame()
            .child(
                div()
                    .relative()
                    .size_full()
                    .p(px(20.0))
                    .flex()
                    .flex_col()
                    .gap(px(10.0))
                    .child(
                        div()
                            .flex()
                            .items_center()
                            .child(title(date_text(meta.date)).flex_1())
                            .child(quiet_button(
                                "back",
                                "Back",
                                cx.listener(|this, _: &ClickEvent, _, cx| {
                                    this.shown_past = None;
                                    cx.notify();
                                }),
                            )),
                    )
                    .child(note(meta.target.clone()))
                    .child(note(format!(
                        "Options: {}. References: {}. Stage 2: {stage2}.",
                        meta.options, meta.references
                    )))
                    .child(
                        div()
                            .flex_1()
                            .min_h_0()
                            .relative()
                            .child(glass(PanelStyle::well(14.0)))
                            .overflow_hidden()
                            .on_scroll(cx.listener(|this, event: &ScrollEvent, window, _| {
                                let scroll = this.past_scroll.0.borrow().base_handle.clone();
                                let (offset, most) = (scroll.offset(), scroll.max_offset());
                                this.wheel(Scroller::Page, event, offset, most, window);
                            }))
                            .child(
                                list.track_scroll(&self.past_scroll)
                                    .size_full()
                                    .relative()
                                    .top(px(self.pull.of(Scroller::Page))),
                            ),
                    ),
            )
            .into_any_element()
    }
}

/// Returns the segment that stands for a mode.
fn mode_value(mode: packguard_core::options::Mode) -> packguard_core::options::Value {
    packguard_core::options::Value::Segment(mode as usize)
}

/// Counts the packages of a past scan with a fate.
fn count(record: &ScanRecord, fate: Fate) -> usize {
    let packages = record.packages.iter();
    packages
        .filter(|package| fate_of(&package.verdict) == fate)
        .count()
}

/// Makes the line of one option: name and flag, what it does, its control, and why it has no effect now or else what is
/// wrong with what was typed.
fn option_line(
    info: &OptionInfo,
    control: AnyElement,
    idle: Option<&'static str>,
    problem: Option<String>,
) -> impl IntoElement {
    let problem = problem.filter(|_| idle.is_none());
    div()
        .py(px(4.0))
        .flex()
        .items_center()
        .gap(px(16.0))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .flex()
                .flex_col()
                .child(
                    div()
                        .flex()
                        .gap(px(8.0))
                        .child(div().font_weight(FontWeight::MEDIUM).child(info.name))
                        .child(PackGuard::flag_text(info.flag)),
                )
                .child(note(info.help))
                .children(idle.map(|idle| note(idle).text_color(ink())))
                .children(
                    problem.map(|problem| note(problem).text_color(text_color(Fate::Flagged))),
                ),
        )
        .child(div().flex_none().child(control))
}

/// Makes a line that can be chosen, with a filled or an empty circle.
fn choice_line(
    name: &'static str,
    text: String,
    is_chosen: bool,
    is_there: bool,
    on_press: Option<Press>,
) -> impl IntoElement {
    let on_press = on_press.filter(|_| is_there);
    div()
        .flex()
        .items_center()
        .gap(px(12.0))
        .child(
            div()
                .flex_1()
                .min_w_0()
                .child(choice_name(name, is_chosen))
                .child(note(text)),
        )
        .map(|line| {
            if is_chosen {
                line.child(note("In use").px(px(16.0)))
            } else {
                line.child(button(name, "Use", Tone::Plain, on_press))
            }
        })
}

/// Makes the name of something that can be chosen, behind a circle that is filled when it is.
fn choice_name(name: &'static str, is_chosen: bool) -> Div {
    let circle = div()
        .flex_none()
        .size(px(13.0))
        .rounded(px(6.5))
        .border_1()
        .border_color(soft())
        .p(px(2.5))
        .when(is_chosen, |circle| {
            circle.child(div().size_full().rounded(px(3.0)).bg(ink()))
        });
    div()
        .flex()
        .items_center()
        .gap(px(8.0))
        .child(circle)
        .child(div().font_weight(FontWeight::MEDIUM).child(name))
}

/// Shows the progress and the result of a tool, with a button that uses the result.
fn tool_text(
    tool: &Tool,
    done: &'static str,
    use_text: &'static str,
    cx: &mut Context<PackGuard>,
    on_use: fn(&mut PackGuard, &mut Context<PackGuard>),
) -> impl IntoElement {
    let mut content = div().flex().flex_col().gap(px(6.0));
    match &tool.result {
        Some(Ok(text)) => {
            content = content
                .child(div().child(format!("{done}{text}")))
                .child(
                    div()
                        .font_family(MONO)
                        .text_size(px(12.0))
                        .text_color(soft())
                        .child(tool.summary.clone()),
                )
                .child(div().flex().child(button(
                    "use result",
                    use_text,
                    Tone::Plain,
                    press(cx.listener(move |this, _: &ClickEvent, _, cx| on_use(this, cx))),
                )));
        }
        Some(Err(message)) => {
            content = content.child(
                div()
                    .text_color(text_color(Fate::Malicious))
                    .child(message.clone()),
            );
        }
        None => {}
    }
    if tool.task.is_some() {
        if tool.progress.is_empty() {
            content = content.child(note("Working…"));
        }
        content = content.children(tool.progress.iter().map(|line| note(line.clone())));
    }
    content
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_are_right_around_leap_days_and_new_year() {
        assert_eq!(date_text(0), "1970-01-01 00:00 UTC");
        assert_eq!(date_text(951_827_696), "2000-02-29 12:34 UTC");
        assert_eq!(date_text(1_798_156_799), "2026-12-24 23:59 UTC");
        assert_eq!(date_text(1_798_761_600), "2027-01-01 00:00 UTC");
    }
}
