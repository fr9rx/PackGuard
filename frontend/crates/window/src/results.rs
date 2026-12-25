use std::rc::Rc;

use gpui::{
    AnyElement, App, ClickEvent, Context, Div, FontWeight, IntoElement, SharedString, Window, div,
    point, prelude::*, px, rgb, rgba, uniform_list,
};
use packguard_core::report::{CountAnswer, CountShape, PackageResult, Verdict, View};
use packguard_glass::PanelStyle;

use crate::{
    MONO,
    app::{BAR_HEIGHT, EDGE, FILTER, FILTERS, PANEL_WIDTH, PackGuard, Phase},
    controls::{Tone, button, glass, note, quiet_button, segments, some, title},
    flow::Fate,
    grow::grow,
    ink,
    show::text_color,
    soft, solid,
};

const ROW: f32 = 40.0;
const CODE_ROW: f32 = 18.0;
const CODE_COLUMNS: usize = 72;
const BOX_WIDTH: f32 = 720.0;
const SHAPE_LETTERS: usize = 130;
const SHAPES_TITLE: &str = "What weighed most in the count model's score";
const SHAPES_NOTE: &str = "Shapes of code and their weight. None of them is a reason on its own.";

/// Returns a verdict in a few words.
pub fn verdict_text(verdict: &Verdict) -> &'static str {
    match verdict {
        Verdict::Safe => "Not flagged",
        Verdict::ClearedByStage2 => "Cleared by Stage 2",
        Verdict::Malicious => "Malicious",
        Verdict::FlaggedStage2DidNotRun(_) => "Flagged, not confirmed",
        Verdict::Failed(_) => "Not judged",
    }
}

/// Returns what a verdict means and rests on, in a sentence or two.
fn verdict_reason(result: &PackageResult) -> String {
    match &result.verdict {
        Verdict::Safe => {
            "Stage 1 found nothing close enough to known malware. That is no proof that the \
                          package is harmless."
                .into()
        }
        Verdict::ClearedByStage2 => {
            "Stage 1 flagged this package, and Stage 2 judged it to be a false alarm.".into()
        }
        Verdict::Malicious => {
            "Stage 1 flagged this package, and Stage 2 confirmed it. Do not install or run it."
                .into()
        }
        Verdict::FlaggedStage2DidNotRun(reason) => format!(
            "Stage 1 flagged this package. Stage 2 did not run, so it is neither confirmed nor cleared: \
             treat it as suspicious. {reason}"
        ),
        Verdict::Failed(message) => {
            format!("This package could not be judged, so nothing is known about it. {message}")
        }
    }
}

/// Returns a number with three decimals, or a dash.
fn three(value: Option<f64>) -> String {
    value.map_or_else(|| "–".into(), |value| format!("{value:.3}"))
}

/// Returns what the JavaScript count model found, in one line; a higher score is worse. The file's name comes from the
/// scanned package, so signs that hide or reorder text are replaced and only the end of a long name is shown.
fn count_text(answer: &CountAnswer) -> String {
    let (score, limit) = (answer.score, answer.threshold);
    if answer.flagged {
        let mut file = packguard_core::packages::clean(&answer.file);
        let letters = file.chars().count();
        if letters > 48 {
            file = std::iter::once('…')
                .chain(file.chars().skip(letters - 47))
                .collect();
        }
        format!("flagged: built like malware, {score:.3} (limit {limit:.3}), in {file}")
    } else {
        format!("did not flag, {score:.3} (limit {limit:.3})")
    }
}

/// Returns a code shape as it is shown. It is made from the scanned package, so it is treated like its file's name,
/// and a long one is cut to what fits two lines.
fn shape_text(shape: &str) -> String {
    let text = packguard_core::packages::clean(shape);
    if text.chars().count() <= SHAPE_LETTERS {
        return text;
    }
    text.chars()
        .take(SHAPE_LETTERS - 1)
        .chain(std::iter::once('…'))
        .collect()
}

/// Returns how much a code shape weighed and how often it occurs, rounded for people.
fn weight_text(shape: &CountShape) -> String {
    let times = match shape.times {
        1 => "once".into(),
        times => format!("{times} times"),
    };
    format!("{:.1} bits, {times}", shape.bits)
}

/// Returns the height the list of code shapes takes in the box, about.
fn shapes_height(shapes: &[CountShape]) -> f32 {
    if shapes.is_empty() {
        return 0.0;
    }
    let lines = |shape: &CountShape| shape_text(&shape.shape).chars().count() / 64 + 1;
    let rows = shapes.iter().map(|shape| lines(shape) as f32 * 18.0 + 4.0);
    52.0 + rows.sum::<f32>()
}

/// Lists the code shapes that weighed most in the count model's score. They explain the score and decide nothing.
fn shape_list(shapes: &[CountShape]) -> Div {
    let rows = shapes.iter().map(|shape| {
        div()
            .flex()
            .items_start()
            .gap(px(12.0))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .font_family(MONO)
                    .text_size(px(12.5))
                    .line_height(px(CODE_ROW))
                    .line_clamp(2)
                    .child(shape_text(&shape.shape)),
            )
            .child(
                div()
                    .flex_none()
                    .w(px(150.0))
                    .text_size(px(12.5))
                    .line_height(px(CODE_ROW))
                    .text_color(soft())
                    .child(weight_text(shape)),
            )
    });
    div()
        .flex()
        .flex_col()
        .gap(px(4.0))
        .child(div().child(SHAPES_TITLE))
        .child(note(SHAPES_NOTE).text_size(px(12.5)))
        .children(rows)
}

/// Returns what a word of the install-script rule stands for.
fn hit_text(word: &str) -> &str {
    match word {
        "net" => "uses the network",
        "webhook" => "calls a webhook",
        "host" => "reads the host",
        "env" => "reads the environment",
        "exec" => "runs a command",
        "encoding" => "encodes or decodes",
        "sensitive" => "touches a sensitive path",
        "obfuscation" => "looks obfuscated",
        "eval" => "runs text as code",
        "decode" => "decodes a payload",
        other => other,
    }
}

/// Splits code into rows for the screen: long lines are broken and signs that would hide or reorder text are shown
/// as a dot, so that what is shown is what is there.
pub fn code_rows(text: &str) -> Vec<SharedString> {
    let mut rows = Vec::new();
    for line in text.lines() {
        let mut row = String::new();
        let mut count = 0;
        for letter in line.chars() {
            let wide = if letter == '\t' || letter >= '\u{1100}' {
                2
            } else {
                1
            };
            if count + wide > CODE_COLUMNS {
                rows.push(SharedString::from(std::mem::take(&mut row)));
                count = 0;
            }
            match letter {
                '\t' => row.push_str("  "),
                '\u{200b}'..='\u{200f}'
                | '\u{202a}'..='\u{202e}'
                | '\u{2060}'..='\u{2069}'
                | '\u{feff}'
                | '\u{ad}' => row.push('·'),
                letter if letter.is_control() => row.push('·'),
                letter => row.push(letter),
            }
            count += wide;
        }
        rows.push(row.into());
    }
    rows
}

/// Makes the frame of a page: a glass panel over the ground, to the right of the run panel.
pub fn page_frame() -> Div {
    div()
        .absolute()
        .left(px(PANEL_WIDTH + 2.0 * EDGE))
        .right(px(EDGE))
        .top(px(BAR_HEIGHT + 2.0 * EDGE - 2.0))
        .bottom(px(EDGE))
        .occlude()
        .child(glass(PanelStyle::new(24.0, 12.0)))
}

/// Makes a coloured point for a fate.
fn fate_point(fate: Fate) -> Div {
    div()
        .flex_none()
        .size(px(10.0))
        .rounded(px(5.0))
        .bg(text_color(fate))
}

impl PackGuard {
    /// Draws the list of results, worst first, with search and a filter.
    pub(crate) fn list_page(&self, cx: &mut Context<Self>) -> AnyElement {
        let view = cx.entity();
        let on_pick = Rc::new(move |index: usize, _: &mut Window, cx: &mut App| {
            view.update(cx, |this, cx| {
                this.filter = index;
                this.sort(cx);
                cx.notify();
            });
        });
        let head = div()
            .flex()
            .flex_wrap()
            .items_center()
            .gap(px(12.0))
            .child(div().w(px(230.0)).child(self.search.clone()))
            .child(segments(
                FILTER,
                &FILTERS,
                82.0,
                self.filter,
                self.knob(FILTER),
                Some(on_pick),
            ))
            .child(div().flex_1())
            .when(!self.rows.is_empty(), |head| {
                head.child(button(
                    "export",
                    "Export…",
                    Tone::Plain,
                    Some(Box::new(cx.listener(|this, _: &ClickEvent, _, cx| {
                        this.export(cx);
                    }))),
                ))
            });
        let body = if self.order.is_empty() {
            self.empty_list().into_any_element()
        } else {
            self.rows_list(cx)
        };
        page_frame()
            .child(
                div()
                    .relative()
                    .size_full()
                    .p(px(18.0))
                    .flex()
                    .flex_col()
                    .gap(px(12.0))
                    .child(head)
                    .child(self.columns())
                    .child(body),
            )
            .into_any_element()
    }

    /// Says why the list is empty.
    fn empty_list(&self) -> impl IntoElement {
        let text = if !self.rows.is_empty() {
            "No package fits the search and the filter."
        } else if self.is_running() {
            "Packages appear here as soon as they are found."
        } else if self.phase == Phase::Idle {
            "No scan yet. Choose a folder or an npm name on the left."
        } else {
            "The scan had no results."
        };
        div()
            .flex_1()
            .flex()
            .items_center()
            .justify_center()
            .child(note(text))
    }

    /// Draws the headings of the list's columns.
    fn columns(&self) -> impl IntoElement {
        let column = |name: &'static str, wide: f32| div().flex_none().w(px(wide)).child(name);
        div()
            .px(px(14.0))
            .flex()
            .gap(px(12.0))
            .text_size(px(12.5))
            .text_color(soft())
            .child(div().w(px(10.0)))
            .child(div().flex_1().child("Package"))
            .child(column("Verdict", 170.0))
            .child(column("Distance", 66.0))
            .child(column("Stage 2", 60.0))
    }

    /// Draws the rows that are in sight.
    fn rows_list(&self, cx: &mut Context<Self>) -> AnyElement {
        let view = cx.entity();
        let rows = move |range: std::ops::Range<usize>, _: &mut Window, cx: &mut App| {
            let this = view.read(cx);
            let shown = range.filter_map(|index| Some((index, *this.order.get(index)?)));
            shown
                .map(|(index, row)| this.list_row(index, row, view.clone()))
                .collect::<Vec<_>>()
        };
        div()
            .flex_1()
            .min_h_0()
            .rounded(px(14.0))
            .bg(solid())
            .child(
                uniform_list("results", self.order.len(), rows)
                    .track_scroll(&self.list_scroll)
                    .size_full(),
            )
            .into_any_element()
    }

    /// Draws one row of the list.
    fn list_row(&self, index: usize, row: usize, view: gpui::Entity<Self>) -> AnyElement {
        let package = &self.rows[row];
        let result = package.result.as_deref();
        let verdict = match (result, package.fate) {
            (Some(result), _) => verdict_text(&result.verdict),
            (None, Fate::Flagged) => "Flagged, Stage 2 is reading",
            _ => "Waiting",
        };
        let score = result.and_then(|result| result.score);
        let stage2 = result.and_then(|result| result.stage2.as_ref());
        let is_picked = self.picked == Some(row);
        div()
            .id(index)
            .h(px(ROW))
            .w_full()
            .px(px(14.0))
            .flex()
            .items_center()
            .gap(px(12.0))
            .cursor_pointer()
            .when(is_picked, |line| line.bg(rgba(0xffffff1c)))
            .hover(|line| line.bg(rgba(0xffffff14)))
            .on_click(move |event: &ClickEvent, _, cx| {
                view.update(cx, |this, cx| this.open_detail(row, event.position(), cx));
            })
            .child(fate_point(package.fate))
            .child(
                div()
                    .flex_1()
                    .min_w_0()
                    .flex()
                    .gap(px(8.0))
                    .child(div().truncate().child(package.name.clone()))
                    .child(
                        div()
                            .flex_none()
                            .text_color(soft())
                            .child(package.version.clone()),
                    )
                    .children(package.claims.as_ref().map(|claims| {
                        div()
                            .truncate()
                            .text_color(text_color(Fate::Flagged))
                            .child(format!("calls itself {claims}"))
                    })),
            )
            .child(
                div()
                    .flex_none()
                    .w(px(170.0))
                    .truncate()
                    .text_color(text_color(package.fate))
                    .child(verdict),
            )
            .child(div().flex_none().w(px(66.0)).child(three(score)))
            .child(
                div()
                    .flex_none()
                    .w(px(60.0))
                    .child(stage2.map_or_else(|| "–".into(), |answer| percent(answer.prob))),
            )
            .into_any_element()
    }

    /// Draws the box with the reasons for a verdict, growing out of where it was opened.
    pub(crate) fn detail_box(&self, window: &Window, cx: &mut Context<Self>) -> Option<AnyElement> {
        let detail = self.detail.as_ref()?;
        let package = self.rows.get(detail.row)?;
        let result = package.result.as_deref()?;
        let size = window.viewport_size();
        let (width, height) = (f32::from(size.width), f32::from(size.height));
        let left = PANEL_WIDTH + 2.0 * EDGE;
        let wide = BOX_WIDTH.min(width - left - EDGE);
        let top = BAR_HEIGHT + 2.0 * EDGE;
        let shapes = result
            .count_model
            .as_ref()
            .map_or(&[][..], |answer| &answer.shapes);
        let tall = if result.chunks.is_empty() {
            356.0 + shapes_height(shapes)
        } else {
            height - top - 2.0 * EDGE
        }
        .min(height - top - EDGE);
        let from = f32::from(detail.origin.x) - wide / 2.0;
        let x = from.clamp(left, (width - wide - EDGE).max(left));
        let y =
            (f32::from(detail.origin.y) - tall / 2.0).clamp(top, (height - tall - EDGE).max(top));
        let grown = detail.grown.value.max(0.0);
        let version = if package.version.is_empty() {
            "no version".into()
        } else {
            package.version.clone()
        };
        let content = div()
            .id("reasons")
            .occlude()
            .size_full()
            .p(px(22.0))
            .flex()
            .flex_col()
            .gap(px(12.0))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(10.0))
                    .child(fate_point(package.fate))
                    .child(title(package.name.clone()).truncate())
                    .child(div().flex_none().text_color(soft()).child(version))
                    .child(div().flex_1())
                    .child(quiet_button(
                        "close reasons",
                        "Close",
                        cx.listener(|this, _: &ClickEvent, window, cx| {
                            this.close_detail(cx);
                            this.focus.focus(window, cx);
                        }),
                    )),
            )
            .child(
                div()
                    .text_size(px(17.0))
                    .font_weight(FontWeight::MEDIUM)
                    .text_color(text_color(package.fate))
                    .child(verdict_text(&result.verdict)),
            )
            .child(div().child(verdict_reason(result)))
            .child(self.facts(result))
            .when(!shapes.is_empty(), |content| {
                content.overflow_y_scroll().child(shape_list(shapes))
            })
            .when(!result.chunks.is_empty(), |content| {
                let code = self.code(result, detail.chunk, cx);
                content.child(code.when(!shapes.is_empty(), |code| code.min_h(px(220.0))))
            });
        let mut style = PanelStyle::new(26.0, 14.0).opacity((grown * 3.0).min(1.0));
        style.tint[3] = 0.62;
        let boxed = grow(content, style, detail.origin, grown);
        Some(
            div()
                .absolute()
                .left(px(x))
                .top(px(y))
                .w(px(wide))
                .h(px(tall))
                .child(boxed)
                .into_any_element(),
        )
    }

    /// Lists what the verdict rests on.
    fn facts(&self, result: &PackageResult) -> impl IntoElement {
        let mut facts: Vec<(&'static str, String)> = Vec::new();
        if result.score.is_some() {
            let limit = three(result.threshold);
            let view = match result.score_view.as_deref() {
                Some("normalized") => ", in the normalised view",
                Some("raw") => ", in the code as it is",
                _ => "",
            };
            facts.push((
                "Distance to known malware",
                format!("{} (raw limit {limit}{view})", three(result.score)),
            ));
        } else if !matches!(result.verdict, Verdict::Failed(_)) {
            let text = "No JavaScript and no install scripts";
            facts.push(("Distance to known malware", text.into()));
        }
        if let Some(closest) = &result.closest {
            facts.push((
                "Closest known malware",
                format!("{} at {}", closest.package, three(closest.ncd)),
            ));
        }
        if result.install_rule || !result.rule_hits.is_empty() {
            let hits: Vec<&str> = result.rule_hits.iter().map(|hit| hit_text(hit)).collect();
            let fired = if result.install_rule {
                "fired"
            } else {
                "did not fire"
            };
            let hits = if hits.is_empty() {
                String::new()
            } else {
                format!(": {}", hits.join(", "))
            };
            facts.push(("Install-script rule", format!("{fired}{hits}")));
        }
        if let Some(answer) = &result.count_model {
            facts.push(("JavaScript count model", count_text(answer)));
        }
        if let Some(answer) = &result.stage2 {
            facts.push((
                "Stage 2: probability of malware",
                format!(
                    "{} (limit {})",
                    percent(answer.prob),
                    percent(answer.threshold)
                ),
            ));
        }
        if result.benign_vetoed > 0 {
            facts.push((
                "Closer to harmless code",
                format!(
                    "{} not counted",
                    some(result.benign_vetoed as usize, "chunk")
                ),
            ));
        }
        if let Some(claims) = &result.claims {
            facts.push((
                "Another name inside",
                format!("Its package.json says {claims}"),
            ));
        }
        if !result.path.as_os_str().is_empty() {
            facts.push(("Where it is", result.path.display().to_string()));
        }
        if result.low_confidence {
            let text = "Only very short code was there to compare";
            facts.push(("Low confidence", text.into()));
        }
        div()
            .flex()
            .flex_col()
            .gap(px(4.0))
            .children(facts.into_iter().map(|(name, value)| {
                div()
                    .flex()
                    .gap(px(12.0))
                    .child(
                        div()
                            .flex_none()
                            .w(px(214.0))
                            .text_color(soft())
                            .child(name),
                    )
                    .child(div().flex_1().min_w_0().child(value))
            }))
    }

    /// Shows one flagged piece of code on a solid panel, only as text, with buttons for the others.
    fn code(
        &self,
        result: &PackageResult,
        shown: usize,
        cx: &mut Context<Self>,
    ) -> Div {
        let count = result.chunks.len();
        let shown = shown.min(count - 1);
        let chunk = &result.chunks[shown];
        let same_file = || {
            let mut others = result
                .chunks
                .iter()
                .filter(|other| other.file == chunk.file);
            others.find(|other| !other.text.is_empty())
        };
        let source = if chunk.text.is_empty() {
            same_file().unwrap_or(chunk)
        } else {
            chunk
        };
        let rows = Rc::new(code_rows(&source.text));
        let length = rows.len();
        let step = |id: &'static str, text: &'static str, next: usize, cx: &mut Context<Self>| {
            quiet_button(
                id,
                text,
                cx.listener(move |this, _: &ClickEvent, _, cx| {
                    if let Some(detail) = &mut this.detail {
                        detail.chunk = next;
                    }
                    let top = point(px(0.0), px(0.0));
                    this.code_scroll.0.borrow().base_handle.set_offset(top);
                    cx.notify();
                }),
            )
        };
        let view = match chunk.view {
            View::Raw => "",
            View::Normalised => " (normalised view; the closest part of the file is shown)",
            View::Ast => " (AST view; the closest part of the file is shown)",
        };
        let place = format!(
            "{} from byte {}{view} · distance {:.3}, limit {:.3} · like {}",
            chunk.file, source.text_start, chunk.ncd, chunk.threshold, chunk.matched
        );
        let list = uniform_list("code", length, move |range, _, _| {
            range
                .map(|index| {
                    div()
                        .h(px(CODE_ROW))
                        .px(px(14.0))
                        .whitespace_nowrap()
                        .child(rows[index].clone())
                })
                .collect::<Vec<_>>()
        });
        div()
            .flex_1()
            .min_h_0()
            .flex()
            .flex_col()
            .gap(px(6.0))
            .child(
                div()
                    .flex()
                    .items_center()
                    .gap(px(6.0))
                    .child(
                        div()
                            .flex_1()
                            .child(format!("Flagged code {} of {count}", shown + 1)),
                    )
                    .when(shown > 0, |head| {
                        head.child(step("previous code", "Previous", shown - 1, cx))
                    })
                    .when(shown + 1 < count, |head| {
                        head.child(step("next code", "Next", shown + 1, cx))
                    }),
            )
            .child(note(place).line_clamp(2))
            .child(
                div()
                    .flex_1()
                    .min_h_0()
                    .py(px(8.0))
                    .rounded(px(14.0))
                    .bg(rgb(0x15171a))
                    .font_family(MONO)
                    .text_size(px(12.5))
                    .line_height(px(CODE_ROW))
                    .text_color(ink())
                    .overflow_hidden()
                    .child(list.track_scroll(&self.code_scroll).size_full()),
            )
    }
}

/// Returns a share from 0 to 1 as a percentage.
fn percent(share: f64) -> String {
    format!("{:.1}%", share * 100.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn code_is_broken_into_rows_and_hides_nothing() {
        let rows = code_rows("a\u{202e}b\n\tc\u{0}");
        assert_eq!(rows, vec!["a·b", "  c·"]);
        let long = "x".repeat(CODE_COLUMNS * 2 + 1);
        assert_eq!(code_rows(&long).len(), 3);
        assert_eq!(code_rows(&"字".repeat(CODE_COLUMNS)).len(), 2);
    }

    #[test]
    fn the_count_model_says_whether_and_where_it_flagged() {
        let mut answer = CountAnswer {
            score: 0.4,
            threshold: 0.1852,
            flagged: true,
            file: "lib/a.js".into(),
            shapes: Vec::new(),
        };
        let text = count_text(&answer);
        assert!(
            text.starts_with("flagged") && text.contains("0.400") && text.ends_with("lib/a.js")
        );
        answer.file = format!("{}\u{202e}/b.js", "a".repeat(500));
        let text = count_text(&answer);
        assert!(text.chars().count() < 120 && text.ends_with("\u{fffd}/b.js"));
        answer.flagged = false;
        assert!(count_text(&answer).starts_with("did not flag"));
    }

    #[test]
    fn a_code_shape_hides_nothing_fits_the_box_and_claims_nothing() {
        assert_eq!(shape_text("I.I(S)\u{202e}\n"), "I.I(S)\u{fffd}\u{fffd}");
        let long = shape_text(&"字".repeat(500));
        assert!(long.chars().count() == SHAPE_LETTERS && long.ends_with('…'));
        let mut shape = CountShape {
            shape: "I".into(),
            bits: 12.34,
            times: 4,
        };
        assert_eq!(weight_text(&shape), "12.3 bits, 4 times");
        shape.times = 1;
        assert_eq!(weight_text(&shape), "12.3 bits, once");
        assert_eq!(shapes_height(&[]), 0.0);
        let words = format!("{SHAPES_TITLE} {SHAPES_NOTE}").to_lowercase();
        assert!(!words.contains("malicious") && !words.contains("verdict"));
    }

    #[test]
    fn a_package_that_was_not_confirmed_is_never_called_safe() {
        for verdict in [
            Verdict::FlaggedStage2DidNotRun("off".into()),
            Verdict::Failed("damaged".into()),
        ] {
            let result = PackageResult::bare(1, "x", "1.0.0", "x".into(), verdict);
            let text = verdict_reason(&result).to_lowercase();
            assert!(!text.contains("safe") && !text.contains("harmless"));
            assert_ne!(verdict_text(&result.verdict), verdict_text(&Verdict::Safe));
        }
    }
}
