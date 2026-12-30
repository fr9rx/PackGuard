use std::cell::Cell;

use gpui::{
    App, Bounds, ClickEvent, ContentMask, Context, Div, KeyDownEvent, MouseButton, PathBuilder,
    Pixels, Point, Rgba, ScrollEvent, SharedString, Stateful, TextAlign, Window, canvas, div, fill,
    linear_color_stop, linear_gradient, point, prelude::*, px, rgba, size,
};

use crate::{
    app::PackGuard,
    controls::{Tone, button},
    grow::scaled,
    intro::shape,
    motion::Spring,
};

const HOLD: f32 = 0.9;
const MOST_TILT: f32 = 0.045;
const MOST_PULL: f32 = 64.0;

/// What is deleted once its button has been kept pressed long enough.
#[derive(Clone, Debug, PartialEq)]
pub enum Held {
    Past(String),
    History,
    Rule(usize),
}

/// A button that has to be kept pressed: what for, how full it is, whether it is pressed now, and whether it is still drawn.
pub struct Hold {
    pub what: Held,
    pub share: f32,
    pub is_down: bool,
    pub is_drawn: Cell<bool>,
}

impl Hold {
    /// Fills it while it is pressed and lets it run back when not. A frame counts for a twentieth of a second at most, so
    /// that a window that hangs for a moment deletes nothing. Returns whether it still moves.
    pub fn tick(&mut self, dt: f32) -> bool {
        let dt = dt.min(0.05);
        self.share += if self.is_down { dt / HOLD } else { -dt / 0.3 };
        self.share = self.share.clamp(0.0, 1.0);
        self.is_down || self.share > 0.0
    }

    /// Returns whether it was kept pressed until it was full.
    pub fn is_full(&self) -> bool {
        self.is_down && self.share >= 1.0
    }
}

/// A box that grows out of the place that was clicked, and shrinks back into it.
pub struct Popup {
    pub origin: Point<Pixels>,
    pub grown: Spring,
    pub is_open: bool,
}

impl Popup {
    /// Opens a box at a place in the window. With `calm` it is there at once.
    pub fn new(origin: Point<Pixels>, calm: bool) -> Self {
        Self {
            origin,
            grown: Spring::at(if calm { 1.0 } else { 0.08 }),
            is_open: true,
        }
    }

    /// Moves on by `dt` seconds. Returns whether it still moves.
    pub fn tick(&mut self, dt: f32, calm: bool) -> bool {
        self.grown
            .tick(if self.is_open { 1.0 } else { 0.0 }, dt, calm)
    }

    /// Returns whether it has shrunk away.
    pub fn is_gone(&self) -> bool {
        !self.is_open && self.grown.value < 0.06
    }
}

/// Fills its parent with what `paint` draws at the size the box around it has grown to, for grounds and edges, which do not
/// grow along with the text by themselves.
pub fn growing(
    popup: &Popup,
    paint: impl Fn(Bounds<Pixels>, f32, &mut Window) + 'static,
) -> impl IntoElement {
    let (origin, scale) = (popup.origin, popup.grown.value.max(0.0));
    canvas(
        |_, _, _| {},
        move |bounds: Bounds<Pixels>, _, window, _| {
            paint(scaled(bounds, origin, scale), scale, window);
        },
    )
    .absolute()
    .inset_0()
}

/// How far a box was dragged, where the pointer holds it, and how much it swings while it is pulled.
#[derive(Default)]
pub struct Drag {
    pub moved: [f32; 2],
    pub grabbed: Option<Point<Pixels>>,
    pub tilt: Spring,
    last: f32,
}

impl Drag {
    /// Takes hold of the box at a place in the window.
    pub fn grab(&mut self, at: Point<Pixels>) {
        let [x, y] = self.moved.map(px);
        self.grabbed = Some(at - point(x, y));
    }

    /// Moves the box with the pointer that holds it.
    pub fn follow(&mut self, at: Point<Pixels>) {
        if let Some(held) = self.grabbed {
            self.moved = [f32::from(at.x - held.x), f32::from(at.y - held.y)];
        }
    }

    /// Moves on by `dt` seconds: the faster the box is pulled sideways, the more it swings. Returns whether it still
    /// does.
    pub fn tick(&mut self, dt: f32, calm: bool) -> bool {
        let speed = (self.moved[0] - self.last) / dt.max(0.001);
        self.last = self.moved[0];
        let goal = (speed * 0.000_04).clamp(-MOST_TILT, MOST_TILT);
        self.tilt.pull(goal, 170.0, 9.0, dt, calm)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Scroller {
    #[default]
    Page,
    Panel,
}

/// The scrolling part that was pulled past its end, and how far: down past its top above 0, up past its end below 0.
#[derive(Default)]
pub struct Pull {
    who: Scroller,
    by: Spring,
}

impl Pull {
    /// Takes a turn of the wheel on a part that is scrolled to `offset`, from 0 to `-most`. Only what goes past an end
    /// pulls, and the farther it is pulled already, the less.
    pub fn wheel(&mut self, who: Scroller, delta: f32, offset: f32, most: f32) {
        let is_past = delta > 0.0 && offset > -1.0 || delta < 0.0 && offset < 1.0 - most;
        if most < 1.0 || !is_past {
            return;
        }
        if self.who != who {
            *self = Self {
                who,
                by: Spring::default(),
            };
        }
        let left = 1.0 - (self.by.value.abs() / MOST_PULL).min(1.0);
        self.by.speed += delta.clamp(-120.0, 120.0) * 13.0 * left;
    }

    /// Lets it snap back. Returns whether it still moves.
    pub fn tick(&mut self, dt: f32, calm: bool) -> bool {
        self.by.pull(0.0, 260.0, 25.0, dt, calm)
    }

    /// Returns how far a part is pulled now.
    pub fn of(&self, who: Scroller) -> f32 {
        let by = self.by.value.clamp(-MOST_PULL, MOST_PULL);
        if self.who == who { by } else { 0.0 }
    }
}

/// Makes a column with `gap` between its parts. When it is pulled past an end, the parts move apart and that end stays
/// where it is.
pub fn elastic(parts: Vec<gpui::AnyElement>, gap: f32, pull: f32) -> Div {
    let gaps = parts.len().saturating_sub(1).max(1) as f32;
    div()
        .relative()
        .flex_none()
        .top(px(pull.min(0.0)))
        .flex()
        .flex_col()
        .gap(px(gap + pull.abs() / gaps))
        .children(parts)
}

/// Fills a button from the left up to a share of its width, and writes its text again where it is filled.
pub fn fill_up(
    share: f32,
    color: Rgba,
    text: impl Into<SharedString>,
    ink: Rgba,
    letters: f32,
) -> impl IntoElement {
    let text = text.into();
    canvas(
        |_, _, _| {},
        move |bounds: Bounds<Pixels>, _, window, cx| {
            let filled = size(
                bounds.size.width * share.clamp(0.0, 1.0),
                bounds.size.height,
            );
            let mask = ContentMask {
                bounds: Bounds::new(bounds.origin, filled),
            };
            window.with_content_mask(Some(mask), |window| {
                window.paint_quad(fill(bounds, color).corner_radii(bounds.size.height / 2.0));
                let line = shape(&text, letters, ink, window);
                let at = bounds.center() - point(line.width / 2.0, px(10.0));
                line.paint(at, px(20.0), TextAlign::Left, None, window, cx)
                    .ok();
            });
        },
    )
    .absolute()
    .inset_0()
}

/// Makes a grey bar that light runs over, for something that is not known yet.
pub fn shimmer(wide: f32, time: f32) -> impl IntoElement {
    const BAND: f32 = 160.0;
    const WAY: f32 = 1500.0;
    canvas(
        |_, _, _| {},
        move |bounds: Bounds<Pixels>, _, window, _| {
            window.paint_quad(fill(bounds, rgba(0xffffff1c)).corner_radii(px(5.0)));
            let left = bounds.origin.x.min(px(0.0)) + px((time * 1100.0) % WAY);
            window.with_content_mask(Some(ContentMask { bounds }), |window| {
                for (from, angle) in [(left - px(BAND), 90.0), (left, 270.0)] {
                    let half = Bounds::new(
                        point(from, bounds.origin.y),
                        size(px(BAND), bounds.size.height),
                    );
                    let clear = linear_color_stop(rgba(0xffffff00), 0.0);
                    let light = linear_color_stop(rgba(0xffffff38), 1.0);
                    window.paint_quad(fill(half, linear_gradient(angle, clear, light)));
                }
            });
        },
    )
    .w(px(wide))
    .h(px(10.0))
}

/// Draws a magnifying glass in the middle of its parent.
pub fn magnifier(color: Rgba) -> impl IntoElement {
    canvas(
        |_, _, _| {},
        move |bounds: Bounds<Pixels>, _, window, _| {
            let middle = bounds.center() - point(px(1.5), px(1.5));
            let side = point(px(5.0), px(0.0));
            let mut path = PathBuilder::stroke(px(1.8));
            path.move_to(middle - side);
            for end in [middle + side, middle - side] {
                path.arc_to(point(px(5.0), px(5.0)), px(0.0), false, true, end);
            }
            path.move_to(middle + point(px(3.7), px(3.7)));
            path.line_to(middle + point(px(8.0), px(8.0)));
            if let Ok(path) = path.build() {
                window.paint_path(path, color);
            }
        },
    )
    .size_full()
}

impl PackGuard {
    /// Takes a turn of the wheel over a part that is scrolled to `offset`, at most to `most`, and stretches it when it
    /// is at its end already.
    pub(crate) fn wheel(
        &mut self,
        who: Scroller,
        event: &ScrollEvent,
        offset: Point<Pixels>,
        most: Point<Pixels>,
        window: &mut Window,
    ) {
        let delta = event.delta.pixel_delta(window.line_height()).y;
        if !self.calm {
            self.pull
                .wheel(who, delta.into(), offset.y.into(), most.y.into());
            window.refresh();
        }
    }

    /// Starts to fill the button that deletes this.
    pub fn press_hold(&mut self, what: Held, cx: &mut Context<Self>) {
        let share = self.hold.take().filter(|hold| hold.what == what);
        self.hold = Some(Hold {
            what,
            share: share.map_or(0.0, |hold| hold.share),
            is_down: true,
            is_drawn: Cell::new(true),
        });
        cx.notify();
    }

    /// Lets the button that is kept pressed run back.
    pub fn release_hold(&mut self, cx: &mut Context<Self>) {
        if let Some(hold) = &mut self.hold {
            hold.is_down = false;
            cx.notify();
        }
    }

    /// Deletes what a button was kept pressed for.
    pub(crate) fn finish_hold(&mut self, what: Held, cx: &mut Context<Self>) {
        match what {
            Held::Past(id) => self.delete_past(Some(id), cx),
            Held::History => self.delete_past(None, cx),
            Held::Rule(index) => self.delete_rule(index, cx),
        }
    }

    /// Makes a small button that deletes something only when it is kept pressed, with the mouse, Enter or Space, until it
    /// is full. Let go before, and it runs back. A key that is still down from the last time starts nothing. The window
    /// hears when a key is let go, because the button may have lost the keyboard by then.
    pub(crate) fn hold_button(
        &self,
        id: &'static str,
        text: &'static str,
        what: Held,
        cx: &mut Context<Self>,
    ) -> Stateful<Div> {
        const RED: u32 = 0xb8301fff;
        let hold = self.hold.as_ref().filter(|hold| hold.what == what);
        let share = hold.map_or(0.0, |hold| {
            hold.is_drawn.set(true);
            hold.share
        });
        let by_key = what.clone();
        let nothing = |_: &ClickEvent, _: &mut Window, _: &mut App| {};
        button(id, text, Tone::Plain, Some(Box::new(nothing)))
            .h(px(32.0))
            .px(px(13.0))
            .text_size(px(14.0))
            .when(share > 0.0, |button| {
                button.child(fill_up(share, rgba(RED), text, rgba(0xffffffff), 14.0))
            })
            .on_mouse_down(
                MouseButton::Left,
                cx.listener(move |this, _, _, cx| this.press_hold(what.clone(), cx)),
            )
            .on_mouse_up(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| this.release_hold(cx)),
            )
            .on_mouse_up_out(
                MouseButton::Left,
                cx.listener(|this, _, _, cx| this.release_hold(cx)),
            )
            .on_key_down(cx.listener(move |this, event: &KeyDownEvent, _, cx| {
                if matches!(event.keystroke.key.as_str(), "enter" | "space") {
                    cx.stop_propagation();
                    if !event.is_held {
                        this.press_hold(by_key.clone(), cx);
                    }
                }
            }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FRAME: f32 = 1.0 / 60.0;

    #[test]
    fn a_button_is_full_only_when_it_is_kept_pressed() {
        let mut hold = Hold {
            what: Held::History,
            share: 0.0,
            is_down: true,
            is_drawn: Cell::new(true),
        };
        hold.tick(10.0);
        assert!(!hold.is_full(), "a hanging window fills nothing");
        let frames = (1..)
            .take_while(|_| hold.tick(FRAME) && !hold.is_full())
            .count();
        assert!((40..60).contains(&frames), "{frames}");
        hold.share = 0.9;
        hold.is_down = false;
        let back = (1..)
            .take_while(|_| hold.tick(FRAME) && !hold.is_full())
            .count();
        assert!(back < 30 && hold.share == 0.0, "{back}");
    }

    #[test]
    fn a_page_is_pulled_only_past_its_ends_and_snaps_back() {
        let mut pull = Pull::default();
        pull.wheel(Scroller::Page, -60.0, -100.0, 400.0);
        pull.wheel(Scroller::Page, 60.0, 0.0, 0.0);
        assert!(!pull.tick(FRAME, false), "it only scrolls");
        for (delta, offset) in [(60.0, 0.0), (-60.0, -400.0)] {
            pull.wheel(Scroller::Page, delta, offset, 400.0);
            let mut most = 0.0f32;
            while pull.tick(FRAME, false) {
                most = most.max(pull.of(Scroller::Page) * delta.signum());
                assert_eq!(pull.of(Scroller::Panel), 0.0);
            }
            assert!(most > 8.0 && most < MOST_PULL, "{most}");
            assert_eq!(pull.of(Scroller::Page), 0.0);
        }
    }

    #[test]
    fn a_box_swings_more_the_faster_it_is_pulled_and_comes_to_rest() {
        let swing = |step: f32| {
            let mut drag = Drag::default();
            drag.grab(point(px(100.0), px(100.0)));
            for frame in 1..=12 {
                drag.follow(point(px(100.0 + step * frame as f32), px(100.0)));
                drag.tick(FRAME, false);
            }
            let most = drag.tilt.value;
            assert_eq!(drag.moved, [step * 12.0, 0.0]);
            let rest = (0..300).take_while(|_| drag.tick(FRAME, false)).count();
            assert!(rest < 300, "it never rests");
            most
        };
        assert!(swing(4.0) > 0.0);
        assert!(swing(12.0) > swing(4.0) * 2.0);
        assert!(swing(-12.0) < 0.0);
        assert!(swing(200.0) < MOST_TILT * 1.6);
    }
}
