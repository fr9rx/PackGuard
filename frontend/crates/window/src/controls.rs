use gpui::{
    App, Bounds, BoxShadow, ClickEvent, Corners, CursorStyle, Div, ElementId, FontWeight,
    KeyDownEvent, Pixels, Rgba, SharedString, Stateful, Window, canvas, div, fill, point,
    prelude::*, px, rgb, rgba, size,
};
use packguard_glass::{PanelStyle, paint_panel};

use crate::{ink, intro::mix, motion::Spring, soft};

pub const SWITCH_WIDTH: f32 = 52.0;
pub const CONTROL_HEIGHT: f32 = 28.0;
const KNOB: f32 = 20.0;
const INSET: f32 = 4.0;
const RING: u32 = 0x8fc7ff;

type OnClick = Box<dyn Fn(&ClickEvent, &mut Window, &mut App)>;
type OnPick = std::rc::Rc<dyn Fn(usize, &mut Window, &mut App)>;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Main,
    Plain,
    Danger,
}

/// Fills its parent with a glass panel.
pub fn glass(style: PanelStyle) -> impl IntoElement {
    canvas(
        |_, _, _| {},
        move |bounds: Bounds<Pixels>, _, window, _| paint_panel(window, bounds, style),
    )
    .absolute()
    .inset_0()
}

/// Returns the soft shadow of solid boxes.
pub fn shadow() -> Vec<BoxShadow> {
    vec![BoxShadow::new(px(0.0), px(14.0), gpui::black().opacity(0.45)).blur_radius(px(20.0))]
}

/// Lets the keyboard reach a control and shows a ring around it while it is there.
pub fn reachable(control: Stateful<Div>) -> Stateful<Div> {
    control
        .tab_index(0)
        .border_2()
        .border_color(rgba(0x00000000))
        .focus_visible(|control| control.border_color(rgb(RING)))
}

/// Makes a button with text. Without `on_click` it is greyed out and the keyboard skips it.
pub fn button(
    id: impl Into<ElementId>,
    text: impl Into<SharedString>,
    tone: Tone,
    on_click: Option<OnClick>,
) -> Stateful<Div> {
    let (back, hovered, color) = match tone {
        Tone::Main => (rgb(0xf3f4f1), rgb(0xffffff), rgb(0x191b1f)),
        Tone::Plain => (rgba(0xffffff17), rgba(0xffffff2b), ink()),
        Tone::Danger => (rgb(0xb3372c), rgb(0xcc4a3e), rgb(0xffffff)),
    };
    let text = text.into();
    let button = div()
        .id(id)
        .role(gpui::Role::Button)
        .aria_label(text.clone())
        .flex_none()
        .h(px(36.0))
        .px(px(16.0))
        .flex()
        .items_center()
        .justify_center()
        .rounded(px(18.0))
        .text_size(px(15.0))
        .font_weight(FontWeight::MEDIUM)
        .whitespace_nowrap()
        .bg(back)
        .text_color(color)
        .child(text);
    match on_click {
        Some(on_click) => reachable(button)
            .cursor_pointer()
            .hover(move |button| button.bg(hovered))
            .on_click(on_click),
        None => button.opacity(0.45),
    }
}

/// Makes a button without a background, for lists and corners.
pub fn quiet_button(
    id: impl Into<ElementId>,
    text: impl Into<SharedString>,
    on_click: impl Fn(&ClickEvent, &mut Window, &mut App) + 'static,
) -> Stateful<Div> {
    let text = text.into();
    let button = div()
        .id(id)
        .role(gpui::Role::Button)
        .aria_label(text.clone())
        .flex_none()
        .h(px(30.0))
        .px(px(10.0))
        .flex()
        .items_center()
        .justify_center()
        .rounded(px(15.0))
        .text_size(px(14.0))
        .text_color(soft())
        .whitespace_nowrap()
        .cursor_pointer()
        .hover(|button| button.bg(rgba(0xffffff21)).text_color(ink()))
        .child(text);
    reachable(button).on_click(on_click)
}

/// Returns the tint of a capsule whose knob is a share of the way to "on".
fn capsule_tint(on: f32) -> [f32; 4] {
    let color = mix(rgb(0x6d7480), rgb(0x2fae4e), on.clamp(0.0, 1.0));
    [color.r, color.g, color.b, 0.45 + 0.35 * on.clamp(0.0, 1.0)]
}

/// Paints a round knob, wider the faster it moves, as a drop would be.
fn paint_knob(bounds: Bounds<Pixels>, x: f32, wide: f32, color: Rgba, window: &mut Window) {
    let knob = Bounds::new(
        bounds.origin + point(px(x), px(INSET)),
        size(px(wide), px(KNOB)),
    );
    let corners = Corners::all(px(KNOB / 2.0));
    let shade = BoxShadow::new(px(0.0), px(1.5), gpui::black().opacity(0.4)).blur_radius(px(4.0));
    window.paint_drop_shadows(knob, corners, &[shade]);
    window.paint_quad(fill(knob, color).corner_radii(corners));
}

/// Makes a switch: a glass capsule with a knob, on the left when off and on the right when on. `knob` is where the
/// knob is now, from 0 to 1. Without `on_press` it is dimmed and does nothing.
pub fn switch(
    id: &'static str,
    label: impl Into<SharedString>,
    on: bool,
    knob: Spring,
    on_press: Option<OnClick>,
) -> Stateful<Div> {
    let picture = canvas(
        |_, _, _| {},
        move |bounds: Bounds<Pixels>, _, window, _| {
            let style = PanelStyle::control(CONTROL_HEIGHT / 2.0, capsule_tint(knob.value));
            paint_panel(window, bounds, style);
            let stretch = (knob.speed.abs() * 0.7).min(7.0);
            let room = SWITCH_WIDTH - 2.0 * INSET - KNOB;
            let x = INSET + room * knob.value - stretch * knob.value.clamp(0.0, 1.0);
            let color = mix(rgb(0xc4c9d1), rgb(0xffffff), knob.value.clamp(0.0, 1.0));
            paint_knob(bounds, x, KNOB + stretch, color, window);
        },
    );
    let control = div()
        .id(id)
        .role(gpui::Role::Switch)
        .aria_label(label)
        .aria_toggled(on.into())
        .flex_none()
        .p(px(1.0))
        .rounded(px(18.0))
        .child(picture.w(px(SWITCH_WIDTH)).h(px(CONTROL_HEIGHT)));
    match on_press {
        Some(on_press) => reachable(control).cursor_pointer().on_click(on_press),
        None => control
            .border_2()
            .border_color(rgba(0x00000000))
            .opacity(0.4)
            .cursor(CursorStyle::OperationNotAllowed),
    }
}

/// Makes a capsule with one segment per value, and a knob that slides to the picked one. `knob` is where the knob is
/// now, counted in segments. The arrow keys pick the neighbour.
pub fn segments(
    id: &'static str,
    labels: &'static [&'static str],
    wide: f32,
    picked: usize,
    knob: Spring,
    on_pick: Option<OnPick>,
) -> Stateful<Div> {
    let count = labels.len();
    let picture = canvas(
        |_, _, _| {},
        move |bounds: Bounds<Pixels>, _, window, _| {
            let capsule = PanelStyle::control(CONTROL_HEIGHT / 2.0, capsule_tint(0.0));
            paint_panel(window, bounds, capsule);
            let knob_bounds = Bounds::new(
                bounds.origin + point(px(2.0 + (wide) * knob.value), px(2.0)),
                size(px(wide - 4.0), px(CONTROL_HEIGHT - 4.0)),
            );
            let corners = Corners::all(px(CONTROL_HEIGHT / 2.0 - 2.0));
            window.paint_quad(fill(knob_bounds, rgb(0xe9ebee)).corner_radii(corners));
        },
    );
    let texts = labels.iter().enumerate().map(|(index, label)| {
        let near = (1.0 - (knob.value - index as f32).abs()).clamp(0.0, 1.0);
        let on_pick = on_pick.clone();
        div()
            .id(index)
            .w(px(wide))
            .h_full()
            .flex()
            .items_center()
            .justify_center()
            .text_size(px(13.5))
            .font_weight(FontWeight::MEDIUM)
            .text_color(mix(ink(), rgb(0x191b1f), near))
            .when_some(on_pick, |text, on_pick| {
                text.on_click(move |_, window, cx| on_pick(index, window, cx))
            })
            .child(*label)
    });
    let control = div()
        .id(id)
        .role(gpui::Role::RadioGroup)
        .aria_label(id)
        .aria_value(labels[picked.min(count - 1)])
        .flex_none()
        .rounded(px(18.0))
        .p(px(1.0))
        .child(
            div()
                .relative()
                .w(px(wide * count as f32))
                .h(px(CONTROL_HEIGHT))
                .child(picture.absolute().inset_0())
                .child(div().relative().size_full().flex().children(texts)),
        );
    match on_pick {
        Some(on_pick) => reachable(control).cursor_pointer().on_key_down(
            move |event: &KeyDownEvent, window, cx| {
                let next = match event.keystroke.key.as_str() {
                    "left" => picked.checked_sub(1),
                    "right" => Some(picked + 1).filter(|next| *next < count),
                    "space" | "enter" => Some((picked + 1) % count),
                    _ => None,
                };
                if let Some(next) = next {
                    on_pick(next, window, cx);
                    cx.stop_propagation();
                }
            },
        ),
        None => control
            .border_2()
            .border_color(rgba(0x00000000))
            .opacity(0.4)
            .cursor(CursorStyle::OperationNotAllowed),
    }
}

/// Makes a heading.
pub fn title(text: impl Into<SharedString>) -> Div {
    div()
        .text_size(px(22.0))
        .line_height(px(26.4))
        .font_weight(FontWeight::BOLD)
        .child(text.into())
}

/// Makes a smaller heading for a part of a panel.
pub fn heading(text: impl Into<SharedString>) -> Div {
    div()
        .text_size(px(13.0))
        .font_weight(FontWeight::BOLD)
        .text_color(soft())
        .child(text.into())
}

/// Makes a line of quiet, wrapped text.
pub fn note(text: impl Into<SharedString>) -> Div {
    div()
        .text_size(px(13.5))
        .line_height(px(18.5))
        .text_color(soft())
        .child(text.into())
}

/// Makes a bar that is filled to a share from 0 to 1.
pub fn progress_bar(share: f32, color: Rgba) -> Div {
    div()
        .w_full()
        .h(px(6.0))
        .rounded(px(3.0))
        .bg(rgba(0xffffff1f))
        .child(
            div()
                .h_full()
                .w(gpui::relative(share.clamp(0.0, 1.0)))
                .rounded(px(3.0))
                .bg(color),
        )
}

/// Returns `3 packages` or `1 package`.
pub fn some(count: usize, thing: &str) -> String {
    format!("{count} {thing}{}", if count == 1 { "" } else { "s" })
}
