use gpui::{
    App, Bounds, BoxShadow, ClickEvent, Corners, CursorStyle, Div, ElementId, FontWeight,
    KeyDownEvent, Pixels, Rgba, SharedString, Stateful, Window, canvas, div, fill, point,
    prelude::*, px, rgb, rgba, size,
};
use packguard_glass::{PanelStyle, paint_panel};

use crate::{ink, intro::mix, motion::Glide, soft};

pub const SWITCH_WIDTH: f32 = 52.0;
pub const CONTROL_HEIGHT: f32 = 28.0;
const KNOB: f32 = 20.0;
const INSET: f32 = 4.0;
const RING: u32 = 0x8fc7ff;
const BUTTON: &str = "button";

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

/// Lets the keyboard reach a control and shows a ring around it while it is there.
pub fn reachable(control: Stateful<Div>) -> Stateful<Div> {
    control
        .tab_index(0)
        .border_2()
        .border_color(rgba(0x00000000))
        .focus_visible(|control| control.border_color(rgb(RING)))
}

/// Makes a button with text. The white one of `Tone::Main` marks the next click, so there is one at a time. Without
/// `on_click` it is greyed out and the keyboard skips it.
pub fn button(
    id: impl Into<ElementId>,
    text: impl Into<SharedString>,
    tone: Tone,
    on_click: Option<OnClick>,
) -> Stateful<Div> {
    let text = text.into();
    let can_press = on_click.is_some();
    let (tint, color) = match tone {
        Tone::Main if can_press => ([0.95, 0.96, 0.95, 0.90], rgb(0x191b1f)),
        Tone::Danger => ([0.68, 0.17, 0.13, 0.80], rgb(0xffffff)),
        _ => ([1.0, 1.0, 1.0, 0.10], ink()),
    };
    let style = PanelStyle::control(18.0, tint).opacity(if can_press { 1.0 } else { 0.4 });
    let button = div()
        .id(id)
        .group(BUTTON)
        .role(gpui::Role::Button)
        .aria_label(text.clone())
        .relative()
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
        .text_color(color)
        .child(glass(style))
        .when(can_press, |button| {
            let light = div().absolute().inset_0().rounded(px(18.0));
            button.child(light.group_hover(BUTTON, |light| light.bg(rgba(0xffffff24))))
        })
        .child(div().relative().child(text));
    match on_click {
        Some(on_click) => reachable(button).cursor_pointer().on_click(on_click),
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

/// Returns the tint of a capsule whose knob is a share of the way to "on": a calm steel blue, since green is for harmless
/// packages and white for the next click.
fn capsule_tint(on: f32) -> [f32; 4] {
    let color = mix(rgb(0x4a505b), rgb(0x7389a8), on.clamp(0.0, 1.0));
    [color.r, color.g, color.b, 0.45 + 0.4 * on.clamp(0.0, 1.0)]
}

/// Returns the height of a drop that is stretched to a width: flatter when it is wide, taller when it is pressed
/// together, so that it keeps about the same size.
fn drop_height(rest: f32, wide: f32, rest_wide: f32) -> f32 {
    rest * (rest_wide / wide.max(1.0)).sqrt().clamp(0.72, 1.18)
}

/// Paints the knob of a switch from one edge to the other. While it is stretched it is clear glass, at rest it is solid.
fn paint_knob(bounds: Bounds<Pixels>, left: f32, right: f32, color: Rgba, window: &mut Window) {
    let left = left.max(2.0);
    let wide = (right.min(SWITCH_WIDTH - 2.0) - left).max(KNOB * 0.7);
    let tall = drop_height(KNOB, wide, KNOB);
    let knob = Bounds::new(
        bounds.origin + point(px(left), px((CONTROL_HEIGHT - tall) / 2.0)),
        size(px(wide), px(tall)),
    );
    let corners = Corners::all(px(wide.min(tall) / 2.0));
    let shade = BoxShadow::new(px(0.0), px(1.5), gpui::black().opacity(0.4)).blur_radius(px(4.0));
    window.paint_drop_shadows(knob, corners, &[shade]);
    let clear = ((wide / KNOB - 1.0) * 2.2).clamp(0.0, 0.7);
    if clear > 0.0 {
        let style = PanelStyle::control(tall / 2.0, [1.0, 1.0, 1.0, 0.15]);
        paint_panel(window, knob, style);
    }
    let color = Rgba {
        a: 1.0 - clear,
        ..color
    };
    window.paint_quad(fill(knob, color).corner_radii(corners));
}

/// Paints the highlight that lies on the picked one of several values, each `wide` across. While it slides it is
/// stretched, and flatter.
pub fn paint_highlight(bounds: Bounds<Pixels>, wide: f32, knob: Glide, window: &mut Window) {
    const GAP: f32 = 2.0;
    let left = (wide * knob.left.value + GAP).max(GAP);
    let last = f32::from(bounds.size.width) - GAP;
    let right = (wide * (knob.right.value + 1.0) - GAP).min(last);
    let across = (right - left).max(wide * 0.6);
    let rest = f32::from(bounds.size.height) - 2.0 * GAP;
    let tall = drop_height(rest, across, wide - 2.0 * GAP).min(rest + 2.0);
    let top = (f32::from(bounds.size.height) - tall) / 2.0;
    let highlight = Bounds::new(
        bounds.origin + point(px(left), px(top)),
        size(px(across), px(tall)),
    );
    let style = PanelStyle::control(tall / 2.0, [1.0, 1.0, 1.0, 0.22]);
    paint_panel(window, highlight, style);
}

/// Makes a switch: a glass capsule with a knob, on the left when off and on the right when on. `knob` is where the
/// knob is now, from 0 to 1. Without `on_press` it is dimmed and does nothing.
pub fn switch(
    id: &'static str,
    label: impl Into<SharedString>,
    on: bool,
    knob: Glide,
    on_press: Option<OnClick>,
) -> Stateful<Div> {
    let picture = canvas(
        |_, _, _| {},
        move |bounds: Bounds<Pixels>, _, window, _| {
            let share = knob.middle().clamp(0.0, 1.0);
            let style = PanelStyle::control(CONTROL_HEIGHT / 2.0, capsule_tint(share));
            paint_panel(window, bounds, style);
            let room = SWITCH_WIDTH - 2.0 * INSET - KNOB;
            let left = INSET + room * knob.left.value;
            let right = INSET + KNOB + room * knob.right.value;
            let color = mix(rgb(0xc4c9d1), rgb(0xffffff), share);
            paint_knob(bounds, left, right, color, window);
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
    knob: Glide,
    on_pick: Option<OnPick>,
) -> Stateful<Div> {
    let count = labels.len();
    let picture = canvas(
        |_, _, _| {},
        move |bounds: Bounds<Pixels>, _, window, _| {
            paint_panel(window, bounds, PanelStyle::well(CONTROL_HEIGHT / 2.0));
            paint_highlight(bounds, wide, knob, window);
        },
    );
    let texts = labels.iter().enumerate().map(|(index, label)| {
        let near = (1.0 - (knob.middle() - index as f32).abs()).clamp(0.0, 1.0);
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
            .text_color(mix(soft(), rgb(0xffffff), near))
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
