mod drawer;
mod gpu;

use std::sync::Arc;

use gpui::{Bounds, Pixels, Window, point, px, size};

pub use drawer::{Stats, stats};

/// Makes glass available to every window opened after this. Call it before opening one.
pub fn install() {
    gpui_renderer_d3d11::install_glass_drawer(drawer::create);
}

/// How a panel looks: lengths in logical pixels, the angle it is turned by in radians, the tint as red, green, blue and
/// strength, the rest from 0 to 1. `spread` is how far the edge splits colours, `shine` how much light its rim catches.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PanelStyle {
    pub corner_radius: f32,
    pub blur: f32,
    pub opacity: f32,
    pub scale: f32,
    pub tint: [f32; 4],
    pub bevel: f32,
    pub bend: f32,
    pub spread: f32,
    pub shine: f32,
    pub shadow: f32,
    pub turn: f32,
}

impl PanelStyle {
    /// Returns the glass of an ordinary panel, solid enough for text.
    pub fn new(corner_radius: f32, blur: f32) -> Self {
        Self {
            corner_radius,
            blur,
            opacity: 1.0,
            scale: 1.0,
            tint: [0.13, 0.15, 0.20, 0.30],
            bevel: 30.0,
            bend: 66.0,
            spread: 0.10,
            shine: 1.0,
            shadow: 0.42,
            turn: 0.0,
        }
    }

    /// Returns the glass of a gate: almost clear and thick as a lens, so that what passes behind it is bent a lot.
    pub fn gate(corner_radius: f32) -> Self {
        Self {
            tint: [0.75, 0.85, 1.0, 0.05],
            bevel: corner_radius * 1.05,
            bend: corner_radius * 2.1,
            spread: 0.22,
            shine: 1.25,
            shadow: 0.45,
            ..Self::new(corner_radius, 0.8)
        }
    }

    /// Returns the glass of a box that lies on another panel and holds text: a little lighter than what it lies on, with
    /// no shadow, so that boxes side by side can be drawn together.
    pub fn card(corner_radius: f32) -> Self {
        Self {
            tint: [0.80, 0.87, 1.0, 0.06],
            bevel: 16.0,
            bend: 30.0,
            shine: 0.75,
            shadow: 0.0,
            ..Self::new(corner_radius, 5.0)
        }
    }

    /// Returns the dark, calm glass under a list or a text field.
    pub fn well(corner_radius: f32) -> Self {
        Self {
            tint: [0.045, 0.05, 0.065, 0.46],
            bevel: 11.0,
            bend: 20.0,
            shine: 0.55,
            shadow: 0.0,
            ..Self::new(corner_radius, 8.0)
        }
    }

    /// Returns the glass of a small control in a colour of its own.
    pub fn control(corner_radius: f32, tint: [f32; 4]) -> Self {
        Self {
            tint,
            bevel: 10.0,
            bend: 16.0,
            spread: 0.14,
            shadow: 0.0,
            ..Self::new(corner_radius, 2.5)
        }
    }

    /// Returns the same glass at another opacity.
    pub fn opacity(self, opacity: f32) -> Self {
        Self { opacity, ..self }
    }
}

/// Paints a glass panel that blurs and bends what has been painted so far. What is painted later covers it.
pub fn paint_panel(window: &mut Window, bounds: Bounds<Pixels>, style: PanelStyle) {
    if style.opacity <= 0.0 || style.scale <= 0.0 {
        return;
    }
    let unit = window.scale_factor();
    let panel = drawer::PanelItem {
        rect: [
            bounds.origin.x.into(),
            bounds.origin.y.into(),
            bounds.size.width.into(),
            bounds.size.height.into(),
        ]
        .map(|value: f32| value * unit),
        style,
        unit,
    };
    let mut reach = if style.shadow > 0.0 {
        Bounds {
            origin: bounds.origin - point(px(60.0), px(46.0)),
            size: bounds.size + size(px(120.0), px(120.0)),
        }
    } else {
        bounds
    };
    if style.turn != 0.0 {
        let more = style.turn.sin().abs() / 2.0;
        let more = point(bounds.size.height * more, bounds.size.width * more);
        reach.origin -= more;
        reach.size = reach.size + size(more.x * 2.0, more.y * 2.0);
    }
    window.paint_glass(reach, Arc::new(drawer::Item::Panel(panel)));
}

/// A round point: its middle and radius in logical pixels, its colour, how solid it is and how clear the ring around it is.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Dot {
    pub center: [f32; 2],
    pub radius: f32,
    pub color: [f32; 3],
    pub alpha: f32,
    pub ring: f32,
}

/// Paints the dark ground of faint code lines over all of `bounds` and the points on it. A parent must not clip it.
pub fn paint_ground(window: &mut Window, bounds: Bounds<Pixels>, dots: &[Dot]) {
    let item = drawer::GroundItem::new(bounds, window.scale_factor(), dots);
    window.paint_glass(bounds, Arc::new(drawer::Item::Ground(item)));
}
