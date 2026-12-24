mod drawer;
mod gpu;

use std::sync::Arc;

use gpui::{Bounds, Pixels, Window, point, px, size};

pub use drawer::{Stats, stats};

/// Makes glass available to every window opened after this. Call it before opening one.
pub fn install() {
    gpui_renderer_d3d11::install_glass_drawer(drawer::create);
}

/// How a panel looks: lengths in logical pixels, the tint as red, green, blue and strength, the rest from 0 to 1.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct PanelStyle {
    pub corner_radius: f32,
    pub blur: f32,
    pub opacity: f32,
    pub scale: f32,
    pub tint: [f32; 4],
    pub bevel: f32,
    pub bend: f32,
    pub shadow: f32,
}

impl PanelStyle {
    /// Returns the glass of an ordinary panel, solid enough for text.
    pub fn new(corner_radius: f32, blur: f32) -> Self {
        Self {
            corner_radius,
            blur,
            opacity: 1.0,
            scale: 1.0,
            tint: [38.0 / 255.0, 42.0 / 255.0, 50.0 / 255.0, 0.42],
            bevel: 26.0,
            bend: 38.0,
            shadow: 0.38,
        }
    }

    /// Returns the glass of a gate: clear, with wide edges that bend a lot.
    pub fn gate(corner_radius: f32) -> Self {
        Self {
            tint: [0.55, 0.6, 0.7, 0.10],
            bevel: 34.0,
            bend: 58.0,
            shadow: 0.3,
            ..Self::new(corner_radius, 5.0)
        }
    }

    /// Returns the glass of a small control in a colour of its own.
    pub fn control(corner_radius: f32, tint: [f32; 4]) -> Self {
        Self {
            tint,
            bevel: 8.0,
            bend: 9.0,
            shadow: 0.0,
            ..Self::new(corner_radius, 4.0)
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
    let reach = if style.shadow > 0.0 {
        Bounds {
            origin: bounds.origin - point(px(60.0), px(46.0)),
            size: bounds.size + size(px(120.0), px(120.0)),
        }
    } else {
        bounds
    };
    window.paint_glass(reach, Arc::new(drawer::Item::Panel(panel)));
}

/// A round point of light: its middle and radius in logical pixels, its colour, how solid it is and how much it glows.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Dot {
    pub center: [f32; 2],
    pub radius: f32,
    pub color: [f32; 3],
    pub alpha: f32,
    pub glow: f32,
}

/// Paints the dark, dotted ground over all of `bounds` and the points of light on it. A parent must not clip it.
pub fn paint_ground(window: &mut Window, bounds: Bounds<Pixels>, dots: &[Dot]) {
    let item = drawer::GroundItem::new(bounds, window.scale_factor(), dots);
    window.paint_glass(bounds, Arc::new(drawer::Item::Ground(item)));
}
