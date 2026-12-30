use std::{f32::consts::TAU, sync::Arc};

use gpui::{
    App, Bounds, BoxShadow, Corners, FontWeight, Hsla, PathBuilder, Pixels, Point, Rgba,
    ShapedLine, SharedString, TextAlign, TextRun, Window, fill, font, linear_color_stop,
    linear_gradient, point, px, rgb, size,
};

use crate::{
    SANS, ink,
    motion::{Chance, glide, part, smooth},
};

const TURN: f32 = 0.38;
const HIT: f32 = 0.62;
const LOCK: f32 = 0.86;
const UNFOLD: f32 = 0.98;
const STILL: f32 = 1.64;
const HELD: f32 = 1.72;
const LEAVE: f32 = 0.7;
const CALM: f32 = 0.3;

const SKY: u32 = 0x090a0e;
const STARS: usize = 220;
const SPARKS: usize = 18;

const SPECTRUM: [(f32, u32); 5] = [
    (0.0, 0xff5a4f),
    (0.3, 0xff9f2e),
    (0.5, 0xffd23b),
    (0.72, 0x3ecf6a),
    (1.0, 0x3a9bff),
];

const MARK_LEFT: f32 = 52.0;
const MARK_TOP: f32 = 38.0;
const MARK_WIDTH: f32 = 152.0;
const MARK_HEIGHT: f32 = 184.0;
const MARK_LINE: f32 = 16.0;

/// A star: its place from 0 to 1 across the window, its size, its light and where it is in its twinkle.
#[derive(Clone)]
struct Star {
    at: [f32; 2],
    size: f32,
    light: f32,
    twinkle: f32,
}

/// The opening screen: light hits the middle, the logo locks together and the name unfolds, then the app shows.
#[derive(Clone)]
pub struct Intro {
    time: f32,
    leaving: Option<f32>,
    calm: bool,
    stars: Arc<[Star]>,
}

impl Intro {
    /// Starts it. With `calm` it only fades in and out.
    pub fn new(calm: bool) -> Self {
        let mut chance = Chance(7);
        let stars = (0..STARS).map(|_| Star {
            at: [chance.draw(), chance.draw()],
            size: if chance.draw() < 0.12 { 2.0 } else { 1.0 },
            light: 0.25 + chance.draw() * 0.5,
            twinkle: chance.draw() * TAU,
        });
        Self {
            time: 0.0,
            leaving: None,
            calm,
            stars: stars.collect(),
        }
    }

    /// Moves on by `dt` seconds, at most a twentieth, so that a slow first frame does not swallow the start.
    /// Returns whether it is over.
    pub fn tick(&mut self, dt: f32) -> bool {
        let dt = dt.min(0.05);
        self.time += dt;
        let (held, leave) = if self.calm {
            (CALM, CALM)
        } else {
            (HELD, LEAVE)
        };
        if let Some(leaving) = &mut self.leaving {
            *leaving += dt;
            return *leaving >= leave;
        }
        if self.time >= held {
            self.leaving = Some(0.0);
        }
        false
    }

    /// Lets it fade into the app at once.
    pub fn skip(&mut self) {
        self.time = self.time.max(HELD);
        self.leaving.get_or_insert(0.0);
    }

    /// Returns whether clicks and keys still belong to it and not to the app.
    pub fn is_in_front(&self) -> bool {
        self.leaving.is_none()
    }

    /// Returns whether the app behind it can be left out. It is drawn again a moment before it shows, while nothing
    /// here moves, because its first frame takes longest.
    pub fn hides_app(&self) -> bool {
        self.leaving.is_none() && self.time < if self.calm { 0.0 } else { STILL }
    }

    /// Paints this moment: when it leaves, the picture first sinks into the sky, then the sky clears.
    pub fn paint(&self, bounds: Bounds<Pixels>, window: &mut Window, cx: &mut App) {
        let leave = if self.calm { CALM } else { LEAVE };
        let left = self.leaving.map_or(0.0, |time| part(time / leave));
        let mut shown = 1.0 - smooth(part(left / 0.45));
        let sky = 1.0 - smooth(part((left - 0.4) / 0.6));
        if self.calm {
            shown *= part(self.time / CALM);
        }
        window.paint_quad(fill(bounds, Hsla::from(rgb(SKY)).opacity(sky)));
        if shown == 0.0 {
            return;
        }

        let (width, height) = (f32::from(bounds.size.width), f32::from(bounds.size.height));
        let frame = Frame {
            time: if self.calm { HELD } else { self.time },
            shown,
            origin: bounds.origin,
            width,
            height,
            middle: [width / 2.0, height * 0.47],
        };
        frame.stars(&self.stars, window);
        if !self.calm {
            if frame.time < HIT {
                frame.beam(window);
            } else {
                frame.impact(window);
            }
        }
        if frame.time >= HIT {
            frame.name(window, cx);
        }
    }
}

/// One moment of it in a window of a certain size: how far all but the sky is faded in, and where the light hits.
struct Frame {
    time: f32,
    shown: f32,
    origin: Point<Pixels>,
    width: f32,
    height: f32,
    middle: [f32; 2],
}

impl Frame {
    /// Turns a place in the picture into one in the window.
    fn at(&self, [x, y]: [f32; 2]) -> Point<Pixels> {
        self.origin + point(px(x), px(y))
    }

    /// Returns a colour faded by mixing it with the sky. It stays solid, so overlapping pieces show no seams.
    fn solid(&self, color: Rgba, shown: f32) -> Rgba {
        mix(rgb(SKY), color, self.shown * shown)
    }

    /// Paints a soft round light.
    fn glow(&self, center: [f32; 2], radius: f32, color: Hsla, window: &mut Window) {
        let core = radius * 0.3;
        let corner = self.at([center[0] - core, center[1] - core]);
        let bounds = Bounds::new(corner, size(px(core * 2.0), px(core * 2.0)));
        let shadow = BoxShadow::new(px(0.0), px(0.0), color).blur_radius(px(radius * 0.4));
        window.paint_drop_shadows(bounds, Corners::all(px(core)), &[shadow]);
    }

    /// Paints the stars, which rush past while the light falls towards the middle.
    fn stars(&self, stars: &[Star], window: &mut Window) {
        const GROUPS: usize = 4;
        let zoom = |time: f32| match time {
            time if (TURN..HIT).contains(&time) => {
                1.0 + 5.0 * ((time - TURN) / (HIT - TURN)).powf(2.4)
            }
            _ => 1.0,
        };
        let (near, far) = (zoom(self.time), zoom(self.time - 0.018));
        let after = part((self.time - HIT) / 0.8);
        let dim = if self.time < HIT {
            1.0
        } else {
            0.45 + 0.2 * after
        };
        let place = |star: &Star, zoom: f32| {
            let x = self.middle[0] + (star.at[0] * self.width - self.middle[0]) * zoom;
            let y = self.middle[1] + (star.at[1] * self.height - self.middle[1]) * zoom;
            self.at([x, y])
        };
        if near > 1.03 {
            for group in 0..GROUPS {
                let mut streaks = PathBuilder::stroke(px(1.2));
                for star in stars.iter().skip(group).step_by(GROUPS) {
                    streaks.move_to(place(star, far));
                    streaks.line_to(place(star, near));
                }
                let light = 0.3 + 0.15 * group as f32;
                if let Ok(path) = streaks.build() {
                    window.paint_path(path, Hsla::from(ink()).opacity(light * self.shown));
                }
            }
            return;
        }
        for star in stars {
            let twinkle = 0.8 + 0.2 * (self.time * 2.4 + star.twinkle).sin();
            let light = star.light * twinkle * dim * self.shown;
            let bounds = Bounds::new(place(star, 1.0), size(px(star.size), px(star.size)));
            window.paint_quad(fill(bounds, Hsla::from(rgb(0xe2e4f0)).opacity(light)));
        }
    }

    /// Paints white light with a tail that spreads into colours, as behind a prism.
    fn beam(&self, window: &mut Window) {
        let from = [-0.02 * self.width, 0.12 * self.height];
        let turn = [
            from[0] + (self.middle[0] - from[0]) * 0.62,
            from[1] + (self.middle[1] - from[1]) * 0.5,
        ];
        let speed = part((self.time - TURN) / (HIT - TURN)).powf(2.4);
        let head = if self.time < TURN {
            between(from, turn, self.time / TURN)
        } else {
            between(turn, self.middle, speed)
        };
        let way = [turn[0] - from[0], turn[1] - from[1]];
        let length = way[0].hypot(way[1]);
        let way = [way[0] / length, way[1] / length];
        let side = [-way[1], way[0]];
        let tail = self.width * 0.3 * (self.time / 0.12).min(1.0) * (1.0 - 0.55 * speed);
        let thick = 1.2 + 7.0 * speed;
        let angle = way[0].atan2(-way[1]).to_degrees();
        let mut ray = |color: Hsla, thick: f32, spread: f32, reach: f32| {
            let end = [
                head[0] - way[0] * tail * reach + side[0] * tail * spread,
                head[1] - way[1] * tail * reach + side[1] * tail * spread,
            ];
            let mut path = PathBuilder::fill();
            path.move_to(self.at([head[0] + side[0] * thick, head[1] + side[1] * thick]));
            path.line_to(self.at(end));
            path.line_to(self.at([head[0] - side[0] * thick, head[1] - side[1] * thick]));
            path.close();
            if let Ok(path) = path.build() {
                let clear = linear_color_stop(color.opacity(0.0), 0.0);
                let full = linear_color_stop(color, 1.0);
                window.paint_path(path, linear_gradient(angle, clear, full));
            }
        };
        for (index, (_, color)) in SPECTRUM.iter().enumerate() {
            let spread = (index as f32 - 2.0) * 0.022;
            ray(Hsla::from(rgb(*color)).opacity(0.55), thick, spread, 1.0);
        }
        ray(gpui::white(), thick, 0.0, 0.55);
        self.glow(
            head,
            26.0 + 60.0 * speed,
            gpui::white().opacity(0.75),
            window,
        );
        self.glow(head, 12.0 + 40.0 * speed, gpui::white(), window);
        disc(self.at(head), thick, gpui::white(), window);
    }

    /// Paints the flash, the line of light and the sparks, which slow down in the air and fall.
    fn impact(&self, window: &mut Window) {
        let since = self.time - HIT;
        let flash = part(since / 0.42);
        if flash < 1.0 {
            let radius = self.width.min(self.height) * (0.3 + 0.16 * flash);
            let light = (1.0 - flash).powi(2);
            let warm = Hsla::from(rgb(0xfff4e2)).opacity(light);
            self.glow(self.middle, radius * 1.5, warm, window);
            self.glow(self.middle, radius * 0.7, warm, window);
        }
        let line = part(since / 0.62);
        if line < 1.0 {
            let reach = self.width * (0.28 + 0.2 * line);
            let light = (1.0 - line).powf(1.6);
            for (from, angle) in [(self.middle[0] - reach, 90.0), (self.middle[0], 270.0)] {
                let bounds = Bounds::new(
                    self.at([from, self.middle[1] - 1.0]),
                    size(px(reach), px(2.0)),
                );
                let clear = linear_color_stop(gpui::white().opacity(0.0), 0.0);
                let full = linear_color_stop(gpui::white().opacity(0.9 * light), 1.0);
                window.paint_quad(fill(bounds, linear_gradient(angle, clear, full)));
            }
        }
        let mut chance = Chance(23);
        for spark in 0..SPARKS {
            let angle = -TAU / 4.0 + (chance.draw() - 0.5) * TAU * 0.75;
            let speed = 250.0 + chance.draw() * 550.0;
            let life = 0.45 + chance.draw() * 0.5;
            if since >= life {
                continue;
            }
            let place = |time: f32| {
                let way = speed * 0.7 * (1.0 - (-time / 0.7).exp());
                [
                    self.middle[0] + angle.cos() * way,
                    self.middle[1] + angle.sin() * way + 550.0 * time * time,
                ]
            };
            let mut path = PathBuilder::stroke(px(1.3));
            path.move_to(self.at(place((since - 0.016).max(0.0))));
            path.line_to(self.at(place(since + 0.001)));
            if let Ok(path) = path.build() {
                let color = mix(
                    spectrum(spark as f32 / SPARKS as f32),
                    rgb(0xffffff),
                    0.35 * (1.0 - since / life),
                );
                let light = part((life - since) / 0.4) * self.shown;
                window.paint_path(path, Hsla::from(color).opacity(light));
            }
        }
    }

    /// Paints "Pack", the logo and "Guard". The logo comes together in the middle and makes room as the letters
    /// unfold: those next to it go first, and each comes from behind the last.
    fn name(&self, window: &mut Window, cx: &mut App) {
        let letters = (self.width * 0.078).clamp(40.0, 112.0);
        let unit = letters * 1.0 / MARK_HEIGHT;
        let gap = letters * 0.16;
        let before = shape("Pack", letters, ink(), window);
        let after = shape("Guard", letters, ink(), window);
        let mark = MARK_WIDTH * unit;
        let whole = f32::from(before.width) + f32::from(after.width) + mark + gap * 2.0;
        let start = self.middle[0] - whole / 2.0;
        let mark_start = start + f32::from(before.width) + gap;
        let after_start = mark_start + mark + gap;

        let middle_shift = self.middle[0] - (mark_start + mark / 2.0);
        let shift = middle_shift * (1.0 - glide(part((self.time - UNFOLD) / 0.65)));
        let baseline = self.middle[1] + letters * 0.36;

        for (word, line, start, left) in [
            ("Pack", &before, start, true),
            ("Guard", &after, after_start, false),
        ] {
            let count = word.len();
            let places: Vec<f32> = (0..count)
                .map(|index| f32::from(line.x_for_index(index)))
                .collect();
            for index in 0..count {
                let (order, neighbour) = if left {
                    (count - 1 - index, places.get(index + 1))
                } else {
                    (index, index.checked_sub(1).map(|index| &places[index]))
                };
                let hidden = mark / 2.0 * if left { 1.0 } else { -1.0 };
                let from = neighbour.map_or(hidden, |place| place - places[index]);
                let time = part((self.time - UNFOLD - order as f32 * 0.045) / 0.48);
                let shown = part(time / 0.45);
                if shown == 0.0 {
                    continue;
                }
                let x = start + places[index] + from * (1.0 - glide(time)) + shift;
                let color = self.solid(rgb(0xe2e4e6), shown);
                let letter = shape(&word[index..=index], letters, color, window);
                let top = baseline - f32::from(letter.ascent);
                let height = letter.ascent + letter.descent;
                letter
                    .paint(self.at([x, top]), height, TextAlign::Left, None, window, cx)
                    .ok();
            }
        }

        let corner = [
            mark_start + shift,
            self.middle[1] - MARK_HEIGHT * unit / 2.0,
        ];
        let center = [corner[0] + mark / 2.0, self.middle[1]];
        let heat = if self.time < LOCK {
            0.6
        } else {
            (1.0 - part((self.time - LOCK) / 0.76)).powi(2)
        };
        self.glow(
            center,
            letters * 1.5,
            gpui::white().opacity(0.4 * heat * self.shown),
            window,
        );
        self.mark(corner, unit, 0.85 * heat, window);
    }

    /// Paints the logo of `assets/logo.svg` without its plate, its pieces still apart at first. `unit` is the size of
    /// one of the drawing's units.
    fn mark(&self, corner: [f32; 2], unit: f32, light: f32, window: &mut Window) {
        let time = part((self.time - HIT) / (LOCK - HIT));
        let away = (1.0 - time).powi(4);
        let shown = part(time / 0.3);
        let mut chance = Chance(5);
        let mut paint = |line: &[[f32; 2]], color: Rgba, window: &mut Window| {
            let count = line.len() as f32;
            let sum = line
                .iter()
                .fold([0.0, 0.0], |sum, at| [sum[0] + at[0], sum[1] + at[1]]);
            let center = [sum[0] / count, sum[1] / count];
            let angle = (center[1] - 128.0).atan2(center[0] - 128.0) + (chance.draw() - 0.5);
            let far = MARK_WIDTH * (0.9 + chance.draw() * 0.8) * away;
            let (sin, cos) = ((chance.draw() - 0.5) * 1.6 * away).sin_cos();
            let scale = 1.0 + 0.5 * away;
            let place = |[x, y]: [f32; 2]| {
                let (x, y) = ((x - center[0]) * scale, (y - center[1]) * scale);
                let x = center[0] + x * cos - y * sin + angle.cos() * far - MARK_LEFT;
                let y = center[1] + x * sin + y * cos + angle.sin() * far - MARK_TOP;
                self.at([corner[0] + x * unit, corner[1] + y * unit])
            };
            let color = self.solid(mix(color, rgb(0xffffff), light), shown);
            let width = MARK_LINE * unit * scale;
            for pair in line.windows(2) {
                let mut path = PathBuilder::stroke(px(width));
                path.move_to(place(pair[0]));
                path.line_to(place(pair[1]));
                if let Ok(path) = path.build() {
                    window.paint_path(path, color);
                }
            }
            for &at in line {
                disc(place(at), width / 2.0, color, window);
            }
        };

        const STEPS: usize = 10;
        for index in 0..STEPS {
            let at = |step: usize| {
                let across = step as f32 / STEPS as f32;
                [
                    60.0 + 136.0 * across,
                    84.0 + 38.0 * (1.0 - (2.0 * across - 1.0).abs()),
                ]
            };
            let color = spectrum((index as f32 + 0.5) / STEPS as f32);
            paint(&[at(index), at(index + 1)], color, window);
        }
        paint(&[[128.0, 122.0], [128.0, 168.0]], rgb(0xffd23b), window);
        paint(&[[128.0, 168.0], [128.0, 214.0]], rgb(0xffd23b), window);
        let white = rgb(0xffffff);
        for side in [-1.0, 1.0] {
            let flip = |line: Vec<[f32; 2]>| -> Vec<[f32; 2]> {
                line.into_iter()
                    .map(|[x, y]| [128.0 + (x - 128.0) * side, y])
                    .collect()
            };
            paint(&flip(vec![[128.0, 46.0], [196.0, 84.0]]), white, window);
            paint(&flip(vec![[196.0, 84.0], [196.0, 134.0]]), white, window);
            let curve = (0..=12).map(|step| shield_side(step as f32 / 12.0));
            paint(&flip(curve.collect()), white, window);
        }
    }
}

/// Returns a place on the shield's right side, from where it starts to bend to its tip.
pub fn shield_side(t: f32) -> [f32; 2] {
    let u = 1.0 - t;
    let ends = |a: f32, b: f32, c: f32, d: f32| {
        u * u * u * a + 3.0 * u * u * t * b + 3.0 * u * t * t * c + t * t * t * d
    };
    [
        ends(196.0, 196.0, 168.0, 128.0),
        ends(134.0, 172.0, 198.0, 214.0),
    ]
}

/// Returns a colour of the logo from its red end at 0 to its blue one at 1.
fn spectrum(at: f32) -> Rgba {
    for pair in SPECTRUM.windows(2) {
        let [(from, start), (to, end)] = [pair[0], pair[1]];
        if at <= to {
            return mix(rgb(start), rgb(end), part((at - from) / (to - from)));
        }
    }
    rgb(SPECTRUM[SPECTRUM.len() - 1].1)
}

/// Paints a filled circle.
pub fn disc(center: Point<Pixels>, radius: f32, color: impl Into<Hsla>, window: &mut Window) {
    let side = point(px(radius), px(0.0));
    let mut path = PathBuilder::fill();
    path.move_to(center - side);
    for end in [center + side, center - side] {
        path.arc_to(point(px(radius), px(radius)), px(0.0), false, true, end);
    }
    path.close();
    if let Ok(path) = path.build() {
        window.paint_path(path, color.into());
    }
}

/// Lays out one line of text in the name's font.
pub fn shape(text: &str, size: f32, color: Rgba, window: &Window) -> ShapedLine {
    let run = TextRun {
        len: text.len(),
        font: gpui::Font {
            weight: FontWeight::MEDIUM,
            ..font(SANS)
        },
        color: color.into(),
        background_color: None,
        underline: None,
        strikethrough: None,
    };
    let text = SharedString::from(text.to_owned());
    window
        .text_system()
        .shape_line(text, px(size), &[run], None)
}

/// Returns the place a share of the way between two others.
fn between(from: [f32; 2], to: [f32; 2], t: f32) -> [f32; 2] {
    [
        from[0] + (to[0] - from[0]) * t,
        from[1] + (to[1] - from[1]) * t,
    ]
}

/// Mixes two colours: all of the first at 0, all of the second at 1.
pub fn mix(from: Rgba, to: Rgba, t: f32) -> Rgba {
    let between = |from: f32, to: f32| from + (to - from) * t;
    Rgba {
        r: between(from.r, to.r),
        g: between(from.g, to.g),
        b: between(from.b, to.b),
        a: between(from.a, to.a),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Returns the time until it is over.
    fn length(mut intro: Intro) -> f32 {
        let mut time = 0.0;
        while time < 60.0 {
            time += 0.01;
            if intro.tick(0.01) {
                break;
            }
        }
        time
    }

    #[test]
    fn it_ends_by_itself_with_the_timing_of_gitnewton() {
        let whole = length(Intro::new(false));
        assert!((whole - HELD - LEAVE).abs() < 0.05, "{whole}");
        let calm = length(Intro::new(true));
        assert!((calm - CALM * 2.0).abs() < 0.05, "{calm}");
    }

    #[test]
    fn it_can_be_skipped_at_any_time() {
        let mut intro = Intro::new(false);
        intro.tick(0.2);
        assert!(intro.is_in_front() && intro.hides_app());
        intro.skip();
        assert!(!intro.is_in_front() && !intro.hides_app());
        assert!(length(intro) < LEAVE + 0.05);
    }

    #[test]
    fn a_slow_first_frame_does_not_swallow_the_start() {
        let mut intro = Intro::new(false);
        intro.tick(1.0);
        assert!(intro.time < 0.1);
    }

    #[test]
    fn the_shield_ends_where_the_edges_of_the_package_meet() {
        assert_eq!(shield_side(0.0), [196.0, 134.0]);
        assert_eq!(shield_side(1.0), [128.0, 214.0]);
        assert_eq!(spectrum(0.0), rgb(0xff5a4f));
        assert_eq!(spectrum(1.0), rgb(0x3a9bff));
    }
}
