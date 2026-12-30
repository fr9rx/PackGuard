use gpui::{Bounds, Path, PathBuilder, Pixels, Point, Rgba, Window, point, px, rgba};

use crate::{
    app::Counts,
    controls::some,
    flow::Fate,
    intro::{disc, mix, shield_side},
    motion::{Chance, part},
};

const LEFT: f32 = 60.0;
const RIGHT: f32 = 196.0;
const TOP: f32 = 46.0;
const TIP: f32 = 214.0;
const FULL: f32 = 0.78;
const SPLASH: f32 = 0.3;
const STILL: f32 = 3.0;
const COLUMNS: usize = 56;
const DROPS: usize = 11;

/// The shield that fills up when a scan has ended: what the scan came to, and for how long it has been filling.
#[derive(Clone)]
pub struct Shield {
    pub fate: Fate,
    pub text: String,
    time: f32,
}

impl Shield {
    /// Makes the shield for a scan with these results: red with something malicious, orange with something flagged, green
    /// only when every package is harmless. With `calm` it is full at once.
    pub fn new(counts: &Counts, calm: bool) -> Self {
        let (fate, text) = if counts.malicious > 0 {
            (Fate::Malicious, format!("{} malicious", counts.malicious))
        } else if counts.flagged > 0 {
            (Fate::Flagged, format!("{} flagged", counts.flagged))
        } else if counts.failed > 0 {
            (Fate::Failed, format!("{} not judged", counts.failed))
        } else if counts.not_flagged > 0 {
            (Fate::NotFlagged, "Nothing flagged".into())
        } else {
            let all = some(counts.harmless, "package");
            (Fate::Harmless, format!("{all}, all harmless"))
        };
        Self {
            fate,
            text,
            time: if calm { STILL } else { 0.0 },
        }
    }

    /// Moves on by `dt` seconds. Returns whether the liquid still moves.
    pub fn tick(&mut self, dt: f32) -> bool {
        self.time = (self.time + dt.min(0.05)).min(STILL);
        self.time < STILL
    }

    /// Returns the height of the liquid at `x`, in the logo's units from the top: it shoots up, goes too far, and calms.
    fn surface(&self, x: f32) -> f32 {
        let time = self.time;
        if time >= STILL {
            return TIP - (TIP - TOP) * FULL;
        }
        let level = FULL * (1.0 - (-4.2 * time).exp() * (6.5 * time).cos());
        let calming = 9.0 * (-1.9 * time).exp() * part(time / 0.15) * part((STILL - time) / 0.6);
        let wave = (x * 0.055 + time * 9.0).sin() + 0.5 * (x * 0.12 - time * 7.0).sin();
        TIP - (TIP - TOP) * level + wave * calming
    }

    /// Paints the glass of the shield, the liquid in it, and the drops that splash out.
    pub fn paint(&self, bounds: Bounds<Pixels>, window: &mut Window) {
        let unit = f32::from(bounds.size.height) / (TIP - TOP + 14.0);
        let middle = bounds.center();
        let place = |[x, y]: [f32; 2]| {
            middle + point(px((x - 128.0) * unit), px((y - (TOP + TIP) / 2.0) * unit))
        };
        let [r, g, b] = self.fate.color();
        let color = Rgba { r, g, b, a: 0.92 };
        let across = |step: usize| LEFT + (RIGHT - LEFT) * step as f32 / COLUMNS as f32;
        let body = |surface: &dyn Fn(f32) -> f32| {
            let above = (0..=COLUMNS).map(|step| {
                let (x, (top, end)) = (across(step), inside(across(step)));
                [x, surface(x).clamp(top, end)]
            });
            let below = (0..=COLUMNS)
                .rev()
                .map(|step| [across(step), inside(across(step)).1]);
            polygon(above.chain(below).map(place))
        };
        if let Some(path) = body(&|_| TOP) {
            window.paint_path(path, rgba(0xffffff12));
        }
        if let Some(path) = body(&|x| self.surface(x)) {
            window.paint_path(path, color);
        }
        let mut light = PathBuilder::stroke(px(2.2 * unit));
        let mut is_first = true;
        for step in 0..=COLUMNS {
            let x = across(step);
            let (top, end) = inside(x);
            let y = self.surface(x);
            if y > top && y < end {
                let at = place([x, y]);
                if std::mem::take(&mut is_first) {
                    light.move_to(at);
                } else {
                    light.line_to(at);
                }
            }
        }
        if !is_first && let Ok(path) = light.build() {
            window.paint_path(path, mix(color, rgba(0xffffffff), 0.6));
        }

        let outline = (0..=COLUMNS)
            .map(|step| [across(step), inside(across(step)).0])
            .chain((0..=COLUMNS).rev().map(|step| {
                let x = across(step);
                [x, inside(x).1]
            }));
        let mut edge = PathBuilder::stroke(px(6.0 * unit));
        for (index, at) in outline.map(place).enumerate() {
            if index == 0 {
                edge.move_to(at);
            } else {
                edge.line_to(at);
            }
        }
        edge.close();
        if let Ok(path) = edge.build() {
            window.paint_path(path, rgba(0xe9ecefe6));
        }
        self.drops(unit, color, place, window);
    }

    /// Paints the drops that fly out when the liquid hits the top, and fall back into it.
    fn drops(
        &self,
        unit: f32,
        color: Rgba,
        place: impl Fn([f32; 2]) -> Point<Pixels>,
        window: &mut Window,
    ) {
        let mut chance = Chance(41);
        for _ in 0..DROPS {
            let side = chance.draw() * 2.0 - 1.0;
            let up = 190.0 + 150.0 * chance.draw();
            let wide = 3.0 + 3.5 * chance.draw();
            let since = self.time - SPLASH - 0.12 * chance.draw();
            let x = 128.0 + side * 40.0 + side * 60.0 * since;
            let y = TIP - (TIP - TOP) * FULL - 14.0 - up * since + 430.0 * since * since;
            if since > 0.0 && self.time < STILL && y < self.surface(x).max(TOP) {
                disc(place([x, y]), wide * unit, color, window);
            }
        }
    }
}

/// Returns where the shield begins and ends at `x`, in the logo's units from the top.
fn inside(x: f32) -> (f32, f32) {
    let away = (x - 128.0).abs();
    let top = TOP + (away / 68.0) * 38.0;
    let mut before = shield_side(0.0);
    for step in 1..=24 {
        let next = shield_side(step as f32 / 24.0);
        if next[0] - 128.0 <= away {
            let share = part((before[0] - 128.0 - away) / (before[0] - next[0]).max(0.001));
            return (top, before[1] + (next[1] - before[1]) * share);
        }
        before = next;
    }
    (top, TIP)
}

/// Makes a filled shape with these corners.
fn polygon(corners: impl Iterator<Item = Point<Pixels>>) -> Option<Path> {
    let mut path = PathBuilder::fill();
    for (index, at) in corners.enumerate() {
        if index == 0 {
            path.move_to(at);
        } else {
            path.line_to(at);
        }
    }
    path.close();
    path.build().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_shield_is_green_only_when_every_package_is_harmless() {
        let fate = |change: fn(&mut Counts)| {
            let mut counts = Counts {
                found: 9,
                harmless: 5,
                ..Default::default()
            };
            change(&mut counts);
            Shield::new(&counts, false).fate
        };
        assert_eq!(fate(|_| {}), Fate::Harmless);
        assert_eq!(fate(|counts| counts.not_flagged = 1), Fate::NotFlagged);
        assert_eq!(fate(|counts| counts.failed = 1), Fate::Failed);
        assert_eq!(fate(|counts| counts.flagged = 1), Fate::Flagged);
        let both = |counts: &mut Counts| (counts.flagged, counts.malicious) = (3, 1);
        assert_eq!(fate(both), Fate::Malicious);
    }

    #[test]
    fn the_liquid_rises_goes_too_far_and_lies_still() {
        let mut shield = Shield::new(&Counts::default(), false);
        let rest = TIP - (TIP - TOP) * FULL;
        assert!(shield.surface(128.0) > TIP - 1.0, "it starts empty");
        let mut highest = TIP;
        while shield.tick(1.0 / 60.0) {
            highest = highest.min(shield.surface(128.0));
        }
        assert!(highest < rest - 8.0, "{highest}");
        assert!((0..9).all(|x| shield.surface(60.0 + 17.0 * x as f32) == rest));
        assert_eq!(Shield::new(&Counts::default(), true).surface(90.0), rest);
    }

    #[test]
    fn the_liquid_stays_inside_the_shield() {
        for x in [60.0, 90.0, 128.0, 166.0, 196.0] {
            let (top, end) = inside(x);
            assert!(top < end && top >= TOP && end <= TIP, "{x}: {top} to {end}");
        }
        assert!((inside(128.0).1 - TIP).abs() < 0.01);
        assert!((inside(196.0).1 - 134.0).abs() < 0.01);
    }
}
