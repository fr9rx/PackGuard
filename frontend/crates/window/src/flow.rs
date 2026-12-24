use packguard_glass::Dot;

use crate::motion::{Chance, fade};

pub const GATE_WIDTH: f32 = 64.0;
const SPEED: f32 = 560.0;
const RADIUS: f32 = 4.0;
const SLOT: f32 = 26.0;
const SLOW_FRAME: f32 = 0.021;
const SLOW_FRAMES: u32 = 45;
const MOST_GROUPED: u32 = 256;

const WAITING: [f32; 3] = [0.72, 0.75, 0.79];
const SAFE: [f32; 3] = [0.37, 0.83, 0.42];
const FLAGGED: [f32; 3] = [1.0, 0.70, 0.22];
const CLEARED: [f32; 3] = [0.32, 0.72, 1.0];
const STOPPED: [f32; 3] = [1.0, 0.33, 0.28];
const FAILED: [f32; 3] = [0.68, 0.55, 0.86];

/// What is known about a package. Only a real result moves its point on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fate {
    Queued,
    Safe,
    Flagged,
    Cleared,
    Malicious,
    Unchecked,
    Failed,
}

impl Fate {
    /// Returns the colour of a point with this fate.
    pub fn color(self) -> [f32; 3] {
        match self {
            Self::Queued => WAITING,
            Self::Safe => SAFE,
            Self::Flagged | Self::Unchecked => FLAGGED,
            Self::Cleared => CLEARED,
            Self::Malicious => STOPPED,
            Self::Failed => FAILED,
        }
    }

    /// Returns whether a point with this fate ends to the right of both gates.
    fn leaves(self) -> bool {
        matches!(self, Self::Safe | Self::Cleared)
    }
}

/// Where the points move, in logical window pixels: the whole area and the middle of each gate.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Area {
    pub left: f32,
    pub top: f32,
    pub right: f32,
    pub bottom: f32,
    pub gates: [f32; 2],
}

impl Area {
    /// Returns the area between these edges with its gates at about one and three quarters of the way.
    pub fn new(left: f32, top: f32, right: f32, bottom: f32) -> Self {
        let wide = right - left;
        Self {
            left,
            top,
            right,
            bottom,
            gates: [left + wide * 0.36, left + wide * 0.74],
        }
    }

    /// Returns the height at a share of the way down.
    fn height_at(&self, share: f32) -> f32 {
        self.top + 24.0 + (self.bottom - self.top - 48.0) * share
    }

    /// Returns the place of a slot in front of a gate: columns from top to bottom, the first next to the gate.
    fn slot(&self, gate: usize, slot: usize) -> [f32; 2] {
        let rows = (((self.bottom - self.top - 48.0) / SLOT) as usize).max(1);
        let (column, row) = (slot / rows, slot % rows);
        let step = if gate == 1 && slot < rows { 0.0 } else { SLOT };
        [
            self.gates[gate] - GATE_WIDTH / 2.0 - 18.0 - column as f32 * step,
            self.top + 24.0 + (row as f32 + 0.5) * SLOT,
        ]
    }
}

/// A point on its way: the package it stands for, or how many of them, where it is and how far it is faded in.
#[derive(Clone, Debug)]
struct Traveler {
    package: Option<usize>,
    count: u32,
    fate: Fate,
    at: [f32; 2],
    share: [f32; 2],
    speed: f32,
    slot: Option<usize>,
    shown: f32,
}

/// The packages of a scan as points that move through the gates.
#[derive(Clone, Debug, Default)]
pub struct Flow {
    area: Area,
    travelers: Vec<Traveler>,
    fates: Vec<Fate>,
    queued: u32,
    unshown_safe: u32,
    taken: [Vec<Option<usize>>; 2],
    group: u32,
    slow: u32,
    time: f32,
    running: bool,
}

impl Flow {
    /// Forgets every package, for a new scan.
    pub fn clear(&mut self) {
        *self = Self {
            area: self.area,
            group: 1,
            ..Self::default()
        };
    }

    /// Sets where the points move.
    pub fn resize(&mut self, area: Area) {
        self.area = area;
    }

    /// Tells whether a scan is running; while one is, waiting points sway a little.
    pub fn set_running(&mut self, running: bool) {
        self.running = running;
        if !running {
            self.release_safe(1);
        }
    }

    /// Returns how many packages one passing point stands for at the moment.
    pub fn group(&self) -> u32 {
        self.group.max(1)
    }

    /// Adds the next package, which waits in front of the first gate. Packages are numbered from 0.
    pub fn add(&mut self) {
        let index = self.fates.len();
        self.fates.push(Fate::Queued);
        self.queued += 1;
        let shown: u32 = self.count_of(Fate::Queued);
        if self.queued > shown {
            let mut chance = Chance(index as u32 * 7919 + 17);
            chance.draw();
            let share = [chance.draw(), chance.draw()];
            let speed = 0.8 + 0.4 * chance.draw();
            let traveler = Traveler {
                package: None,
                count: self.group(),
                fate: Fate::Queued,
                at: [self.area.left - 20.0, self.area.height_at(share[1])],
                share,
                speed,
                slot: None,
                shown: 0.0,
            };
            self.travelers.push(traveler);
        }
    }

    /// Returns how many packages the points with this fate stand for.
    fn count_of(&self, fate: Fate) -> u32 {
        let points = self.travelers.iter().filter(|t| t.fate == fate);
        points.map(|t| t.count).sum()
    }

    /// Takes one package out of the waiting points and returns where it was.
    fn leave_queue(&mut self) -> ([f32; 2], [f32; 2], f32) {
        self.queued = self.queued.saturating_sub(1);
        let gate = self.area.gates[0];
        let nearest = (0..self.travelers.len())
            .filter(|&index| self.travelers[index].fate == Fate::Queued)
            .min_by(|&a, &b| {
                let away = |index: usize| (gate - self.travelers[index].at[0]).abs();
                away(a).total_cmp(&away(b))
            });
        let Some(index) = nearest else {
            let middle = self.area.height_at(0.5);
            return ([self.area.left, middle], [0.5, 0.5], 1.0);
        };
        let traveler = &mut self.travelers[index];
        let from = (traveler.at, traveler.share, traveler.speed);
        traveler.count -= 1;
        if traveler.count == 0 {
            self.travelers.swap_remove(index);
        }
        from
    }

    /// Lets points for the packages that Stage 1 passed go, one for every `least` of them.
    fn release_safe(&mut self, least: u32) {
        while self.unshown_safe >= least.max(1) {
            let count = self.unshown_safe.min(self.group());
            self.unshown_safe -= count;
            let mut chance = Chance(self.unshown_safe * 31 + (self.time * 977.0) as u32);
            chance.draw();
            let share = [chance.draw(), chance.draw()];
            self.travelers.push(Traveler {
                package: None,
                count,
                fate: Fate::Safe,
                at: [
                    self.area.gates[0] - 70.0 - 90.0 * chance.draw(),
                    self.area.height_at(share[1]),
                ],
                share,
                speed: 0.8 + 0.4 * chance.draw(),
                slot: None,
                shown: 0.4,
            });
        }
    }

    /// Tells the point of a package what became of it. A fate that is final never changes again.
    pub fn settle(&mut self, package: usize, fate: Fate) {
        let Some(&before) = self.fates.get(package) else {
            return;
        };
        if before == fate || !matches!(before, Fate::Queued | Fate::Flagged) {
            return;
        }
        self.fates[package] = fate;
        if before == Fate::Queued {
            let (at, share, speed) = self.leave_queue();
            if fate == Fate::Safe && self.group() > 1 {
                self.unshown_safe += 1;
                self.release_safe(self.group());
                return;
            }
            let slot = self.take_slot(package, fate);
            self.travelers.push(Traveler {
                package: Some(package),
                count: 1,
                fate,
                at,
                share,
                speed,
                slot,
                shown: 1.0,
            });
            return;
        }
        let found = self
            .travelers
            .iter()
            .position(|t| t.package == Some(package));
        if let Some(index) = found {
            self.travelers[index].fate = fate;
            if fate.leaves()
                && let Some(slot) = self.travelers[index].slot.take()
            {
                self.taken[1][slot] = None;
            }
        }
    }

    /// Gives a package that has to stop the first free slot in front of its gate.
    fn take_slot(&mut self, package: usize, fate: Fate) -> Option<usize> {
        if fate.leaves() {
            return None;
        }
        let taken = &mut self.taken[usize::from(fate != Fate::Failed)];
        let free = taken.iter().position(Option::is_none);
        let slot = free.unwrap_or(taken.len());
        if free.is_none() {
            taken.push(None);
        }
        taken[slot] = Some(package);
        Some(slot)
    }

    /// Moves every point on by `dt` seconds. With `calm` nothing travels: points fade in and out at their places.
    /// Returns whether anything still moves.
    pub fn tick(&mut self, dt: f32, calm: bool) -> bool {
        self.watch_speed(dt);
        let dt = dt.min(0.05);
        self.time += dt;
        let area = self.area;
        let mut busy = self.running && !calm;
        for traveler in &mut self.travelers {
            if calm {
                let goal = traveler.goal(&area, 0.0);
                let gone = traveler.fate.leaves();
                if !gone {
                    traveler.at = goal;
                }
                busy |= fade(&mut traveler.shown, !gone, 0.25, dt);
                continue;
            }
            busy |= fade(&mut traveler.shown, true, 0.2, dt);
            busy |= traveler.travel(&area, self.time, self.running, dt);
        }
        let end = area.right + 20.0;
        self.travelers
            .retain(|t| !(t.fate.leaves() && (t.at[0] >= end || calm && t.shown <= 0.0)));
        busy
    }

    /// Lets one point stand for twice as many packages after a run of slow frames.
    fn watch_speed(&mut self, dt: f32) {
        let crowded = self.travelers.len() > 400 && self.group() < MOST_GROUPED;
        self.slow = if dt > SLOW_FRAME && crowded {
            self.slow + 1
        } else {
            self.slow.saturating_sub(1)
        };
        if self.slow < SLOW_FRAMES {
            return;
        }
        self.slow = 0;
        self.group = self.group() * 2;
        for fate in [Fate::Queued, Fate::Safe] {
            let mut waiting: Option<usize> = None;
            for index in 0..self.travelers.len() {
                if self.travelers[index].fate != fate {
                    continue;
                }
                if let Some(first) = waiting.take() {
                    self.travelers[first].count += self.travelers[index].count;
                    self.travelers[index].count = 0;
                } else {
                    waiting = Some(index);
                }
            }
        }
        self.travelers.retain(|t| t.count > 0);
    }

    /// Returns the points as they are now.
    pub fn dots(&self, picked: Option<usize>) -> Vec<Dot> {
        let dot = |t: &Traveler| {
            let bright = !matches!(t.fate, Fate::Queued | Fate::Safe);
            let is_picked = picked.is_some() && t.package == picked;
            let size = (t.count as f32).sqrt().min(3.5);
            Dot {
                center: t.at,
                radius: RADIUS
                    * size
                    * if is_picked {
                        1.9
                    } else if bright {
                        1.45
                    } else {
                        1.0
                    },
                color: t.fate.color(),
                alpha: t.shown * if t.fate == Fate::Queued { 0.75 } else { 1.0 },
                glow: if bright { 1.0 } else { 0.0 },
            }
        };
        let (bright, plain): (Vec<_>, Vec<_>) = self.travelers.iter().partition(|t| {
            matches!(
                t.fate,
                Fate::Flagged | Fate::Malicious | Fate::Unchecked | Fate::Cleared
            )
        });
        plain.into_iter().chain(bright).map(dot).collect()
    }

    /// Returns the package whose point is under a place, the nearest one within reach.
    pub fn package_at(&self, at: [f32; 2]) -> Option<usize> {
        let away = |t: &&Traveler| (t.at[0] - at[0]).hypot(t.at[1] - at[1]);
        self.travelers
            .iter()
            .filter(|t| t.package.is_some() && away(t) < 15.0)
            .min_by(|a, b| away(a).total_cmp(&away(b)))
            .and_then(|t| t.package)
    }

    /// Returns where the point of a package is, if it has one of its own.
    pub fn place_of(&self, package: usize) -> Option<[f32; 2]> {
        let found = self.travelers.iter().find(|t| t.package == Some(package));
        found.map(|t| t.at)
    }

    /// Returns the packages that stay in front of a gate with their places and fates, from top to bottom.
    pub fn stopped(&self) -> Vec<(usize, [f32; 2], Fate)> {
        let mut stopped: Vec<_> = self
            .travelers
            .iter()
            .filter(|t| t.slot.is_some())
            .filter_map(|t| Some((t.package?, t.at, t.fate, t.slot)))
            .collect();
        stopped.sort_by_key(|(_, _, _, slot)| *slot);
        stopped
            .into_iter()
            .map(|(package, at, fate, _)| (package, at, fate))
            .collect()
    }

    /// Returns how many points there are.
    pub fn points(&self) -> usize {
        self.travelers.len()
    }
}

impl Traveler {
    /// Returns where this point is going.
    fn goal(&self, area: &Area, sway: f32) -> [f32; 2] {
        match (self.fate, self.slot) {
            (Fate::Failed, Some(slot)) => area.slot(0, slot),
            (_, Some(slot)) => area.slot(1, slot),
            (Fate::Queued, None) => {
                let room = area.gates[0] - GATE_WIDTH / 2.0 - 30.0 - area.left - 16.0;
                [
                    area.left + 16.0 + room * self.share[0].sqrt() + 3.0 * sway,
                    area.height_at(self.share[1]) + 4.0 * sway,
                ]
            }
            _ => [area.right + 40.0, area.height_at(self.share[1])],
        }
    }

    /// Moves towards the goal: at an even speed while far away, slower near it. Returns whether it is still moving.
    fn travel(&mut self, area: &Area, time: f32, running: bool, dt: f32) -> bool {
        let sway = if running && self.fate == Fate::Queued {
            (time * 1.3 * self.speed + self.share[0] * 40.0).sin()
        } else {
            0.0
        };
        let goal = self.goal(area, sway);
        let far = [goal[0] - self.at[0], goal[1] - self.at[1]];
        let most = SPEED * self.speed * dt;
        let near = if self.fate.leaves() {
            most
        } else {
            (far[0].abs() * 9.0 * dt).min(most)
        };
        self.at[0] += far[0].signum() * near.min(far[0].abs());
        self.at[1] += far[1] * (5.0 * dt).min(1.0);
        let moving = far[0].abs() > 0.3 || far[1].abs() > 0.3;
        if !moving {
            self.at = goal;
        }
        moving
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FRAME: f32 = 1.0 / 60.0;

    /// Returns a flow of `count` waiting packages in a wide window.
    fn flow(count: usize) -> Flow {
        let mut flow = Flow::default();
        flow.clear();
        flow.resize(Area::new(320.0, 100.0, 1400.0, 800.0));
        flow.set_running(true);
        (0..count).for_each(|_| flow.add());
        flow
    }

    /// Lets some seconds pass.
    fn pass(flow: &mut Flow, seconds: f32) {
        (0..(seconds / FRAME) as usize).for_each(|_| {
            flow.tick(FRAME, false);
        });
    }

    #[test]
    fn nothing_passes_a_gate_before_its_result() {
        let mut flow = flow(50);
        pass(&mut flow, 20.0);
        assert!(
            flow.travelers
                .iter()
                .all(|t| t.at[0] < flow.area.gates[0] - 20.0)
        );
        flow.settle(3, Fate::Flagged);
        pass(&mut flow, 20.0);
        let [x, _] = flow.place_of(3).unwrap();
        assert!(x > flow.area.gates[0] && x < flow.area.gates[1]);
    }

    #[test]
    fn safe_points_leave_and_malicious_ones_stay() {
        let mut flow = flow(4);
        flow.settle(0, Fate::Safe);
        flow.settle(1, Fate::Flagged);
        flow.settle(2, Fate::Flagged);
        flow.settle(1, Fate::Malicious);
        flow.settle(2, Fate::Cleared);
        flow.settle(3, Fate::Failed);
        flow.set_running(false);
        pass(&mut flow, 10.0);
        let stopped = flow.stopped();
        let fates: Vec<_> = stopped
            .iter()
            .map(|(index, _, fate)| (*index, *fate))
            .collect();
        assert_eq!(flow.points(), 2);
        assert!(fates.contains(&(1, Fate::Malicious)) && fates.contains(&(3, Fate::Failed)));
        assert!(!flow.tick(FRAME, false), "everything comes to rest");
    }

    #[test]
    fn a_final_fate_never_changes() {
        let mut flow = flow(1);
        flow.settle(0, Fate::Malicious);
        flow.settle(0, Fate::Safe);
        assert_eq!(flow.stopped()[0].2, Fate::Malicious);
    }

    #[test]
    fn slow_frames_group_points_and_no_package_is_lost() {
        let mut flow = flow(5_000);
        assert_eq!(flow.points(), 5_000);
        (0..200).for_each(|_| {
            flow.tick(0.03, false);
        });
        assert!(flow.group() > 1 && flow.points() < 2_600);
        assert_eq!(flow.count_of(Fate::Queued), 5_000);
        flow.settle(9, Fate::Flagged);
        (100..1_100).for_each(|index| flow.settle(index, Fate::Safe));
        flow.set_running(false);
        assert_eq!(flow.count_of(Fate::Queued), 3_999);
        assert_eq!(flow.count_of(Fate::Safe), 1_000);
        assert!(flow.place_of(9).is_some(), "a flagged one is never grouped");
    }

    #[test]
    fn with_reduced_motion_points_fade_and_do_not_travel() {
        let mut flow = flow(2);
        flow.tick(FRAME, true);
        flow.settle(0, Fate::Safe);
        flow.settle(1, Fate::Malicious);
        let before = flow
            .travelers
            .iter()
            .find(|t| t.fate == Fate::Safe)
            .unwrap()
            .at;
        flow.tick(FRAME, true);
        let safe = flow
            .travelers
            .iter()
            .find(|t| t.fate == Fate::Safe)
            .unwrap();
        assert_eq!(safe.at, before);
        assert!(safe.shown < 1.0);
        (0..60).for_each(|_| {
            flow.tick(FRAME, true);
        });
        assert_eq!(flow.points(), 1);
        assert_eq!(flow.place_of(1).unwrap(), flow.area.slot(1, 0));
    }

    #[test]
    fn a_point_can_be_picked() {
        let mut flow = flow(1);
        flow.settle(0, Fate::Malicious);
        pass(&mut flow, 5.0);
        let [x, y] = flow.place_of(0).unwrap();
        assert_eq!(flow.package_at([x + 5.0, y - 5.0]), Some(0));
        assert_eq!(flow.package_at([x + 50.0, y]), None);
    }
}
