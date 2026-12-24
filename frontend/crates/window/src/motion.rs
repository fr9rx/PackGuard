/// A value that springs towards a goal, and how fast it moves.
#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Spring {
    pub value: f32,
    pub speed: f32,
}

impl Spring {
    /// Returns a spring at rest.
    pub fn at(value: f32) -> Self {
        Self { value, speed: 0.0 }
    }

    /// Moves on by `dt` seconds, a little past the goal and back. With `calm` it is there at once.
    /// Returns whether it still moves.
    pub fn tick(&mut self, goal: f32, dt: f32, calm: bool) -> bool {
        const PULL: f32 = 420.0;
        const DRAG: f32 = 27.0;
        if calm || (self.value - goal).abs() < 0.001 && self.speed.abs() < 0.01 {
            let moved = self.value != goal;
            *self = Self::at(goal);
            return moved && !calm;
        }
        let mut left = dt.min(0.1);
        while left > 0.0 {
            let step = left.min(1.0 / 240.0);
            self.speed += ((goal - self.value) * PULL - self.speed * DRAG) * step;
            self.value += self.speed * step;
            left -= step;
        }
        true
    }
}

/// Moves `value` from 0 to 1 or back within `seconds`. Returns whether it still moves.
pub fn fade(value: &mut f32, on: bool, seconds: f32, dt: f32) -> bool {
    let goal = if on { 1.0 } else { 0.0 };
    let step = dt / seconds;
    *value = if *value < goal {
        (*value + step).min(goal)
    } else {
        (*value - step).max(goal)
    };
    *value != goal
}

/// Limits a number to 0 to 1.
pub fn part(value: f32) -> f32 {
    value.clamp(0.0, 1.0)
}

/// Starts and ends slowly, for `t` from 0 to 1.
pub fn smooth(t: f32) -> f32 {
    t * t * (3.0 - 2.0 * t)
}

/// Is fast at first, then slower and slower, for `t` from 0 to 1.
pub fn glide(t: f32) -> f32 {
    if t >= 1.0 {
        1.0
    } else {
        1.0 - 2f32.powf(-10.0 * t)
    }
}

/// Numbers from 0 to 1 that look random but are the same every time.
pub struct Chance(pub u32);

impl Chance {
    /// Returns the next number.
    pub fn draw(&mut self) -> f32 {
        self.0 = self.0.wrapping_add(0x9e37_79b9);
        let mut mixed = (self.0 ^ self.0 >> 16).wrapping_mul(0x85eb_ca6b);
        mixed = (mixed ^ mixed >> 13).wrapping_mul(0xc2b2_ae35);
        ((mixed ^ mixed >> 16) >> 8) as f32 / (1 << 24) as f32
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_spring_goes_a_little_too_far_and_comes_to_rest() {
        let mut spring = Spring::at(0.0);
        let mut most = 0.0f32;
        let mut frames = 0;
        while spring.tick(1.0, 1.0 / 60.0, false) {
            most = most.max(spring.value);
            frames += 1;
            assert!(frames < 120, "it never rests");
        }
        assert_eq!(spring.value, 1.0);
        assert!(most > 1.0 && most < 1.15, "{most}");
    }

    #[test]
    fn a_calm_spring_is_there_at_once() {
        let mut spring = Spring::at(0.0);
        assert!(!spring.tick(1.0, 1.0 / 60.0, true));
        assert_eq!(spring.value, 1.0);
    }

    #[test]
    fn a_fade_takes_its_time_in_both_directions() {
        let mut value = 0.0;
        assert!(fade(&mut value, true, 0.2, 0.1));
        assert!(!fade(&mut value, true, 0.2, 0.11));
        assert_eq!(value, 1.0);
        assert!(!fade(&mut value, false, 0.2, 0.3));
        assert_eq!(value, 0.0);
    }
}
