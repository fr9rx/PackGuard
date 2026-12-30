pub mod app;
pub mod bench;
pub mod controls;
pub mod field;
pub mod flow;
pub mod grow;
pub mod intro;
pub mod lively;
pub mod motion;
mod pages;
mod results;
pub mod rules;
mod rules_page;
mod shield;
mod show;

use std::borrow::Cow;

use gpui::{App, Rgba, rgb};
use windows::Win32::UI::WindowsAndMessaging::{
    SPI_GETCLIENTAREAANIMATION, SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS, SystemParametersInfoW,
};

pub const SANS: &str = "Fira Sans";
pub const MONO: &str = "Fira Mono";

/// Returns the colour of the ground.
pub fn background() -> Rgba {
    rgb(0x191b1f)
}

/// Returns the colour under code, which lies on no glass so that it stays easy to read.
pub fn code_ground() -> Rgba {
    rgb(0x15171a)
}

/// Returns the colour of text.
pub fn ink() -> Rgba {
    rgb(0xf3f4f1)
}

/// Returns the colour of less important text.
pub fn soft() -> Rgba {
    rgb(0xc0c5cd)
}

/// Prepares fonts, glass and the reduced-motion setting. Call it before opening a window.
pub fn init(cx: &mut App) -> anyhow::Result<()> {
    packguard_glass::install();
    cx.text_system().add_fonts(vec![
        Cow::Borrowed(include_bytes!("../../../assets/fonts/FiraSans-Regular.ttf")),
        Cow::Borrowed(include_bytes!("../../../assets/fonts/FiraSans-Medium.ttf")),
        Cow::Borrowed(include_bytes!("../../../assets/fonts/FiraSans-Bold.ttf")),
        Cow::Borrowed(include_bytes!("../../../assets/fonts/FiraMono-Regular.ttf")),
    ])?;
    cx.set_reduce_motion(!animations_enabled());
    field::bind_keys(cx);
    Ok(())
}

/// Returns Windows' "Show animations in Windows" setting. The query writes one BOOL; if it fails, animations stay on.
fn animations_enabled() -> bool {
    let mut enabled = windows::core::BOOL(1);
    unsafe {
        SystemParametersInfoW(
            SPI_GETCLIENTAREAANIMATION,
            0,
            Some((&raw mut enabled).cast()),
            SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0),
        )
        .ok();
    }
    enabled.as_bool()
}
