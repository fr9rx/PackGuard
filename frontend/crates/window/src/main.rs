#![windows_subsystem = "windows"]

use std::{path::PathBuf, time::Duration};

use anyhow::{Context as _, Result, bail};
use gpui::{App, Bounds, TitlebarOptions, WindowBounds, WindowOptions, prelude::*, px, size};
use packguard_core::{engine::EngineConfig, paths, references};
use packguard_window::{
    app::{Launch, PackGuard},
    bench::{Bench, Scene},
};

const HELP: &str = "packguard-app [folder or .tgz file]...
  Opens the window, and scans what is named here.

For tests and measurements:
  --data <folder>     where settings, history and Stage 2 are kept
  --no-intro          leave out the opening screen
  --bench <scene>     flow, intro or idle: measure frames, then quit
  --packages <count>  how many made-up packages pass the gates in the flow scene (5000)
  --seconds <count>   how long to measure (20)
  --report <file>     where to write the measurements (bench.txt)
  --maximized         fill the screen";

/// What the command line asked for.
struct Arguments {
    targets: Vec<PathBuf>,
    data: Option<PathBuf>,
    intro: bool,
    maximized: bool,
    bench: Option<Bench>,
    idle_report: Option<PathBuf>,
}

/// Reads the command line.
fn arguments() -> Result<Arguments> {
    let mut targets = Vec::new();
    let mut data = None;
    let mut intro = true;
    let mut maximized = false;
    let mut scene = None;
    let mut idle = false;
    let mut seconds = 20.0;
    let mut packages = 5000;
    let mut report = PathBuf::from("bench.txt");
    let mut rest = std::env::args_os().skip(1);
    while let Some(argument) = rest.next() {
        let Some(name) = argument.to_str().filter(|text| text.starts_with("--")) else {
            targets.push(PathBuf::from(argument));
            continue;
        };
        match name {
            "--maximized" => {
                maximized = true;
                continue;
            }
            "--no-intro" => {
                intro = false;
                continue;
            }
            _ => {}
        }
        let value = rest
            .next()
            .with_context(|| format!("{name} needs a value\n{HELP}"))?;
        let text = value.to_string_lossy();
        match name {
            "--data" => data = Some(value.into()),
            "--bench" if text == "idle" => idle = true,
            "--bench" => scene = Some(Scene::parse(&text).context("unknown bench scene")?),
            "--packages" => packages = text.parse().context("--packages needs a number")?,
            "--seconds" => seconds = text.parse().context("--seconds needs a number")?,
            "--report" => report = value.into(),
            _ => bail!("unknown argument {name}\n{HELP}"),
        }
    }
    Ok(Arguments {
        targets,
        data,
        intro: scene == Some(Scene::Intro) || (intro && scene.is_none() && !idle),
        maximized,
        idle_report: idle.then(|| report.clone()),
        bench: scene.map(|scene| Bench::new(scene, seconds, packages, report)),
    })
}

/// Opens the window. A scanner that was not found is no reason to stop: the window then says so.
fn main() -> Result<()> {
    let arguments = arguments()?;
    let mut config = EngineConfig::standard();
    let data_dir = arguments.data.clone().unwrap_or_else(paths::data_dir);
    if let Some(config) = &mut config {
        config.data_dir.clone_from(&data_dir);
        config.reference_folders = references::folders(&data_dir);
    }
    gpui_platform::application().run(move |cx: &mut App| {
        packguard_window::init(cx).expect("the fonts are part of the program");
        cx.on_window_closed(|cx, _| cx.quit()).detach();
        let bounds = Bounds::centered(None, size(px(1400.0), px(860.0)), cx);
        let launch = Launch {
            data_dir,
            config: if arguments.bench.is_some() {
                None
            } else {
                config
            },
            intro: arguments.intro,
            calm: cx.reduce_motion(),
            bench: arguments.bench,
            targets: arguments.targets,
        };
        cx.open_window(
            WindowOptions {
                window_bounds: Some(if arguments.maximized {
                    WindowBounds::Maximized(bounds)
                } else {
                    WindowBounds::Windowed(bounds)
                }),
                titlebar: Some(TitlebarOptions {
                    title: Some("PackGuard".into()),
                    ..Default::default()
                }),
                window_min_size: Some(size(px(980.0), px(560.0))),
                ..Default::default()
            },
            |_, cx| cx.new(|cx| PackGuard::new(launch, cx)),
        )
        .detach_and_log_err(cx);
        if let Some(report) = arguments.idle_report {
            measure_idle(report, cx);
        }
    });
    Ok(())
}

/// Counts the frames that are drawn in ten seconds while nothing happens, writes the number down and quits.
fn measure_idle(report: PathBuf, cx: &mut App) {
    cx.spawn(async move |cx| {
        let timer = |seconds| cx.background_executor().timer(Duration::from_secs(seconds));
        timer(8).await;
        let before = packguard_glass::stats().frames;
        timer(10).await;
        let drawn = packguard_glass::stats().frames - before;
        let text = format!("frames drawn in 10 idle seconds: {drawn}\n");
        std::fs::write(&report, text).expect("the report file can be written");
        cx.update(|cx| cx.quit());
    })
    .detach();
}
