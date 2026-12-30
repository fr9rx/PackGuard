use std::{
    cell::RefCell,
    path::{Path, PathBuf},
    process::exit,
    rc::Rc,
    sync::atomic::AtomicBool,
    time::Instant,
};

use anyhow::{Result, ensure};
use gpui::{
    AnyWindowHandle, App, Bounds, Entity, KeyDownEvent, KeyUpEvent, Keystroke, MouseButton,
    MouseDownEvent, MouseMoveEvent, MouseUpEvent, PlatformInput, QuitMode, ScrollDelta,
    ScrollEvent, WindowBounds, WindowOptions, point, prelude::*, px, size,
};
use image::RgbaImage;
use packguard_core::{
    engine::EngineEvent,
    history::{self, ScanMeta, ScanRecord},
    report::{
        CommandAnswer, CountAnswer, CountShape, FlaggedChunk, InstallTrace, PackageResult, Started,
        StartedAnswer, TellingWord, Verdict, View as CodeView, WordAnswer,
    },
    rule_jobs::{self, Findings, RuleEvent, Tried},
    rules::Reading,
    tools::{ToolEvent, Training},
};
use packguard_window::{
    app::{BAR_HEIGHT, EDGE, Launch, MODEL_PAGE, PackGuard, RULES_PAGE, View},
    bench::{SCAN, asked, judged},
    lively::Held,
};

const WIDTH: f32 = 1400.0;
const HEIGHT: f32 = 860.0;
const SMALLEST: [f32; 2] = [980.0, 560.0];
const FRAME: f32 = 1.0 / 60.0;

/// Draws the window hidden with the real renderer and looks at the pixels. Every picture is also saved to
/// `target/images/`. The count of failed tests starts at one for the run itself, so that a run that ends early
/// counts as failed.
fn main() {
    let failed = Rc::new(RefCell::new(1));
    let count = failed.clone();
    gpui_platform::application().run(move |cx: &mut App| {
        cx.set_quit_mode(QuitMode::Explicit);
        packguard_window::init(cx).unwrap();
        cx.spawn(async move |cx| {
            type Test = fn(&mut Stage, &mut App) -> Result<()>;
            let tests: [(&str, Test); 18] = [
                ("stopped", stopped),
                ("opening", opening),
                ("rest", rest),
                ("gate_bends_and_blurs", gate_bends_and_blurs),
                ("flow", flow),
                ("reduced_motion", reduced_motion),
                ("detail", detail),
                ("code_shapes", code_shapes),
                ("install_scripts", install_scripts),
                ("telling_words", telling_words),
                ("scan_moves", scan_moves),
                ("hand_moves", hand_moves),
                ("pages", pages),
                ("light_mode", light_mode),
                ("light_mode_small", light_mode_small),
                ("rules", rules),
                ("rules_small", rules_small),
                ("many_rules", many_rules),
            ];
            let wanted = std::env::args().nth(1).unwrap_or_default();
            let tests = tests.into_iter().filter(|(name, _)| name.contains(&wanted));
            for (name, test) in tests {
                let size = if name.ends_with("_small") {
                    SMALLEST
                } else {
                    [WIDTH, HEIGHT]
                };
                let result = match Stage::open(name == "opening", size, cx).await {
                    Ok(mut stage) => cx.update(|cx| {
                        let result = test(&mut stage, cx);
                        let close =
                            |_, window: &mut gpui::Window, _: &mut App| window.remove_window();
                        stage.window.update(cx, close).ok();
                        result
                    }),
                    Err(error) => Err(error),
                };
                match result {
                    Ok(()) => println!("test {name} ... ok"),
                    Err(error) => {
                        println!("test {name} ... FAILED: {error:#}");
                        *count.borrow_mut() += 1;
                    }
                }
            }
            *count.borrow_mut() -= 1;
            cx.update(|cx| cx.quit());
        })
        .detach();
    });
    if *failed.borrow() > 0 {
        exit(1);
    }
}

/// A hidden window, what it shows and how large it is, which depends on the screen and its scaling.
struct Stage {
    window: AnyWindowHandle,
    view: Entity<PackGuard>,
    size: [f32; 2],
    data_dir: PathBuf,
}

impl Stage {
    /// Opens a hidden window without an engine and with an empty data folder.
    async fn open(intro: bool, wanted: [f32; 2], cx: &mut gpui::AsyncApp) -> Result<Self> {
        let data_dir =
            std::env::temp_dir().join(format!("packguard-images-{}", std::process::id()));
        let launch = Launch {
            data_dir: data_dir.clone(),
            config: None,
            intro,
            calm: false,
            bench: None,
            targets: Vec::new(),
        };
        let window = cx
            .update(|cx| {
                let bounds = Bounds {
                    origin: point(px(0.0), px(0.0)),
                    size: size(px(wanted[0]), px(wanted[1])),
                };
                let options = WindowOptions {
                    window_bounds: Some(WindowBounds::Windowed(bounds)),
                    titlebar: None,
                    focus: false,
                    show: false,
                    ..Default::default()
                };
                cx.open_window(options, |_, cx| cx.new(|cx| PackGuard::new(launch, cx)))
            })
            .await?;
        let view = cx.update(|cx| window.entity(cx))?;
        let mut stage = Self {
            window: window.into(),
            view,
            size: wanted,
            data_dir,
        };
        if wanted == SMALLEST {
            cx.update(|cx| {
                stage.window.update(cx, |_, window, _| {
                    window.resize(size(px(wanted[0]), px(wanted[1])));
                })
            })?;
            cx.background_executor()
                .timer(std::time::Duration::from_millis(300))
                .await;
        }
        let picture = cx.update(|cx| stage.picture("size", cx))?;
        stage.size = picture.size();
        ensure!(
            wanted != SMALLEST || stage.size[0] < 1000.0,
            "the window is {:?}",
            stage.size
        );
        Ok(stage)
    }

    /// Lets some frames pass without waiting for them.
    fn pass(&mut self, frames: usize, cx: &mut App) {
        self.view.update(cx, |view, _| {
            for _ in 0..frames {
                view.tick(FRAME, self.size);
            }
        });
    }

    /// Hands the window an event of the mouse or a key, as the system does.
    fn send(&mut self, event: PlatformInput, cx: &mut App) -> Result<()> {
        self.window
            .update(cx, |_, window, cx| window.dispatch_event(event, cx))?;
        Ok(())
    }

    /// Returns where a gate stands that is a part of the way from the panel to the right edge.
    fn gate(&self, part: f32) -> f32 {
        let left = 316.0 + 28.0;
        left + (self.size[0] - 14.0 - left) * part
    }

    /// Draws the window as it is now, which lets one more frame pass, and saves the picture.
    fn picture(&mut self, name: &str, cx: &mut App) -> Result<Picture> {
        self.view.update(cx, |view, _| view.forget_time());
        let (image, scale) = self.window.update(cx, |_, window, cx| {
            window.refresh();
            window.draw(cx).clear(cx);
            anyhow::Ok((window.render_to_image()?, window.scale_factor()))
        })??;
        let folder = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target/images");
        std::fs::create_dir_all(&folder)?;
        image.save(folder.join(format!("{name}.png")))?;
        Ok(Picture { image, scale })
    }

    /// Shows a scan of made-up packages and gives some of them verdicts.
    fn scan(&mut self, packages: usize, verdicts: &[(usize, Verdict)], cx: &mut App) {
        self.view.update(cx, |view, cx| {
            view.start_made_up(packages, cx);
            for (index, verdict) in verdicts {
                for event in judged(*index, verdict.clone()) {
                    view.on_engine(event, cx);
                }
            }
        });
    }
}

/// A picture of the window and its pixels per logical pixel.
struct Picture {
    image: RgbaImage,
    scale: f32,
}

impl Picture {
    /// Returns the width and the height in logical pixels.
    fn size(&self) -> [f32; 2] {
        [self.image.width(), self.image.height()].map(|length| length as f32 / self.scale)
    }

    /// Returns the colour at a place in logical pixels.
    fn at(&self, x: f32, y: f32) -> [f32; 3] {
        let x = ((x * self.scale) as u32).min(self.image.width() - 1);
        let y = ((y * self.scale) as u32).min(self.image.height() - 1);
        let pixel = self.image.get_pixel(x, y);
        [0, 1, 2].map(|part| f32::from(pixel[part]))
    }

    /// Counts the pixels of an area, given by its corners, that `wanted` accepts.
    fn count(&self, from: [f32; 2], to: [f32; 2], wanted: fn([f32; 3]) -> bool) -> usize {
        let mut count = 0;
        for y in from[1] as usize..to[1] as usize {
            for x in from[0] as usize..to[0] as usize {
                count += usize::from(wanted(self.at(x as f32, y as f32)));
            }
        }
        count
    }

    /// Returns how much neighbouring pixels of an area differ at most: high for sharp dots, low when blurred.
    fn sharpness(&self, from: [f32; 2], to: [f32; 2]) -> f32 {
        let mut most = 0.0f32;
        for y in from[1] as usize..to[1] as usize {
            for x in from[0] as usize..to[0] as usize {
                let (a, b) = (
                    self.at(x as f32, y as f32),
                    self.at(x as f32 + 1.0, y as f32),
                );
                most = most.max((a[1] - b[1]).abs());
            }
        }
        most
    }

    /// Returns the average difference to another picture of the same size.
    fn difference(&self, other: &Self) -> f32 {
        let pairs = self.image.as_raw().iter().zip(other.image.as_raw());
        let total: u64 = pairs.map(|(a, b)| u64::from(a.abs_diff(*b))).sum();
        total as f32 / self.image.as_raw().len() as f32
    }
}

/// Says whether a colour is the red of a malicious package.
fn is_red(color: [f32; 3]) -> bool {
    color[0] > 190.0 && color[1] < 120.0 && color[2] < 110.0
}

/// Says whether a colour is the green of a harmless package.
fn is_green(color: [f32; 3]) -> bool {
    color[1] > 170.0 && color[0] < 130.0 && color[2] < 150.0
}

/// Says whether a colour is close to white.
fn is_white(color: [f32; 3]) -> bool {
    color.iter().all(|part| *part > 200.0)
}

/// The opening screen starts dark, shows the logo and the name, and is over after 2.4 seconds.
fn opening(stage: &mut Stage, cx: &mut App) -> Result<()> {
    let mut passed = 0;
    let [x, y] = stage.size.map(|length| length / 2.0);
    let middle = [[(x - 500.0).max(0.0), y - 100.0], [x + 500.0, y + 50.0]];
    for frame in [6, 20, 34, 39, 44, 52, 62, 100, 114, 122] {
        stage.pass(frame - passed, cx);
        let picture = stage.picture(&format!("opening_{frame:03}"), cx)?;
        passed = frame + 1;
        let white = picture.count(middle[0], middle[1], is_white);
        if frame == 6 {
            ensure!(white < 400, "it starts as a dark sky: {white}");
        }
        if frame == 100 {
            ensure!(white > 6_000, "the name and the logo are there: {white}");
            let is_blue = |c: [f32; 3]| c[2] > 200.0 && c[0] < 110.0;
            let blue = picture.count(middle[0], middle[1], is_blue);
            ensure!(blue > 20, "the logo has its colours: {blue}");
        }
    }
    stage.pass(60, cx);
    rest(stage, cx)
}

/// The empty window is dark, has text to read, and does not change by itself once it has been laid out.
fn rest(stage: &mut Stage, cx: &mut App) -> Result<()> {
    stage.picture("rest", cx)?;
    stage.pass(60, cx);
    let picture = stage.picture("rest", cx)?;
    let ground = picture.at(560.0, 700.0);
    ensure!(
        ground.iter().all(|part| *part < 120.0),
        "the ground is dark: {ground:?}"
    );
    let text = picture.count([30.0, 20.0], [320.0, 840.0], is_white);
    ensure!(text > 500, "the panel has text: {text}");
    let again = stage.picture("rest", cx)?;
    ensure!(
        picture.difference(&again) == 0.0,
        "the same frame looks the same twice"
    );
    Ok(())
}

/// The lines of the ground are sharp beside a gate and blurred behind it.
fn gate_bends_and_blurs(stage: &mut Stage, cx: &mut App) -> Result<()> {
    let picture = stage.picture("gates", cx)?;
    let gate = stage.gate(0.74);
    let [top, bottom] = [0.65, 0.84].map(|part| stage.size[1] * part);
    let behind = picture.sharpness([gate - 12.0, top], [gate + 12.0, bottom]);
    let beside = picture.sharpness([gate - 120.0, top], [gate - 60.0, bottom]);
    ensure!(beside > 8.0, "the ground has sharp lines: {beside}");
    ensure!(
        behind < beside * 0.6,
        "the gate blurs them: {behind} against {beside}"
    );
    Ok(())
}

/// Nothing passes before its result; then harmless packages leave in green, malicious ones stay in red, and those that
/// Stage 2 still reads wait between the gates.
fn flow(stage: &mut Stage, cx: &mut App) -> Result<()> {
    let (first, second) = (stage.gate(0.36), stage.gate(0.74));
    stage.scan(400, &[], cx);
    stage.pass(400, cx);
    let waiting = stage.picture("flow_waiting", cx)?;
    let [width, height] = stage.size;
    let low = height - 40.0;
    let passed = waiting.count([first + 40.0, 160.0], [width, low], |color| {
        is_red(color) || is_green(color)
    });
    ensure!(passed == 0, "nothing passes without a result: {passed}");

    let mut verdicts: Vec<_> = (0..120).map(|index| (index, Verdict::Harmless)).collect();
    verdicts[7].1 = Verdict::Malicious;
    verdicts[30].1 = Verdict::Malicious;
    verdicts[60].1 = Verdict::FlaggedByStage1;
    verdicts[70].1 = Verdict::FlaggedByStage2;
    verdicts[90].1 = Verdict::FlaggedStage2DidNotRun("switched off".into());
    verdicts[100].1 = Verdict::Failed("damaged".into());
    stage.scan(400, &verdicts, cx);
    stage.view.update(cx, |view, cx| {
        for index in 120..160 {
            let verdict = if index % 13 == 0 {
                Verdict::Malicious
            } else {
                Verdict::Harmless
            };
            for event in asked(index, &verdict) {
                view.on_engine(event, cx);
            }
        }
    });
    stage.pass(45, cx);
    let moving = stage.picture("flow_moving", cx)?;
    let green = moving.count([first + 40.0, 160.0], [width, low], is_green);
    ensure!(green > 100, "harmless packages are on their way: {green}");
    stage.pass(400, cx);
    let settled = stage.picture("flow_settled", cx)?;
    let red = settled.count([second - 80.0, 140.0], [second - 30.0, height], is_red);
    ensure!(red > 60, "malicious ones wait at the second gate: {red}");
    let beyond = settled.count([second + 40.0, 160.0], [width, low], is_red);
    ensure!(beyond == 0, "and never pass it: {beyond}");
    let is_blue = |c: [f32; 3]| c[2] > 190.0 && c[0] < 130.0 && c[1] < 200.0;
    let waiting = settled.count([first + 40.0, 140.0], [second - 40.0, height], is_blue);
    ensure!(waiting > 60, "some wait for Stage 2: {waiting}");
    Ok(())
}

/// With reduced motion a result shows at its place at once.
fn reduced_motion(stage: &mut Stage, cx: &mut App) -> Result<()> {
    stage.view.update(cx, |view, cx| view.set_calm(true, cx));
    stage.scan(20, &[(3, Verdict::Malicious)], cx);
    stage.pass(20, cx);
    let picture = stage.picture("reduced_motion", cx)?;
    let second = stage.gate(0.74);
    let red = picture.count(
        [second - 80.0, 140.0],
        [second - 30.0, stage.size[1]],
        is_red,
    );
    ensure!(red > 30, "the point is there: {red}");
    Ok(())
}

/// The box grows out of the point and shows the code on a solid ground.
fn detail(stage: &mut Stage, cx: &mut App) -> Result<()> {
    stage.scan(20, &[(3, Verdict::Malicious)], cx);
    stage.pass(300, cx);
    stage.view.update(cx, |view, cx| {
        let chunk = FlaggedChunk {
            view: CodeView::Raw,
            file: "index.js".into(),
            start: 0,
            kind: "js".into(),
            ncd: 0.31,
            threshold: 0.7,
            matched: "example-malware@1.0.0/index.js".into(),
            text_start: 0,
            text: "const os = require('os');\nconsole.log(os.hostname());\n".repeat(30),
        };
        view.add_code(3, chunk);
        view.open_detail(3, point(px(1080.0), px(180.0)), cx);
    });
    stage.pass(5, cx);
    let growing = stage.picture("detail_growing", cx)?;
    stage.pass(120, cx);
    let open = stage.picture("detail_open", cx)?;
    ensure!(growing.difference(&open) > 1.0, "the box grows");
    let ground = open.at(1290.0, 700.0);
    ensure!(
        ground.iter().all(|part| *part < 45.0),
        "code lies on a solid ground: {ground:?}"
    );
    stage.view.update(cx, |view, cx| view.close_detail(cx));
    stage.pass(120, cx);
    let closed = stage.picture("detail_closed", cx)?;
    ensure!(closed.difference(&open) > 1.0, "and shrinks again");
    Ok(())
}

/// The box of a package the count model flagged lists its code shapes, with and without flagged code below.
fn code_shapes(stage: &mut Stage, cx: &mut App) -> Result<()> {
    stage.scan(20, &[(3, Verdict::Malicious)], cx);
    stage.pass(300, cx);
    let shape = |shape: String, bits: f64, times: u64| CountShape { shape, bits, times };
    let answer = CountAnswer {
        score: 0.4123,
        threshold: 0.1852,
        flagged: true,
        file: "lib/index.js".into(),
        shapes: vec![
            shape("I.I(S)".into(), 41.2741, 120),
            shape(
                "var I = require(S); I.I(I.I(), function (I) { I.I(S + I + S, I => I) })".into(),
                18.5,
                4,
            ),
            shape(
                format!("I[I({})]…", "0x1a2b,".repeat(16).trim_end()),
                9.04,
                2,
            ),
            shape("new I(I, S).I(S)".into(), 3.2, 1),
            shape("process.I[S] || S".into(), 1.0, 1),
        ],
    };
    stage.view.update(cx, |view, cx| {
        view.add_count_answer(3, answer);
        view.open_detail(3, point(px(1080.0), px(180.0)), cx);
    });
    stage.pass(120, cx);
    let alone = stage.picture("detail_shapes", cx)?;
    stage.view.update(cx, |view, _| {
        let chunk = FlaggedChunk {
            view: CodeView::Raw,
            file: "index.js".into(),
            start: 0,
            kind: "js".into(),
            ncd: 0.31,
            threshold: 0.7,
            matched: "example-malware@1.0.0/index.js".into(),
            text_start: 0,
            text: "const os = require('os');\nconsole.log(os.hostname());\n".repeat(30),
        };
        view.add_code(3, chunk);
    });
    stage.pass(2, cx);
    let with_code = stage.picture("detail_shapes_code", cx)?;
    ensure!(
        with_code.difference(&alone) > 1.0,
        "the code is shown below the shapes"
    );
    Ok(())
}

/// The box lists what the count model says about install commands and what they start, with and without code below.
fn install_scripts(stage: &mut Stage, cx: &mut App) -> Result<()> {
    stage.scan(20, &[(3, Verdict::Malicious)], cx);
    stage.pass(300, cx);
    let model = CommandAnswer {
        score: Some(1.234),
        threshold: 0.5,
        flagged: true,
        keywords: true,
        text: "echo made up ".repeat(20),
    };
    let item = |name: &str, kind: &str, hits: &str, reason: &str| Started {
        name: name.into(),
        kind: kind.into(),
        flagged: !hits.is_empty(),
        hits: hits.into(),
        reason: reason.into(),
        ..Default::default()
    };
    let items = vec![
        item("lib/build.dat", "js", "net host", ""),
        item("scripts/setup.sh", "shell", "", ""),
        item("prepare-everything", "script", "", ""),
        item(&"folder/".repeat(20), "js", "", ""),
        item(
            "setup.py",
            "unread",
            "",
            "it is not JavaScript or a shell file",
        ),
        item("tool.exe", "unread", "", "the package has no such file"),
    ];
    let trace = InstallTrace {
        flagged: true,
        votes: false,
        total: items.len() as u64,
        items,
    };
    stage.view.update(cx, |view, cx| {
        view.add_script_answers(3, model, trace);
        view.open_detail(3, point(px(1080.0), px(180.0)), cx);
    });
    stage.pass(120, cx);
    let alone = stage.picture("detail_scripts", cx)?;
    stage.view.update(cx, |view, _| {
        let chunk = FlaggedChunk {
            view: CodeView::Raw,
            file: "index.js".into(),
            start: 0,
            kind: "js".into(),
            ncd: 0.31,
            threshold: 0.7,
            matched: "example-malware@1.0.0/index.js".into(),
            text_start: 0,
            text: "const os = require('os');\nconsole.log(os.hostname());\n".repeat(30),
        };
        view.add_code(3, chunk);
    });
    stage.pass(2, cx);
    let with_code = stage.picture("detail_scripts_code", cx)?;
    ensure!(
        with_code.difference(&alone) > 1.0,
        "the code is shown below the lines on install scripts"
    );
    Ok(())
}

/// The box lists the sum of the telling words and the heaviest of many, with and without flagged code below.
fn telling_words(stage: &mut Stage, cx: &mut App) -> Result<()> {
    stage.scan(20, &[(3, Verdict::Malicious)], cx);
    stage.pass(300, cx);
    let names = [
        ("child_process", "module"),
        ("execSync", "name"),
        ("web address", "string"),
        ("IP address", "string"),
        ("shell command", "string"),
        ("path of keys or passwords", "string"),
        ("createWriteStream", "name"),
        ("networkInterfaces", "name"),
        ("os", "module"),
        ("homedir", "name"),
    ];
    let words = names
        .iter()
        .enumerate()
        .map(|(index, (word, kind))| TellingWord {
            word: (*word).into(),
            kind: (*kind).into(),
            points: 4.5 - index as f64 * 0.25,
        });
    let answer = WordAnswer {
        score: Some(412.75),
        threshold: 9.8,
        flagged: true,
        words: words.collect(),
        total: 250,
    };
    stage.view.update(cx, |view, cx| {
        view.add_word_answer(3, answer);
        view.open_detail(3, point(px(1080.0), px(180.0)), cx);
    });
    stage.pass(120, cx);
    let alone = stage.picture("detail_words", cx)?;
    stage.view.update(cx, |view, _| {
        let chunk = FlaggedChunk {
            view: CodeView::Raw,
            file: "index.js".into(),
            start: 0,
            kind: "js".into(),
            ncd: 0.31,
            threshold: 0.7,
            matched: "example-malware@1.0.0/index.js".into(),
            text_start: 0,
            text: "const os = require('os');\nconsole.log(os.hostname());\n".repeat(30),
        };
        view.add_code(3, chunk);
    });
    stage.pass(2, cx);
    let with_code = stage.picture("detail_words_code", cx)?;
    ensure!(
        with_code.difference(&alone) > 1.0,
        "the code is shown below the telling words"
    );
    Ok(())
}

/// A stopped scan leaves no package without an answer, and the export has them all with the settings of the scan.
fn stopped(stage: &mut Stage, cx: &mut App) -> Result<()> {
    stage.scan(10, &[(5, Verdict::Harmless)], cx);
    let file = std::env::temp_dir().join(format!("packguard-export-{}.json", std::process::id()));
    let text = stage.view.update(cx, |view, cx| {
        let meta = ScanMeta {
            date: 1,
            target: "npm:example".into(),
            options: "--mode known".into(),
            references: "Half set".into(),
            stage2: true,
        };
        let flagged = EngineEvent::Stage1 {
            scan: SCAN,
            id: 3,
            flagged: true,
            score: Some(0.2),
        };
        view.on_engine(EngineEvent::Started { scan: SCAN, meta }, cx);
        view.on_engine(flagged, cx);
        view.on_engine(EngineEvent::Cancelled { scan: SCAN }, cx);
        view.export_to(&file)
            .map(|()| std::fs::read_to_string(&file))
    });
    let text = text.map_err(anyhow::Error::msg)??;
    std::fs::remove_file(&file)?;
    let count = |part: &str| text.matches(part).count();
    ensure!(
        count("npm:example") == 1 && count("Half set") == 1,
        "{text}"
    );
    ensure!(count("stopped before it answered") == 1, "{text}");
    ensure!(count("stopped before its turn") == 8, "{text}");
    stage.pass(120, cx);
    stage.picture("stopped", cx)?;
    Ok(())
}

/// Takes pictures of the pages of light mode and of building a model, with names that end in `ending`.
fn light_pictures(stage: &mut Stage, ending: &str, cx: &mut App) -> Result<()> {
    let shot = |stage: &mut Stage, name: &str, scroll: f32, cx: &mut App| {
        stage.view.update(cx, |app, cx| app.scroll_page(scroll, cx));
        stage.pass(60, cx);
        stage.picture(&format!("light_{name}{ending}"), cx)
    };
    stage.view.update(cx, |app, cx| {
        app.forget_light_mode(cx);
        app.show(View::Advanced, cx);
        app.show_tool(MODEL_PAGE, cx);
    });
    let known = shot(stage, "model_page", 0.0, cx)?;
    shot(stage, "model_page_low", 420.0, cx)?;
    shot(stage, "model_page_end", 2000.0, cx)?;
    stage.view.update(cx, |app, cx| {
        let folder = PathBuf::from("C:/Users/someone/Downloads/a long name/of a folder/packages");
        app.set_model_packages(false, vec![folder], cx);
        app.set_model_packages(true, vec!["a.zip".into(), "b.zip".into()], cx);
        let out = "C:/Users/someone/AppData/Local/PackGuard/light.model";
        app.made_training(Training::Both, Path::new(out));
        app.on_build(ToolEvent::Built {
            file: out.into(),
            text: "malware: 2112 of 2112 packages, 45210 different runs, 13 s\n\
                   harmless: 402 of 402 packages, 981204 different runs, 40 s\n\
                   code: malware 182000 pieces of 2000 packages, harmless 182000 of 400, 1 files on both sides \
                   left out\ncode: 540000 runs in 2100000 bytes, limit 0.4210, rising by 0.02 per doubling\n\
                   limits for 2% (usual): 1129 of 1717 malware packages caught, 8 of 402 harmless ones flagged"
                .into(),
        });
    });
    let own = shot(stage, "model_own", 0.0, cx)?;
    ensure!(own.difference(&known) > 0.1, "the chosen packages show");
    shot(stage, "model_result", 2000.0, cx)?;
    stage.view.update(cx, |app, cx| {
        app.on_build(ToolEvent::Failed(
            "packguard: nothing: No such file or directory".into(),
        ));
        app.use_built(cx);
        app.set_model(
            false,
            Some("C:/models/a long name of a model-malware.model".into()),
            cx,
        );
        app.set_model(true, None, cx);
    });
    shot(stage, "model_failed", 2000.0, cx)?;
    stage.view.update(cx, |app, cx| app.show(View::Gates, cx));
    stage.pass(200, cx);
    shot(stage, "one_file", 0.0, cx)?;
    stage.view.update(cx, |app, cx| {
        app.set_model(true, Some("C:/models/my-harmless.model".into()), cx);
        app.show(View::Advanced, cx);
    });
    stage.view.update(cx, |app, cx| app.show_tool(0, cx));
    shot(stage, "advanced", 0.0, cx)?;
    shot(stage, "advanced_low", 800.0, cx)?;
    stage.view.update(cx, |app, cx| app.show(View::Setup, cx));
    shot(stage, "setup", 0.0, cx)?;
    stage.view.update(cx, |app, cx| {
        app.start_made_up(20, cx);
        let mut result = PackageResult::bare(
            3,
            "package-3",
            "1.0.0",
            "C:/x/package-3".into(),
            Verdict::NotFlagged(Some("Stage 2 is switched off".into())),
        );
        result.model = Some("4fe8d0905583b782+9a01c7e2d4b6f813".into());
        result.count_model = Some(CountAnswer {
            score: -0.1874,
            threshold: 0.0,
            flagged: false,
            file: "index.js".into(),
            shapes: Vec::new(),
        });
        result.word_points = Some(WordAnswer {
            score: Some(0.0),
            threshold: 9.8,
            ..Default::default()
        });
        result.started_code = Some(StartedAnswer {
            score: Some(0.112),
            threshold: 0.35,
            flagged: false,
            file: "scripts/postinstall.js".into(),
        });
        app.on_engine(
            EngineEvent::Verdict {
                scan: SCAN,
                result: Box::new(result),
            },
            cx,
        );
    });
    stage.pass(200, cx);
    shot(stage, "gates", 0.0, cx)?;
    stage.view.update(cx, |app, cx| {
        app.open_detail(3, point(px(700.0), px(300.0)), cx);
    });
    stage.pass(60, cx);
    shot(stage, "detail", 0.0, cx)?;
    stage.view.update(cx, |app, cx| {
        app.close_detail(cx);
        let warning = "the limits in C:/Users/someone/AppData/Local/PackGuard/light-malware.model were measured with \
                       another harmless file, so false alarms may differ: measure them again with packguard light \
                       --limits. In the app: Advanced, Light model, Measure limits.";
        app.on_engine(EngineEvent::Warning(warning.into()), cx);
    });
    stage.pass(60, cx);
    shot(stage, "warning", 0.0, cx)?;
    stage.view.update(cx, |app, cx| {
        app.close_detail(cx);
        app.show(View::List, cx);
    });
    stage.pass(60, cx);
    shot(stage, "list", 0.0, cx)?;
    Ok(())
}

/// Light mode and the model page at the usual size.
fn light_mode(stage: &mut Stage, cx: &mut App) -> Result<()> {
    light_pictures(stage, "", cx)
}

/// The same at the smallest size the window can have.
fn light_mode_small(stage: &mut Stage, cx: &mut App) -> Result<()> {
    light_pictures(stage, "_small", cx)
}

const RULES: &str = r#"// Rules made up for pictures.
rule environment_to_web
{
    meta:
        group = "exfiltration"
        about = "Sends all environment variables to the web"
    condition:
        env.all -> web.send
}

// The address is made up.
rule known_address
{
    meta:
        group = "exfiltration"
        about = "Has an address that known malware sends to, in its code, in its install scripts or in the names of its files, whatever it does with it"
    strings:
        $address = "collect.example.invalid/drop" nocase
        $short = /https?:\/\/[a-z0-9]+\.example\.invalid\/[a-z]+/ nocase
        $setup = "setup-example.exe" in names
        $quiet = "example --quiet" in commands
    condition:
        $address -> web.send or $short -> web.send
        or ($setup and $quiet)
        or 3 of them
}

rule reads_when_loaded
{
    meta:
        group = "suspicious"
        about = "Reads files as soon as it is loaded"
        points = 4
    condition:
        file.read at load
}

off rule a_rule_with_a_name_that_is_as_long_as_the_names_of_rules_can_be
{
    meta:
        group = "suspicious"
        points = 1
    condition:
        hook
}
"#;

/// Lets a command of the real scanner run, again for a while when the scanner is being built in this moment.
fn from_scanner(ask: impl Fn(&Path) -> Result<Reading, String>) -> Result<Reading, String> {
    let repo = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../..");
    let exe = std::env::var_os("PACKGUARD_EXE")
        .map_or_else(|| repo.join("build/packguard.exe"), PathBuf::from);
    let mut answer = ask(&exe);
    for _ in 0..20 {
        if answer.is_ok() || exe.is_file() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
        answer = ask(&exe);
    }
    answer
}

/// Lets the real scanner read rules.
fn read_rules(source: &str) -> Result<Reading> {
    from_scanner(|exe| rule_jobs::check(exe, source, &AtomicBool::new(false)))
        .map_err(anyhow::Error::msg)
}

/// Gives the page of rules what the real scanner says about them as they are now.
fn check_rules(stage: &mut Stage, cx: &mut App) -> Result<()> {
    let book = stage.view.read(cx).rules().book.as_ref();
    let reading = read_rules(book.map_or("", |book| book.source()))?;
    stage.view.update(cx, |app, cx| {
        app.on_rules(RuleEvent::Checked(Ok(reading)), cx);
    });
    Ok(())
}

/// Makes a package that rules were tried on.
fn tried(name: &str, points: u32, matched: &[&str], actions: &[&str]) -> Tried {
    let owned = |names: &[&str]| names.iter().map(|name| (*name).into()).collect();
    Tried {
        name: name.into(),
        version: "1.0.0".into(),
        path: name.into(),
        outcome: Ok(Findings {
            matched: owned(matched),
            points,
            flagged: points >= 10,
            actions: owned(actions),
        }),
    }
}

/// Takes pictures of the page of rules in all its states, with names that end in `ending`.
fn rule_pictures(stage: &mut Stage, ending: &str, cx: &mut App) -> Result<()> {
    let shot = |stage: &mut Stage, name: &str, down: f32, cx: &mut App| {
        stage.pass(60, cx);
        if down != 0.0 {
            stage.picture("rules_before", cx)?;
            stage.view.update(cx, |app, cx| app.scroll_rules(down, cx));
        }
        stage.picture(&format!("rules_{name}{ending}"), cx)
    };
    let file = PathBuf::from("C:/Users/someone/Downloads/a long name/of a folder/light.model");
    stage.view.update(cx, |app, cx| {
        app.forget_light_mode(cx);
        app.show(View::Advanced, cx);
        app.show_tool(RULES_PAGE, cx);
    });
    let nothing = shot(stage, "no_file", 0.0, cx)?;

    let harmless = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../../tests/build_light_test/made/few-harmless.model");
    let wrong = from_scanner(|exe| rule_jobs::open(exe, &harmless, &AtomicBool::new(false)));
    ensure!(wrong.is_err(), "a harmless file has no rules");
    stage.view.update(cx, |app, cx| {
        app.open_rules(harmless.clone(), cx);
        app.on_rules(RuleEvent::Opened(harmless, wrong), cx);
    });
    shot(stage, "wrong_file", 0.0, cx)?;

    let empty = read_rules("")?;
    stage.view.update(cx, |app, cx| {
        app.open_rules(file.clone(), cx);
        app.on_rules(RuleEvent::Opened(file.clone(), Ok(empty)), cx);
    });
    shot(stage, "none", 0.0, cx)?;

    let reading = read_rules(RULES)?;
    stage.view.update(cx, |app, cx| {
        app.open_rules(file.clone(), cx);
        app.on_rules(RuleEvent::Opened(file.clone(), Ok(reading.clone())), cx);
    });
    let list = shot(stage, "list", 0.0, cx)?;
    ensure!(list.difference(&nothing) > 1.0, "the rules are listed");
    shot(stage, "list_end", 5000.0, cx)?;

    stage.view.update(cx, |app, cx| app.open_rule(Some(1), cx));
    shot(stage, "open", 0.0, cx)?;
    for part in 1..6 {
        shot(stage, &format!("open_{part}"), 380.0, cx)?;
    }
    stage.view.update(cx, |app, cx| {
        app.open_rule(Some(0), cx);
        app.edit_rule(|rule| rule.condition = "env.all -> web.sent".into(), cx);
        app.edit_rule(|rule| rule.points = 6, cx);
        let open = app.rules().open.as_ref();
        if let Some(field) = open.map(|open| open.condition.clone()) {
            field.update(cx, |field, cx| field.set_text("env.all -> web.sent", cx));
        }
    });
    check_rules(stage, cx)?;
    shot(stage, "mistake", 0.0, cx)?;
    shot(stage, "mistake_low", 420.0, cx)?;
    let end = shot(stage, "mistake_end", 420.0, cx)?;
    let place = point(px(stage.size[0] / 2.0), px(stage.size[1] * 0.4));
    for (frames, name) in [(6, "menu_growing"), (60, "menu")] {
        if frames == 6 {
            stage.window.update(cx, |_, window, cx| {
                let view = stage.view.clone();
                view.update(cx, |app, cx| app.toggle_actions(place, window, cx));
            })?;
        }
        stage.pass(frames, cx);
        let menu = stage.picture(&format!("rules_{name}{ending}"), cx)?;
        ensure!(menu.difference(&end) > 0.3, "the menu of actions is there");
    }
    stage.view.update(cx, |app, cx| {
        app.open_rule(None, cx);
        app.scroll_rules(-5000.0, cx);
        app.switch_rule(3, cx);
        app.delete_rule(2, cx);
    });
    check_rules(stage, cx)?;
    shot(stage, "mistake_list", 260.0, cx)?;
    stage.view.update(cx, |app, cx| {
        app.open_rules("C:/models/other.model".into(), cx)
    });
    shot(stage, "question", 0.0, cx)?;
    let more = read_rules(&format!("{RULES}rule one_more {{ condition: dns }}\n"))?;
    stage.view.update(cx, |app, cx| {
        app.on_rules(
            RuleEvent::Imported("C:/models/rules.txt".into(), Ok(more)),
            cx,
        );
    });
    shot(stage, "question_import", 0.0, cx)?;
    stage
        .view
        .update(cx, |app, cx| app.take_text_rules(false, cx));
    check_rules(stage, cx)?;
    stage.view.update(cx, |app, cx| {
        let message = "packguard.exe could not be started: it is used by another program.";
        app.on_rules(RuleEvent::Checked(Err(message.into())), cx);
    });
    shot(stage, "failure", 0.0, cx)?;
    check_rules(stage, cx)?;
    let changed = shot(stage, "taken_over", 0.0, cx)?;
    ensure!(changed.difference(&list) > 0.1, "the lower edge is there");
    trying_pictures(stage, &shot, cx)
}

type Shot<'a> = &'a dyn Fn(&mut Stage, &str, f32, &mut App) -> Result<Picture>;

/// Takes the pictures of rules being tried on packages.
fn trying_pictures(stage: &mut Stage, shot: Shot, cx: &mut App) -> Result<()> {
    let folder = "C:/Users/someone/Downloads/a long name/of a folder/packages";
    stage.view.update(cx, |app, cx| {
        app.show_try(vec![folder.into()], cx);
        app.on_rules(RuleEvent::Trying(5), cx);
        let actions = ["env.all", "web.send", "file.read", "hook", "program.start"];
        for one in [
            tried("clean", 0, &[], &[]),
            tried("some", 5, &["reads_when_loaded"], &actions[2..3]),
        ] {
            app.on_rules(RuleEvent::Tried(one), cx);
        }
    });
    shot(stage, "trying", 0.0, cx)?;
    stage.view.update(cx, |app, cx| {
        let actions = ["env.all", "web.send", "file.read", "hook", "program.start"];
        let matched = ["environment_to_web", "known_address", "reads_when_loaded"];
        let broken = Tried {
            outcome: Err("The package cannot be read: it is damaged.".into()),
            ..tried("damaged", 0, &[], &[])
        };
        let long =
            "@a-scope-with-a-long-name/and-a-package-with-a-name-that-is-even-longer-than-that";
        for one in [tried(long, 24, &matched, &actions), broken] {
            app.on_rules(RuleEvent::Tried(one), cx);
        }
        app.on_rules(RuleEvent::TryEnded(Ok(())), cx);
    });
    shot(stage, "tried", 0.0, cx)?;
    shot(stage, "tried_low", 5000.0, cx)?;
    Ok(())
}

/// The page of rules at the usual size.
fn rules(stage: &mut Stage, cx: &mut App) -> Result<()> {
    rule_pictures(stage, "", cx)
}

/// The same at the smallest size the window can have.
fn rules_small(stage: &mut Stage, cx: &mut App) -> Result<()> {
    rule_pictures(stage, "_small", cx)
}

/// With 500 rules a frame takes hardly longer than with four, also while scrolling and with a rule open.
fn many_rules(stage: &mut Stage, cx: &mut App) -> Result<()> {
    let many: String = (0..500)
        .map(|index| {
            format!(
                "rule number_{index} {{ meta: group = \"group {}\" about = \"Reads a file, number {index}\" points \
                 = {} strings: $a = \"example-{index}.invalid\" condition: $a and file.read }}\n",
                index / 50,
                index % 9 + 1
            )
        })
        .collect();
    let mut took = Vec::new();
    for source in [RULES, &many] {
        let reading = read_rules(source)?;
        stage.view.update(cx, |app, cx| {
            app.show(View::Advanced, cx);
            app.show_tool(RULES_PAGE, cx);
            app.open_rules("C:/models/many.model".into(), cx);
            app.on_rules(
                RuleEvent::Opened("C:/models/many.model".into(), Ok(reading)),
                cx,
            );
        });
        stage.pass(60, cx);
        stage.picture("rules_many", cx)?;
        for is_open in [false, true] {
            if is_open {
                stage.view.update(cx, |app, cx| app.open_rule(Some(2), cx));
            }
            let start = Instant::now();
            for _ in 0..60 {
                stage.window.update(cx, |_, window, cx| {
                    stage.view.update(cx, |app, cx| {
                        if is_open {
                            app.edit_rule(|rule| rule.about.push('x'), cx);
                        } else {
                            app.scroll_rules(150.0, cx);
                        }
                    });
                    window.refresh();
                    window.draw(cx).clear(cx);
                })?;
            }
            took.push(start.elapsed().as_secs_f32() * 1000.0 / 60.0);
        }
        stage.picture("rules_many_open", cx)?;
    }
    println!("ms for a frame, 4 rules and 500, scrolled and typed into: {took:.2?}");
    ensure!(
        took[2] < took[0] * 2.0 + 5.0 && took[3] < took[1] * 2.0 + 5.0,
        "500 rules are as smooth as 4: {took:?}"
    );
    Ok(())
}

/// The button that starts a scan is its loading bar, rows that wait shimmer, the search unrolls, and at the end the shield
/// fills up.
fn scan_moves(stage: &mut Stage, cx: &mut App) -> Result<()> {
    let verdict = |index| match index % 11 {
        3 => Verdict::Malicious,
        5 => Verdict::FlaggedByStage2,
        _ => Verdict::Harmless,
    };
    let verdicts: Vec<_> = (0..24).map(|index| (index, verdict(index))).collect();
    stage.scan(40, &verdicts, cx);
    stage.view.update(cx, |view, cx| {
        for index in 24..28 {
            for event in asked(index, &Verdict::FlaggedByStage1) {
                view.on_engine(event, cx);
            }
        }
    });
    stage.pass(90, cx);
    let filling = stage.picture("moves_button", cx)?;
    let foot = [stage.size[1] - 130.0, stage.size[1] - 14.0];
    let white = |picture: &Picture, from: f32, to: f32| {
        picture.count([from, foot[0]], [to, foot[1]], is_white)
    };
    ensure!(
        white(&filling, 40.0, 150.0) > 1500 && white(&filling, 230.0, 300.0) < 900,
        "a part of the button is filled: {} and {}",
        white(&filling, 40.0, 150.0),
        white(&filling, 230.0, 300.0)
    );
    stage.view.update(cx, |view, cx| view.show(View::List, cx));
    stage.pass(4, cx);
    stage.picture("moves_tab", cx)?;
    stage.pass(40, cx);
    let list = stage.picture("moves_waiting", cx)?;
    stage.window.update(cx, |_, window, cx| {
        let view = stage.view.clone();
        view.update(cx, |app, cx| app.open_search(window, cx));
    })?;
    stage.pass(6, cx);
    stage.picture("moves_search_half", cx)?;
    stage.pass(60, cx);
    let open = stage.picture("moves_search", cx)?;
    ensure!(open.difference(&list) > 0.1, "the search is there");

    stage.view.update(cx, |view, cx| {
        for index in 24..40 {
            for event in judged(index, verdict(index)) {
                view.on_engine(event, cx);
            }
        }
        view.show(View::Gates, cx);
        let meta = ScanMeta {
            date: 0,
            target: String::new(),
            options: String::new(),
            references: String::new(),
            stage2: true,
        };
        let record = Box::new(ScanRecord {
            id: String::new(),
            meta,
            packages: Vec::new(),
        });
        view.on_engine(EngineEvent::Finished { scan: SCAN, record }, cx);
    });
    for (frames, name) in [
        (9, "rises"),
        (12, "splashes"),
        (12, "swings"),
        (240, "calm"),
    ] {
        stage.pass(frames, cx);
        stage.picture(&format!("moves_shield_{name}"), cx)?;
    }
    let calm = stage.picture("moves_shield_calm", cx)?;
    let gate = stage.gate(0.74);
    let red = calm.count(
        [gate + 40.0, 150.0],
        [stage.size[0] - 14.0, stage.size[1] - 60.0],
        is_red,
    );
    ensure!(red > 3000, "the shield is full and red: {red}");
    Ok(())
}

/// With the mouse and the keys: a box is dragged and swings, a page is pulled past its end and snaps back, and only a
/// button that was kept pressed deletes.
fn hand_moves(stage: &mut Stage, cx: &mut App) -> Result<()> {
    let left = Some(MouseButton::Left);
    let at = |x: f32, y: f32| point(px(x), px(y));
    let press = |place, down| {
        let button = MouseButton::Left;
        if down {
            PlatformInput::MouseDown(MouseDownEvent {
                button,
                position: place,
                click_count: 1,
                ..Default::default()
            })
        } else {
            PlatformInput::MouseUp(MouseUpEvent {
                button,
                position: place,
                click_count: 1,
                ..Default::default()
            })
        }
    };
    let slide = |position, pressed_button| {
        PlatformInput::MouseMove(MouseMoveEvent {
            position,
            pressed_button,
            ..Default::default()
        })
    };
    stage.scan(20, &[(3, Verdict::Malicious)], cx);
    stage.pass(300, cx);
    stage.view.update(cx, |view, cx| {
        view.open_detail(3, at(1080.0, 180.0), cx);
    });
    stage.pass(120, cx);
    let still = stage.picture("moves_box", cx)?;
    let handle = at(1080.0, BAR_HEIGHT + 2.0 * EDGE + 38.0);
    stage.send(slide(handle, None), cx)?;
    stage.send(press(handle, true), cx)?;
    stage.picture("moves_box", cx)?;
    for step in 1..=10 {
        let place = handle + at(-24.0 * step as f32, 14.0 * step as f32);
        stage.send(slide(place, left), cx)?;
        stage.pass(1, cx);
    }
    let tilted = stage.picture("moves_box_dragged", cx)?;
    ensure!(tilted.difference(&still) > 1.0, "the box was dragged");
    let end = handle + at(-240.0, 140.0);
    stage.send(press(end, false), cx)?;
    stage.pass(200, cx);
    let dropped = stage.picture("moves_box_dropped", cx)?;
    stage.send(slide(handle, None), cx)?;
    stage.pass(30, cx);
    let left_there = stage.picture("moves_box_dropped", cx)?;
    ensure!(
        left_there.difference(&dropped) < 0.05,
        "it stays where it was dropped"
    );

    stage.view.update(cx, |view, cx| view.show(View::Setup, cx));
    stage.pass(60, cx);
    let page = stage.picture("moves_page", cx)?;
    let place = at(stage.size[0] * 0.6, stage.size[1] * 0.5);
    for _ in 0..3 {
        let wheel = ScrollEvent {
            position: place,
            delta: ScrollDelta::Lines(point(0.0, 3.0)),
            ..Default::default()
        };
        stage.send(PlatformInput::Scroll(wheel), cx)?;
    }
    stage.pass(6, cx);
    let pulled = stage.picture("moves_page_pulled", cx)?;
    ensure!(pulled.difference(&page) > 0.3, "the page stretches");
    stage.pass(200, cx);
    let back = stage.picture("moves_page", cx)?;
    ensure!(back.difference(&page) < 0.05, "and snaps back");

    for _ in 0..3 {
        let record = ScanRecord {
            id: String::new(),
            meta: ScanMeta {
                date: 1_798_000_000,
                target: "C:/Users/someone/project/node_modules".into(),
                options: String::new(),
                references: String::new(),
                stage2: true,
            },
            packages: Vec::new(),
        };
        history::add(&stage.data_dir, record).map_err(anyhow::Error::msg)?;
    }
    stage
        .view
        .update(cx, |view, cx| view.show(View::History, cx));
    let kept = |stage: &Stage| history::list(&stage.data_dir);
    let first = Held::Past(kept(stage)[0].id.clone());
    for (frames, is_kept) in [(30, true), (70, false)] {
        stage
            .view
            .update(cx, |view, cx| view.press_hold(first.clone(), cx));
        stage.pass(frames, cx);
        stage.picture(&format!("moves_hold_{frames}"), cx)?;
        stage.view.update(cx, |view, cx| view.release_hold(cx));
        stage.pass(60, cx);
        ensure!(
            kept(stage).len() == if is_kept { 3 } else { 2 },
            "after {frames} frames there are {} scans",
            kept(stage).len()
        );
    }
    let escape = PlatformInput::KeyDown(KeyDownEvent {
        keystroke: Keystroke::parse("escape")?,
        is_held: false,
        prefer_character_input: false,
    });
    let let_go = PlatformInput::KeyUp(KeyUpEvent {
        keystroke: Keystroke::parse("enter")?,
    });
    for (what, input) in [
        ("another key", Some(escape)),
        ("a key let go elsewhere", Some(let_go)),
        ("another page", None),
    ] {
        stage
            .view
            .update(cx, |view, cx| view.press_hold(Held::History, cx));
        match input {
            Some(input) => stage.send(input, cx)?,
            None => stage.view.update(cx, |view, cx| view.show(View::Setup, cx)),
        }
        stage.picture("moves_hold_stopped", cx)?;
        stage.pass(70, cx);
        stage.picture("moves_hold_stopped", cx)?;
        ensure!(kept(stage).len() == 2, "{what} stops the deleting");
    }
    history::clear(&stage.data_dir);
    Ok(())
}

/// Every page draws its text.
fn pages(stage: &mut Stage, cx: &mut App) -> Result<()> {
    let mut verdicts: Vec<_> = (0..60).map(|index| (index, Verdict::Harmless)).collect();
    verdicts[7].1 = Verdict::Malicious;
    verdicts[8].1 = Verdict::FlaggedStage2DidNotRun("not installed".into());
    verdicts[9].1 = Verdict::FlaggedByStage1;
    verdicts[10].1 = Verdict::FlaggedByStage2;
    verdicts[11].1 = Verdict::NotFlagged(Some("no code".into()));
    verdicts[12].1 = Verdict::Failed("damaged".into());
    stage.scan(60, &verdicts, cx);
    for (view, name) in [
        (View::List, "list"),
        (View::Advanced, "advanced"),
        (View::Setup, "setup"),
        (View::History, "history"),
    ] {
        stage.view.update(cx, |app, cx| app.show(view, cx));
        stage.pass(60, cx);
        let picture = stage.picture(&format!("page_{name}"), cx)?;
        let end = stage.size.map(|length| length - 20.0);
        let text = picture.count([360.0, 90.0], end, is_white);
        ensure!(text > 300, "{name} has text: {text}");
    }
    stage.view.update(cx, |app, cx| {
        app.show(View::Advanced, cx);
        app.show_tool(1, cx);
    });
    stage.pass(60, cx);
    stage.picture("page_calibrate", cx)?;
    Ok(())
}
