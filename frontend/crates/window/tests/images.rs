use std::{cell::RefCell, path::PathBuf, process::exit, rc::Rc};

use anyhow::{Result, ensure};
use gpui::{
    AnyWindowHandle, App, Bounds, Entity, QuitMode, WindowBounds, WindowOptions, point, prelude::*,
    px, size,
};
use image::RgbaImage;
use packguard_core::{
    engine::EngineEvent,
    history::ScanMeta,
    report::{
        CommandAnswer, CountAnswer, CountShape, FlaggedChunk, InstallTrace, Started, TellingWord,
        Verdict, View as CodeView, WordAnswer,
    },
};
use packguard_window::{
    app::{Launch, PackGuard, View},
    bench::{SCAN, judged},
};

const WIDTH: f32 = 1400.0;
const HEIGHT: f32 = 860.0;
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
            let tests: [(&str, Test); 11] = [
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
                ("pages", pages),
            ];
            for (name, test) in tests {
                let result = match Stage::open(name == "opening", cx).await {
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
}

impl Stage {
    /// Opens a hidden window without an engine and with an empty data folder.
    async fn open(intro: bool, cx: &mut gpui::AsyncApp) -> Result<Self> {
        let data_dir =
            std::env::temp_dir().join(format!("packguard-images-{}", std::process::id()));
        let launch = Launch {
            data_dir,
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
                    size: size(px(WIDTH), px(HEIGHT)),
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
            size: [WIDTH, HEIGHT],
        };
        let picture = cx.update(|cx| stage.picture("size", cx))?;
        stage.size = picture.size();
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

    /// Returns where a gate stands that is a part of the way from the panel to the right edge.
    fn gate(&self, part: f32) -> f32 {
        let left = 316.0 + 28.0;
        left + (self.size[0] - 14.0 - left) * part
    }

    /// Draws the window as it is now, which lets one more frame pass, and saves the picture.
    fn picture(&mut self, name: &str, cx: &mut App) -> Result<Picture> {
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

/// Says whether a colour is the green of a package that was not flagged.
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

/// The dots of the ground are sharp beside a gate and blurred behind it.
fn gate_bends_and_blurs(stage: &mut Stage, cx: &mut App) -> Result<()> {
    let picture = stage.picture("gates", cx)?;
    let gate = stage.gate(0.74);
    let [top, bottom] = [0.65, 0.84].map(|part| stage.size[1] * part);
    let behind = picture.sharpness([gate - 12.0, top], [gate + 12.0, bottom]);
    let beside = picture.sharpness([gate - 120.0, top], [gate - 60.0, bottom]);
    ensure!(beside > 25.0, "the ground has sharp dots: {beside}");
    ensure!(
        behind < beside * 0.6,
        "the gate blurs them: {behind} against {beside}"
    );
    Ok(())
}

/// Nothing passes before its result; then safe packages leave in green and malicious ones stay in red.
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

    let mut verdicts: Vec<_> = (0..120).map(|index| (index, Verdict::Safe)).collect();
    verdicts[7].1 = Verdict::Malicious;
    verdicts[30].1 = Verdict::Malicious;
    verdicts[60].1 = Verdict::ClearedByStage2;
    verdicts[90].1 = Verdict::FlaggedStage2DidNotRun("switched off".into());
    verdicts[100].1 = Verdict::Failed("damaged".into());
    stage.scan(400, &verdicts, cx);
    stage.pass(45, cx);
    let moving = stage.picture("flow_moving", cx)?;
    let green = moving.count([first + 40.0, 160.0], [width, low], is_green);
    ensure!(green > 100, "safe packages are on their way: {green}");
    stage.pass(400, cx);
    let settled = stage.picture("flow_settled", cx)?;
    let red = settled.count([second - 80.0, 140.0], [second - 30.0, height], is_red);
    ensure!(red > 60, "malicious ones wait at the second gate: {red}");
    let beyond = settled.count([second + 40.0, 160.0], [width, low], is_red);
    ensure!(beyond == 0, "and never pass it: {beyond}");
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
    stage.scan(10, &[(5, Verdict::Safe)], cx);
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

/// Every page draws its text.
fn pages(stage: &mut Stage, cx: &mut App) -> Result<()> {
    let mut verdicts: Vec<_> = (0..60).map(|index| (index, Verdict::Safe)).collect();
    verdicts[7].1 = Verdict::Malicious;
    verdicts[8].1 = Verdict::FlaggedStage2DidNotRun("not installed".into());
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
