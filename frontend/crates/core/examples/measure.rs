use packguard_core::engine::{Engine, EngineConfig, EngineEvent, ScanRequest, Target};
use packguard_core::options::ScanOptions;
use packguard_core::packages::parse_npm_spec;
use packguard_core::references::{self, ReferenceSet};
use packguard_core::report::Verdict;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::mpsc::Receiver;
use std::time::{Duration, Instant};

/// Scans the same target twice with real references and prints how long loading, the first answer and the whole scan
/// took. Arguments: the data folder, `full` or `half`, `on` or `off` for Stage 2, and a folder or `npm:<name>`.
fn main() {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    let [data, set, stage2, target] = arguments.as_slice() else {
        eprintln!("measure <data folder> <full|half> <on|off> <folder or npm:name>");
        std::process::exit(2);
    };
    let data_dir = PathBuf::from(data);
    let (engine, events) = Engine::start(EngineConfig {
        scanner_exe: packguard_core::paths::scanner_exe().expect("packguard.exe is missing"),
        reference_folders: references::folders(&data_dir),
        data_dir,
        keep_history: false,
    });
    let target = match target.strip_prefix("npm:") {
        Some(name) => Target::Npm(parse_npm_spec(name).expect("not an npm name")),
        None => Target::Path(PathBuf::from(target)),
    };
    let request = ScanRequest {
        targets: vec![target],
        options: ScanOptions::default(),
        references: if set == "full" {
            ReferenceSet::Full
        } else {
            ReferenceSet::Half
        },
        stage2: stage2 == "on",
    };
    for round in ["first", "second"] {
        let start = Instant::now();
        let scan = engine.scan(request.clone());
        println!("{round} scan");
        follow(&events, scan, start);
    }
}

/// Prints what happens in one scan until it ends.
fn follow(events: &Receiver<EngineEvent>, scan: u64, start: Instant) {
    let mut counts = BTreeMap::new();
    let mut has_answer = false;
    loop {
        let event = events
            .recv_timeout(Duration::from_secs(900))
            .expect("the engine went quiet");
        let time = start.elapsed().as_secs_f32();
        match event {
            EngineEvent::Ready {
                malware_packages,
                benign_packages,
                ..
            } => println!(
                "  {time:7.2} s  loaded {malware_packages} malware and {benign_packages} benign packages"
            ),
            EngineEvent::Stage2Ready => println!("  {time:7.2} s  Stage 2 is ready"),
            EngineEvent::Stage1 { .. } if !has_answer => {
                has_answer = true;
                println!("  {time:7.2} s  first answer");
            }
            EngineEvent::Verdict { result, .. } => {
                let kind = match &result.verdict {
                    Verdict::Harmless => "harmless",
                    Verdict::NotFlagged(_) => "not flagged, Stage 2 did not check",
                    Verdict::FlaggedByStage1 => "flagged by Stage 1 only",
                    Verdict::FlaggedByStage2 => "flagged by Stage 2 only",
                    Verdict::FlaggedStage2DidNotRun(_) => "flagged, Stage 2 did not check",
                    Verdict::Malicious => "malicious",
                    Verdict::Failed(_) => "not judged",
                };
                if result.verdict.severity() > 1 {
                    let answer = result.stage2.map(|answer| answer.prob);
                    println!(
                        "  {time:7.2} s  {}@{}: {:?}, distance {:?}, Stage 2 {answer:?}",
                        result.name, result.version, result.verdict, result.score
                    );
                }
                *counts.entry(kind).or_insert(0) += 1;
            }
            EngineEvent::Warning(text) => println!("  {time:7.2} s  warning: {text}"),
            EngineEvent::Error { message, .. } => println!("  {time:7.2} s  error: {message}"),
            EngineEvent::Finished { scan: of, .. } | EngineEvent::Cancelled { scan: of }
                if of == scan =>
            {
                println!("  {time:7.2} s  finished: {counts:?}");
                return;
            }
            _ => {}
        }
    }
}
