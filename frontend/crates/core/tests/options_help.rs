use packguard_core::options::{
    CalibrateOptions, CleanMode, Command, FIXED_NAMES_ON_IN_KNOWN_MODE, GRAMMAR_ON_IN_KNOWN_MODE,
    Kind, LightOptions, LightView, Mode, OPTIONS, SCRIPT_MODEL_ON_IN_KNOWN_MODE, ScanOptions,
    TRACE_ON_IN_KNOWN_MODE, Value, WORD_POINTS_ON_IN_KNOWN_MODE,
};
use packguard_core::references::Resolved;
use packguard_core::tools::{Training, light_args};
use std::collections::BTreeSet;
use std::ffi::OsString;
use std::path::PathBuf;

/// The scanner to test against; the test fails when it is missing.
fn scanner() -> PathBuf {
    let exe = std::env::var_os("PACKGUARD_EXE")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../build/packguard.exe")
        });
    assert!(
        exe.is_file(),
        "packguard.exe is missing at {}",
        exe.display()
    );
    exe
}

/// The flags and positional names in a piece of the usage lines.
fn flags(usage: &str) -> BTreeSet<String> {
    usage
        .split([' ', '[', ']', '|', '\n', '\r'])
        .filter_map(|word| {
            let word = word.trim_end_matches('.');
            if let Some(name) = word.strip_prefix('<') {
                return Some(name.trim_end_matches('>').to_string());
            }
            word.starts_with('-').then(|| word.to_string())
        })
        .collect()
}

/// The table's flags for one command.
fn table(command: Command) -> BTreeSet<String> {
    OPTIONS
        .iter()
        .filter(|o| o.command == command)
        .map(|o| o.flag.to_string())
        .collect()
}

#[test]
fn every_flag_of_the_usage_text_is_in_the_table_and_the_reverse() {
    let output = std::process::Command::new(scanner())
        .arg("-h")
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&output.stderr);
    let usage = text.split("  Scores every").next().unwrap();
    let (scan, rest) = usage.split_once("packguard calibrate").unwrap();
    let (calibrate, rest) = rest.split_once("packguard light").unwrap();
    let (light, rest) = rest.split_once("packguard scan --mode light").unwrap();
    let (light_scan, rest) = rest.split_once("packguard rules").unwrap();
    let (rules, clean) = rest.split_once("packguard clean").unwrap();
    let scan = scan.split_once("[scan]").unwrap().1;
    let mut of_scan = flags(scan);
    of_scan.extend(flags(&format!("--mode{light_scan}")));
    of_scan.remove("light");
    assert_eq!(of_scan, table(Command::Scan));
    assert_eq!(flags(calibrate), table(Command::Calibrate));
    let mut of_light = flags(light);
    of_light.retain(|name| name != "malware_dir" && name != "part.model");
    assert_eq!(of_light, table(Command::Light));
    assert_eq!(flags(clean), table(Command::Clean));
    for flag in ["--model", "--check", "--set", "--json", "-o"] {
        assert!(
            flags(rules).contains(flag),
            "the Rules page needs rules {flag}"
        );
    }
}

#[test]
fn light_mode_takes_only_its_files_level_and_threads() {
    let mut options = ScanOptions::default();
    options.set("-t", Value::Number(Some(0.6)));
    assert!(options.unavailable("--model", true).is_some());
    assert!(options.unavailable("--false-alarms", true).is_some());
    options.set("--mode", Value::Segment(2));
    assert_eq!(options.mode, Mode::Light);
    assert_eq!(line(&options), "--mode light --false-alarms 2");
    options.malware_model = Some("bad.model".into());
    options.harmless_model = Some("good.model".into());
    options.set("-j", Value::Number(Some(2.0)));
    assert_eq!(options.value("--false-alarms"), Some(Value::Segment(3)));
    options.set("--false-alarms", Value::Segment(0));
    assert_eq!(
        line(&options),
        "--mode light -j 2 --model bad.model --model good.model --false-alarms 0.1"
    );
    for option in OPTIONS.iter().filter(|o| o.command == Command::Scan) {
        let used = matches!(option.flag, "--mode" | "--model" | "--false-alarms" | "-j");
        if option.handled.is_none() {
            assert_eq!(options.unavailable(option.flag, true).is_none(), used);
        }
    }
    options.set("--mode", Value::Segment(0));
    assert_eq!(options.malware_model, Some(PathBuf::from("bad.model")));
    assert_eq!(options.false_alarms, 0.1);
    assert_eq!(line(&options), "--mode known -j 2");

    let old: ScanOptions = serde_json::from_str(r#"{"mode":"light","model":"one.model"}"#).unwrap();
    assert_eq!(old.mode, Mode::Light);
    assert!(old.malware_model.is_none() && old.harmless_model.is_none());
    assert_eq!(old.false_alarms, 2.0);
}

#[test]
fn light_files_that_were_not_chosen_come_with_the_scanner() {
    let folder = std::env::temp_dir().join(format!("packguard-shipped-{}", std::process::id()));
    std::fs::create_dir_all(&folder).unwrap();
    let scanner = folder.join("packguard.exe");
    let mut options = ScanOptions::for_mode(Mode::Light);
    assert_eq!(options.light_files(None), [None, None]);
    assert_eq!(options.light_files(Some(&scanner)), [None, None]);
    let [malware, harmless] = ["light-malware.model", "light-harmless.model"].map(|name| {
        let file = folder.join(name);
        std::fs::write(&file, "").unwrap();
        Some(file)
    });
    assert_eq!(
        options.light_files(Some(&scanner)),
        [malware, harmless.clone()]
    );
    options.malware_model = Some("mine.model".into());
    let mixed = [Some("mine.model".into()), harmless];
    assert_eq!(options.light_files(Some(&scanner)), mixed);
    std::fs::remove_dir_all(&folder).unwrap();
}

#[test]
fn a_model_is_built_from_what_was_chosen() {
    let text = |args: Vec<OsString>| {
        args.iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join(" ")
    };
    let mut options = LightOptions::default();
    let both = Training::Both;
    let limits = Training::Limits {
        malware: "bad.model".into(),
        harmless: "good.model".into(),
    };
    assert_eq!(text(options.to_args(&both)), "--fixed-names 1");
    options.view = LightView::Raw;
    options.clean = CleanMode::Both;
    options.false_alarms = 1.5;
    options.order = Some(5);
    options.window = Some(512);
    options.least_count = 2;
    options.max_runs = 5000;
    options.threads = Some(3);
    assert_eq!(
        text(options.to_args(&both)),
        "--view raw --clean both --false-alarms 1.5 --order 5 --window 512 --least-count 2 --max-runs 5000 -j 3"
    );
    assert_eq!(text(options.to_args(&limits)), "--false-alarms 1.5 -j 3");
    assert!(options.conflict("--order").is_none());
    options.view = LightView::Ast;
    assert!(options.conflict("--order").is_some());

    let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("light_args");
    let (zips, folder) = (root.join("zips"), root.join("folder"));
    std::fs::create_dir_all(&zips).unwrap();
    std::fs::create_dir_all(&folder).unwrap();
    std::fs::write(zips.join("a.zip"), "").unwrap();
    let mut packages = Resolved {
        malware: vec![folder.clone()],
        benign: vec![zips.clone()],
        password: Some("secret".into()),
    };
    let base = LightOptions::default();
    let out = root.join("my.model");
    let run = |training: &Training, packages: &Resolved| {
        light_args(&base, training, packages, &out).map(text)
    };
    let (zips_text, folder_text) = (zips.display(), folder.display());
    let out_text = out.display();
    assert_eq!(
        run(&both, &packages).unwrap(),
        format!(
            "light --fixed-names 1 -o {out_text} --zip-password secret --benign-zip {zips_text} -- {folder_text}"
        )
    );
    assert_eq!(
        run(&Training::Malware, &packages).unwrap(),
        format!("light --fixed-names 1 --side malware -o {out_text} -- {folder_text}")
    );
    assert_eq!(
        run(&Training::Harmless, &packages).unwrap(),
        format!(
            "light --fixed-names 1 --side harmless -o {out_text} --zip-password secret --benign-zip {zips_text}"
        )
    );
    assert_eq!(
        run(&limits, &packages).unwrap(),
        format!(
            "light --limits --model bad.model --model good.model --zip-password secret --benign-zip {zips_text} -- \
             {folder_text}"
        )
    );
    assert_eq!(
        both.written(&out),
        [
            root.join("my-malware.model"),
            root.join("my-harmless.model")
        ]
    );
    assert_eq!(Training::Harmless.written(&out), std::slice::from_ref(&out));
    assert_eq!(limits.written(&out), [PathBuf::from("bad.model")]);

    std::mem::swap(&mut packages.malware, &mut packages.benign);
    packages.password = None;
    let args = run(&both, &packages).unwrap();
    assert!(args.ends_with(&format!("--ref-zip {zips_text} -B {folder_text}")));
    assert!(
        run(&Training::Harmless, &packages)
            .unwrap()
            .ends_with(&format!("-- {folder_text}"))
    );
    packages.benign = vec![folder.clone(), folder];
    assert!(run(&both, &packages).is_err());
    assert!(run(&Training::Malware, &packages).is_ok());
    packages.benign = Vec::new();
    assert!(run(&both, &packages).is_err());
    assert!(run(&limits, &packages).is_err());
    packages.benign = vec![root.join("gone")];
    assert!(run(&Training::Harmless, &packages).is_err());
}

#[test]
fn every_option_the_user_sets_can_be_read_and_written() {
    for option in OPTIONS {
        let settable = option.command == Command::Scan
            && (option.handled.is_none() || option.flag == "-B")
            && option.flag != "--model";
        if settable {
            let value = ScanOptions::default().value(option.flag);
            assert!(value.is_some(), "{} has no value", option.flag);
            let mut options = ScanOptions::default();
            let empty = option.kind == Kind::Path;
            assert!(
                options.set(option.flag, value.unwrap()) || empty,
                "{}",
                option.flag
            );
        }
    }
}

/// The arguments as one line of text, without those that only restate a switch that known mode turns on.
fn line(options: &ScanOptions) -> String {
    let mut line = options
        .to_args()
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join(" ");
    let grammar = options.grammar && options.count_model;
    for (flag, default, on) in [
        ("--grammar", GRAMMAR_ON_IN_KNOWN_MODE, grammar),
        ("--trace", TRACE_ON_IN_KNOWN_MODE, options.trace),
        (
            "--script-model",
            SCRIPT_MODEL_ON_IN_KNOWN_MODE,
            options.script_model,
        ),
        (
            "--fixed-names",
            FIXED_NAMES_ON_IN_KNOWN_MODE,
            options.fixed_names,
        ),
        (
            "--word-points",
            WORD_POINTS_ON_IN_KNOWN_MODE,
            options.word_points,
        ),
    ] {
        if options.mode == Mode::Known && default {
            let stated = format!(" {flag} 1");
            assert_eq!(line.contains(&stated), on, "{line}");
            line = line.replace(&stated, "");
        }
    }
    line
}

#[test]
fn install_tracing_the_command_model_fixed_names_and_word_points_are_switched_on_their_own() {
    for mode in [Mode::Known, Mode::New] {
        for (flag, default) in [
            ("--trace", TRACE_ON_IN_KNOWN_MODE),
            ("--script-model", SCRIPT_MODEL_ON_IN_KNOWN_MODE),
            ("--fixed-names", FIXED_NAMES_ON_IN_KNOWN_MODE),
            ("--word-points", WORD_POINTS_ON_IN_KNOWN_MODE),
        ] {
            let base = ScanOptions::for_mode(mode);
            let default = default && mode == Mode::Known;
            assert_eq!(base.value(flag), Some(Value::Switch(default)));
            for on in [false, true] {
                let mut options = base.clone();
                assert!(options.set(flag, Value::Switch(on)));
                assert_eq!(options.value(flag), Some(Value::Switch(on)));
                let args = options.to_args();
                let at = args.iter().position(|a| a == flag);
                let stated = at.map(|at| args[at + 1] == "1");
                assert_eq!(stated.unwrap_or(default), on, "{mode:?} {flag} {on}");
                assert!(options.unavailable(flag, false).is_none());
            }
        }
    }
}

#[test]
fn only_changed_values_become_arguments() {
    let mut options = ScanOptions::default();
    assert_eq!(line(&options), "--mode known");
    assert!(options.set("--mode", Value::Segment(1)));
    assert_eq!(line(&options), "--mode new");
    assert_eq!(options, ScanOptions::for_mode(Mode::New));
    assert_eq!(options.value("--script-rule"), Some(Value::Switch(true)));
    assert!(options.unavailable("--script-rule", true).is_some());
    assert!(options.unavailable("-a", true).is_some());
    options.set("-a", Value::Number(Some(0.4)));
    assert_eq!(line(&options), "--mode new");
    options.set("-n", Value::Switch(true));
    assert!(options.unavailable("-a", true).is_none());
    assert_eq!(line(&options), "--mode new -n 1 -a 0.4");
    options.set("--mode", Value::Segment(0));
    options.set("-t", Value::Number(Some(0.6)));
    options.set("-x", Value::Switch(false));
    options.set("--script-rule", Value::Switch(false));
    options.set("--clean", Value::Segment(2));
    options.set("-j", Value::Number(Some(3.0)));
    assert_eq!(
        line(&options),
        "--mode known -j 3 -x 0 -t 0.6 --clean both --script-rule 0"
    );
    assert_eq!(options.value("--count-model"), Some(Value::Switch(true)));
    options.set("--count-model", Value::Switch(false));
    assert!(line(&options).ends_with(" --script-rule 0 --count-model 0"));
    let mut new = ScanOptions::for_mode(Mode::New);
    new.set("--count-model", Value::Switch(true));
    assert_eq!(line(&new), "--mode new --count-model 1");
    new.set("--grammar", Value::Switch(true));
    assert_eq!(line(&new), "--mode new --count-model 1 --grammar 1");
    assert!(options.unavailable("-B", false).is_some());
    assert!(options.unavailable("-g", true).is_none());
    options.set("-B", Value::Switch(false));
    assert!(options.unavailable("-g", true).is_some());
    assert!(!options.set("-t", Value::Number(None)));
    assert!(!options.set("--jobs", Value::Switch(true)));
}

/// The count model and code shapes arguments of `options`, as the scanner would read them over the mode's defaults:
/// whether each is on, and whether the arguments are a pair the scanner accepts.
fn as_the_scanner_reads(options: &ScanOptions) -> (bool, bool) {
    let base = ScanOptions::for_mode(options.mode);
    let args = line(options);
    let words: Vec<&str> = args.split(' ').collect();
    let after = |flag: &str| {
        let at = words.iter().position(|word| *word == flag)?;
        Some(words[at + 1] == "1")
    };
    let model = after("--count-model").unwrap_or(base.count_model);
    let grammar = after("--grammar");
    assert!(model || grammar != Some(true), "{args}");
    (model, model && grammar.unwrap_or(base.grammar))
}

#[test]
fn every_mode_count_model_and_code_shapes_make_a_valid_command() {
    assert!(!ScanOptions::for_mode(Mode::New).grammar);
    assert_eq!(
        ScanOptions::for_mode(Mode::Known).grammar,
        GRAMMAR_ON_IN_KNOWN_MODE
    );
    for mode in [Mode::Known, Mode::New] {
        for model in [false, true] {
            for grammar in [false, true] {
                let mut options = ScanOptions::for_mode(mode);
                options.count_model = model;
                options.grammar = grammar;
                assert_eq!(
                    as_the_scanner_reads(&options),
                    (model, model && grammar),
                    "{mode:?} {model} {grammar}"
                );
                for (flag, on) in [("--count-model", false), ("--count-model", true)]
                    .into_iter()
                    .chain([("--grammar", false), ("--grammar", true)])
                {
                    let mut pressed = options.clone();
                    assert!(pressed.set(flag, Value::Switch(on)));
                    assert_eq!(pressed.value(flag), Some(Value::Switch(on)));
                    assert!(pressed.count_model || !pressed.grammar);
                    assert_eq!(
                        as_the_scanner_reads(&pressed),
                        (pressed.count_model, pressed.grammar)
                    );
                }
            }
        }
    }
}

#[test]
fn code_shapes_and_the_count_model_move_together() {
    let mut options = ScanOptions::default();
    options.set("--count-model", Value::Switch(false));
    assert_eq!(options.value("--grammar"), Some(Value::Switch(false)));
    assert_eq!(line(&options), "--mode known --count-model 0");
    options.set("--grammar", Value::Switch(true));
    assert_eq!(options.value("--count-model"), Some(Value::Switch(true)));
    options.set("--mode", Value::Segment(1));
    assert!(!options.count_model && !options.grammar);
    options.set("--mode", Value::Segment(0));
    assert_eq!(options.grammar, GRAMMAR_ON_IN_KNOWN_MODE);
}

#[test]
fn calibrate_states_fixed_names_as_its_switch_says() {
    assert_eq!(
        CalibrateOptions::default().fixed_names,
        FIXED_NAMES_ON_IN_KNOWN_MODE
    );
    for on in [false, true] {
        let options = CalibrateOptions {
            fixed_names: on,
            ..Default::default()
        };
        let args = options.to_args();
        let at = args.iter().position(|a| a == "--fixed-names");
        let stated = at.map(|at| args[at + 1] == "1");
        assert_eq!(stated.unwrap_or(FIXED_NAMES_ON_IN_KNOWN_MODE), on);
    }
}

#[test]
fn the_benign_check_follows_the_mode() {
    let mut options = ScanOptions::default();
    assert!(options.benign_check);
    assert!(!ScanOptions::for_mode(Mode::New).benign_check);
    options.set_mode(Mode::New);
    assert_eq!(options.value("-B"), Some(Value::Switch(false)));
    options.set_mode(Mode::Known);
    assert!(options.benign_check);
}

#[test]
fn a_cleared_normalised_threshold_is_stated() {
    let mut options = ScanOptions::default();
    assert!(options.set("-u", Value::Number(None)));
    assert_eq!(line(&options), "--mode known -u 0.7");
    options.set("-t", Value::Number(Some(0.65)));
    assert_eq!(line(&options), "--mode known -t 0.65");
    options.set("--mode", Value::Segment(1));
    options.set("-n", Value::Switch(true));
    assert_eq!(line(&options), "--mode new -n 1");
}

/// Scans one harmless package against harmless references with these options
/// and returns the report without its scan time.
fn report(args: &[OsString], root: &str) -> String {
    let root = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(root);
    let refs = root.join("refs").join("ref@1.0.0");
    let package = root.join("pkg");
    let code = "const os = require('os');\nfunction cpus() { return os.cpus().length; }\n";
    for dir in [&refs, &package] {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("index.js"), code.repeat(8)).unwrap();
    }
    let output = std::process::Command::new(scanner())
        .args(args)
        .arg("-B")
        .arg(root.join("refs"))
        .arg(root.join("refs"))
        .arg(package)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let mut value: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    value.as_object_mut().unwrap().remove("seconds");
    value.to_string()
}

#[test]
fn stated_defaults_equal_the_scanners_own() {
    for mode in [Mode::Known, Mode::New] {
        let o = ScanOptions::for_mode(mode);
        let mut stated = o.to_args();
        let number = |v: f64| v.to_string();
        let switch = |v: bool| String::from(if v { "1" } else { "0" });
        let mut add = |flag: &str, value: String| {
            stated.push(flag.into());
            stated.push(value.into());
        };
        add("-p", o.candidates.to_string());
        add("-m", o.min_js_bytes.to_string());
        add("-M", o.min_norm_bytes.to_string());
        add("-b", switch(o.drop_boilerplate));
        add("-c", o.chunking.to_string());
        add("-n", switch(o.normalised));
        add("-e", o.decode.to_string());
        add("-x", switch(o.collapse));
        add("-t", number(o.threshold));
        add("-s", number(o.script_threshold));
        add("-u", number(o.norm_threshold.unwrap_or(o.threshold)));
        add("-g", number(o.margin));
        add("-G", number(o.norm_margin));
        add("--script-rule", switch(o.script_rule));
        add("--count-model", switch(o.count_model));
        add("--grammar", switch(o.grammar));
        add("--trace", switch(o.trace));
        add("--script-model", switch(o.script_model));
        add("--fixed-names", switch(o.fixed_names));
        add("--word-points", switch(o.word_points));
        assert_eq!(
            report(&o.to_args(), "defaults"),
            report(&stated, "defaults"),
            "{mode:?}"
        );
    }
}
