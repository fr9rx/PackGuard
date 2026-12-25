use packguard_core::options::{Command, Kind, Mode, OPTIONS, ScanOptions, Value};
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
    let (calibrate, clean) = rest.split_once("packguard clean").unwrap();
    let scan = scan.split_once("[scan]").unwrap().1;
    assert_eq!(flags(scan), table(Command::Scan));
    assert_eq!(flags(calibrate), table(Command::Calibrate));
    assert_eq!(flags(clean), table(Command::Clean));
}

#[test]
fn every_option_the_user_sets_can_be_read_and_written() {
    for option in OPTIONS {
        let settable =
            option.command == Command::Scan && (option.handled.is_none() || option.flag == "-B");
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

/// The arguments as one line of text.
fn line(options: &ScanOptions) -> String {
    options
        .to_args()
        .iter()
        .map(|a| a.to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join(" ")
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
    assert!(options.unavailable("-B", false).is_some());
    assert!(options.unavailable("-g", true).is_none());
    options.set("-B", Value::Switch(false));
    assert!(options.unavailable("-g", true).is_some());
    assert!(!options.set("-t", Value::Number(None)));
    assert!(!options.set("--jobs", Value::Switch(true)));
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
        assert_eq!(
            report(&o.to_args(), "defaults"),
            report(&stated, "defaults"),
            "{mode:?}"
        );
    }
}
