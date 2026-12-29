use packguard_core::rule_jobs::{self, RuleEvent, RuleJob, Tried};
use packguard_core::rules::{Place, Reading, Rule, RuleBook, RuleText, TextKind};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;
use std::sync::mpsc;
use std::time::Duration;

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..")
}

/// The scanner to test against; the test fails when it is missing.
fn scanner() -> PathBuf {
    let exe = std::env::var_os("PACKGUARD_EXE")
        .map(PathBuf::from)
        .unwrap_or_else(|| repo().join("build/packguard.exe"));
    assert!(
        exe.is_file(),
        "packguard.exe is missing at {}",
        exe.display()
    );
    exe
}

/// An empty folder for one test.
fn scratch(name: &str) -> PathBuf {
    let dir = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    dir
}

/// One of the small model files of the scanner's tests.
fn model(side: &str) -> PathBuf {
    repo().join(format!("tests/build_light_test/made/few-{side}.model"))
}

fn check(source: &str) -> Reading {
    rule_jobs::check(&scanner(), source, &AtomicBool::new(false)).unwrap()
}

/// Runs a job to its end and returns its events.
fn run(exe: &Path, job: RuleJob) -> Vec<RuleEvent> {
    let (sender, events) = mpsc::channel();
    let _task = rule_jobs::start(exe, job, sender);
    let mut all = Vec::new();
    while let Ok(event) = events.recv_timeout(Duration::from_secs(60)) {
        all.push(event);
    }
    all
}

/// Every part of the language once, with comments in all places.
fn every_part() -> String {
    fs::read_to_string(repo().join("tests/rules_parse_test/good.txt"))
        .unwrap()
        .replace("\r\n", "\n")
}

#[test]
fn a_rule_that_is_written_anew_means_the_same() {
    let source = every_part();
    let mut book = RuleBook::new(check(&source)).unwrap();
    assert_eq!(book.source(), source);
    for index in 0..book.entries().len() {
        let old = book.entries()[index].rule.clone();
        let mut rule = old.clone();
        rule.about = "Something else".into();
        book.change(index, rule.clone());
        let reading = check(book.source());
        assert_eq!(reading.problem, None, "{}", book.source());
        assert!(book.mistake(&reading).is_none());
        let again = RuleBook::new(reading).unwrap();
        assert_eq!(again.entries()[index].rule, rule);
        for other in (0..book.entries().len()).filter(|other| *other != index) {
            assert_eq!(
                again.entries()[other].written(),
                book.entries()[other].written()
            );
        }
        book.change(index, old);
        assert_eq!(book.source(), source);
    }
}

#[test]
fn whatever_is_typed_into_a_text_is_what_the_scanner_looks_for() {
    let mut book = RuleBook::new(check("")).unwrap();
    let text = |name: &str, value: &str, kind| RuleText {
        name: name.into(),
        value: value.into(),
        kind,
        ..Default::default()
    };
    let index = book.add("tests");
    let mut rule = Rule {
        name: "typed".into(),
        group: "tests \\ \"more\"".into(),
        about: "Ends with a backslash \\".into(),
        points: 0,
        off: false,
        texts: vec![
            text(
                "a",
                "C:\\new\\x41 \"quoted\" // no comment",
                TextKind::Plain,
            ),
            text("b", "line\\nand \"quote\"", TextKind::Codes),
            text("c", "https?://[a-z/\"]+\\.invalid/x", TextKind::Pattern),
            RuleText {
                nocase: true,
                place: Place::Manifest,
                ..text("d", "ends with \\", TextKind::Plain)
            },
        ],
        condition: "any of them\nand env.all // why\nor hook".into(),
    };
    rule.texts.extend(Place::ALL.map(|place| RuleText {
        nocase: true,
        place,
        ..text(&format!("in_{place:?}"), "x.y+", TextKind::Pattern)
    }));
    book.change(index, rule.clone());
    let reading = check(book.source());
    assert_eq!(reading.problem, None, "{}", book.source());
    let mut read = RuleBook::new(reading).unwrap().entries()[0].rule.clone();
    assert_eq!(read.texts[1].value, "line\\nand \\\"quote\\\"");
    assert_eq!(read.texts[2].value, "https?:\\/\\/[a-z/\"]+\\.invalid\\/x");
    read.texts[1].value = rule.texts[1].value.clone();
    read.texts[2].value = rule.texts[2].value.clone();
    assert_eq!(read, rule);
}

#[test]
fn mistakes_are_found_in_their_rule() {
    let mut book = RuleBook::new(check(&every_part())).unwrap();
    let good = book.entries()[1].rule.clone();
    let mut wrong = |name: &str, condition: &str| {
        let rule = Rule {
            name: name.into(),
            condition: condition.into(),
            ..good.clone()
        };
        book.change(1, rule);
        let reading = check(book.source());
        let (index, problem) = book.mistake(&reading).unwrap();
        assert_eq!(index, 1, "{problem:?} in {}", book.source());
        (problem.line - book.line_of(1), problem.what)
    };
    assert_eq!(
        wrong("own", "fly.away"),
        (5, "there is no action of this name".into())
    );
    assert!(wrong("own", "").1.contains("missing"));
    assert!(wrong("everything", "hook").1.contains("already"));
    assert_eq!(wrong("", "hook").0, 0);
    assert_eq!(wrong("own", "env.all /* so").0, 5);
    assert_eq!(wrong("own", "(env.all").0, 6);
    assert_eq!(wrong("own", "env.all }\nrule more { condition: hook").0, 0);
    assert_eq!(wrong("own", "env.all } // the rest").0, 6);
}

#[test]
fn rules_go_into_a_malware_file_and_come_out_again() {
    let dir = scratch("rules_saved");
    let (exe, own) = (scanner(), dir.join("mine-é.model"));
    fs::copy(model("malware"), &own).unwrap();
    let never = AtomicBool::new(false);
    let empty = rule_jobs::open(&exe, &own, &never).unwrap();
    assert!(empty.source.is_empty() && empty.actions.len() == 64);
    let mut book = RuleBook::new(empty).unwrap();
    book.add("tests");
    let reading = rule_jobs::save(&exe, book.source(), &own, &own).unwrap();
    assert_eq!(reading.source, book.source());
    book.saved_as(reading);
    assert!(!book.is_changed() && book.changes() == 0);

    let before = fs::read(&own).unwrap();
    assert!(rule_jobs::save(&exe, "rule a { condition: no }", &own, &own).is_err());
    assert_eq!(fs::read(&own).unwrap(), before);
    let source = every_part();
    let other = dir.join("other.model");
    rule_jobs::save(&exe, &source, &own, &other).unwrap();
    assert_eq!(fs::read(&own).unwrap(), before);
    assert_eq!(
        rule_jobs::open(&exe, &other, &never).unwrap().source,
        source
    );
    rule_jobs::save(&exe, "", &other, &other).unwrap();
    assert_eq!(
        fs::read(&other).unwrap(),
        fs::read(model("malware")).unwrap()
    );
}

#[test]
fn wrong_files_and_a_missing_scanner_give_a_message() {
    let dir = scratch("rules_wrong");
    let (exe, never) = (scanner(), AtomicBool::new(false));
    let bytes = fs::read(model("malware")).unwrap();
    fs::write(dir.join("cut.model"), &bytes[..bytes.len() / 2]).unwrap();
    fs::write(dir.join("text.model"), "no model").unwrap();
    fs::write(dir.join("empty.model"), "").unwrap();
    for name in ["cut.model", "text.model", "empty.model", "gone.model"] {
        let message = rule_jobs::open(&exe, &dir.join(name), &never).unwrap_err();
        assert!(message.contains(name), "{message}");
    }
    let message = rule_jobs::open(&exe, &model("harmless"), &never).unwrap_err();
    assert!(message.contains("harmless file"), "{message}");
    assert!(rule_jobs::save(&exe, "", &model("harmless"), &dir.join("x.model")).is_err());
    assert!(!dir.join("x.model").exists());

    let gone = dir.join("no-packguard.exe");
    let message = rule_jobs::open(&gone, &model("malware"), &never).unwrap_err();
    assert!(message.contains("could not start"), "{message}");
    let other = std::env::var_os("SystemRoot").map(PathBuf::from).unwrap();
    let other = other.join("System32/where.exe");
    let message = rule_jobs::open(&other, &model("malware"), &never).unwrap_err();
    assert!(message.contains("stopped with code"), "{message}");
}

#[test]
fn text_files_are_read_and_written() {
    let dir = scratch("rules_text");
    let exe = scanner();
    let file = dir.join("rules.txt");
    let source = every_part().replace('\n', "\r\n");
    let job = RuleJob::Export {
        source: source.clone(),
        file: file.clone(),
    };
    assert!(matches!(
        run(&exe, job).as_slice(),
        [RuleEvent::Exported(_, Ok(()))]
    ));
    let import = |bytes: &[u8]| {
        fs::write(&file, bytes).unwrap();
        match run(&exe, RuleJob::Import(file.clone())).pop() {
            Some(RuleEvent::Imported(_, answer)) => answer,
            other => panic!("{other:?}"),
        }
    };
    let bytes = fs::read(&file).unwrap();
    assert_eq!(import(&bytes).unwrap().source, source);
    let marked = [b"\xef\xbb\xbf", source.as_bytes()].concat();
    assert_eq!(import(&marked).unwrap().source, source);
    assert!(import(b"// \xff").unwrap_err().contains("UTF-8"));
    let problem = import(b"rule a {\n condition: x }").unwrap().problem;
    assert_eq!(problem.unwrap().line, 2);
}

/// Returns what trying the rules in `source` gives, package by package in order of name, and how it ended.
fn tried(source: &str, paths: Vec<PathBuf>) -> (Vec<Tried>, Result<(), String>) {
    let job = RuleJob::Try {
        source: source.into(),
        paths,
    };
    let mut events = run(&scanner(), job);
    let Some(RuleEvent::TryEnded(end)) = events.pop() else {
        panic!("it did not end");
    };
    let mut all = Vec::new();
    let mut count = 0;
    for event in events {
        match event {
            RuleEvent::Trying(packages) => count = packages,
            RuleEvent::Tried(one) => all.push(one),
            other => panic!("{other:?}"),
        }
    }
    assert_eq!(all.len(), count);
    all.sort_by(|a, b| a.name.cmp(&b.name));
    (all, end)
}

#[test]
fn rules_are_tried_on_a_folder_of_packages() {
    let dir = scratch("rules_tried");
    let write = |file: &str, text: &str| {
        let file = dir.join(file);
        fs::create_dir_all(file.parent().unwrap()).unwrap();
        fs::write(file, text).unwrap();
    };
    write(
        "a@1.0.0/index.js",
        "exports.all = () => JSON.stringify(process.env);\n",
    );
    write("a@1.0.0/package.json", r#"{"name":"a","version":"1.0.0"}"#);
    for number in 0..70 {
        write(
            &format!("b{number:02}/index.js"),
            "say('example.invalid');\n",
        );
    }
    fs::write(dir.join("c.tgz"), "no package").unwrap();
    let source = "rule all { condition: env.all }\n\
                  rule says { meta: points = 4 strings: $a = \"example.invalid\" condition: $a }\n\
                  off rule never { condition: not hook }\n";
    let (all, end) = tried(source, vec![dir.clone()]);
    assert_eq!((all.len(), end), (72, Ok(())));
    assert_eq!(
        (all[0].name.as_str(), all[0].version.as_str()),
        ("a", "1.0.0")
    );
    let first = all[0].outcome.as_ref().unwrap();
    assert!(first.flagged && first.matched == ["all"]);
    assert!(first.actions.contains(&"env.all".to_owned()));
    for one in &all[1..71] {
        let findings = one.outcome.as_ref().unwrap();
        assert!(!findings.flagged && findings.points == 4 && findings.matched == ["says"]);
    }
    assert!(all[71].outcome.is_err());

    let (one, end) = tried(source, vec![dir.join("a@1.0.0")]);
    assert_eq!((one.len(), end), (1, Ok(())));
    fs::create_dir_all(dir.join("nothing/here")).unwrap();
    let (none, end) = tried(source, vec![dir.join("nothing/here")]);
    assert!(none.is_empty() && end.unwrap_err().contains("no package"));
    let (_, end) = tried("rule a { condition: no }", vec![dir.join("b00")]);
    assert!(end.unwrap_err().contains("no action"));
}
