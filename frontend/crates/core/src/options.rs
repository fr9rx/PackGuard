use crate::paths::shipped_light_files;
use crate::tools::Training;
use serde::{Deserialize, Serialize};
use std::ffi::OsString;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    #[default]
    Known,
    New,
    Light,
}

const MODES: [Mode; 3] = [Mode::Known, Mode::New, Mode::Light];

const LIGHT_DECIDES: &str = "Not used in light mode: the model files decide.";

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum CleanMode {
    #[default]
    Off,
    Only,
    Both,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Command {
    Scan,
    Calibrate,
    Light,
    Clean,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Kind {
    Switch,
    Segments(&'static [&'static str]),
    Number {
        min: f64,
        max: f64,
        whole: bool,
        optional: bool,
    },
    Path,
    Text,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Switch(bool),
    Segment(usize),
    Number(Option<f64>),
    Path(Option<PathBuf>),
}

/// One command-line option as a page of the app shows it; `handled` says where the app sets it instead of a field.
#[derive(Clone, Copy, Debug)]
pub struct OptionInfo {
    pub command: Command,
    pub flag: &'static str,
    pub name: &'static str,
    pub help: &'static str,
    pub kind: Kind,
    pub handled: Option<&'static str>,
}

/// Makes one table row that the user sets.
const fn row(
    command: Command,
    flag: &'static str,
    name: &'static str,
    help: &'static str,
    kind: Kind,
) -> OptionInfo {
    OptionInfo {
        command,
        flag,
        name,
        help,
        kind,
        handled: None,
    }
}

/// Makes one table row that the app fills in itself, as `by` says.
const fn app(
    command: Command,
    flag: &'static str,
    name: &'static str,
    help: &'static str,
    kind: Kind,
    by: &'static str,
) -> OptionInfo {
    OptionInfo {
        command,
        flag,
        name,
        help,
        kind,
        handled: Some(by),
    }
}

/// Makes the kind of a whole number that always has a value.
const fn whole(min: f64, max: f64) -> Kind {
    Kind::Number {
        min,
        max,
        whole: true,
        optional: false,
    }
}

/// Makes the kind of a whole number that may be left empty.
const fn maybe_whole(min: f64, max: f64) -> Kind {
    Kind::Number {
        min,
        max,
        whole: true,
        optional: true,
    }
}

const DISTANCE: Kind = Kind::Number {
    min: 0.0,
    max: 2.0,
    whole: false,
    optional: false,
};
const MAYBE_DISTANCE: Kind = Kind::Number {
    min: 0.0,
    max: 2.0,
    whole: false,
    optional: true,
};
const POINTS: Kind = Kind::Number {
    min: 0.0,
    max: 100.0,
    whole: false,
    optional: false,
};
const CLEAN: Kind = Kind::Segments(&["Off", "Only", "Both"]);
const BY_REFERENCES: &str = "the reference choice";
const BY_PACKAGES: &str = "the packages chosen on the scan page";
const BY_SOURCES: &str = "the packages chosen on the model page";

pub static OPTIONS: &[OptionInfo] = &[
    row(
        Command::Scan,
        "--mode",
        "Mode",
        "Known looks for copies of known malware; new also judges what the code does; light judges with two model files \
         alone, without any references.",
        Kind::Segments(&["Known", "New", "Light"]),
    ),
    row(
        Command::Scan,
        "--model",
        "Model files",
        "The two files that a scan in light mode judges with: one of malware and one of harmless code.",
        Kind::Path,
    ),
    row(
        Command::Scan,
        "--false-alarms",
        "False alarms (%)",
        "Light mode: the percent of harmless packages that may be flagged. Lower means fewer false alarms and less \
         malware caught; 2 is the usual one.",
        Kind::Segments(&["0.1", "0.5", "1", "2", "3", "5", "10"]),
    ),
    row(
        Command::Scan,
        "-n",
        "Normalised view",
        "Also compares code with names and layout made the same, so renaming does not hide it.",
        Kind::Switch,
    ),
    row(
        Command::Scan,
        "-a",
        "AST view",
        "Also compares the shape of the syntax tree; chunks this close are flagged.",
        MAYBE_DISTANCE,
    ),
    row(
        Command::Scan,
        "--script-rule",
        "Install-script rule",
        "Flags install scripts that use the network together with something risky.",
        Kind::Switch,
    ),
    row(
        Command::Scan,
        "--count-model",
        "JavaScript count model",
        "Flags JavaScript built more like malware than like harmless code, even without a known copy.",
        Kind::Switch,
    ),
    row(
        Command::Scan,
        "--grammar",
        "Count model code shapes",
        "The count model reads whole code shapes instead of single pieces and names the ones that weighed most. \
         Needs the count model.",
        Kind::Switch,
    ),
    row(
        Command::Scan,
        "--trace",
        "Install tracing",
        "Follows what install scripts start: files under any name, shell files and npm run scripts.",
        Kind::Switch,
    ),
    row(
        Command::Scan,
        "--script-model",
        "Install-command count model",
        "Flags install commands built more like those of malware. The install-script rule then only explains.",
        Kind::Switch,
    ),
    row(
        Command::Scan,
        "--fixed-names",
        "Readable fixed names",
        "Keeps names that Node or the browser fix, like execSync, readable when code is compared, because the author \
         cannot rename them.",
        Kind::Switch,
    ),
    row(
        Command::Scan,
        "--word-points",
        "Points for telling words",
        "Also flags JavaScript with enough telling words. A word scores more the more often malware uses it than \
         harmless code does.",
        Kind::Switch,
    ),
    row(
        Command::Scan,
        "-x",
        "Repeat collapsing",
        "Drops blocks repeated three or more times, which pad malware to look different.",
        Kind::Switch,
    ),
    row(
        Command::Scan,
        "-b",
        "Drop compiled stubs",
        "Leaves out reference chunks that only hold code every compiled module has.",
        Kind::Switch,
    ),
    app(
        Command::Scan,
        "-B",
        "Benign check",
        "Only counts a chunk that is closer to malware than to harmless code.",
        Kind::Switch,
        BY_REFERENCES,
    ),
    row(
        Command::Scan,
        "--clean",
        "Undo obfuscation",
        "Reads files as they are, only with an obfuscator's work taken off, or both ways.",
        CLEAN,
    ),
    row(
        Command::Scan,
        "-c",
        "Content chunking",
        "Cuts files by their content rather than by length: off, both views, or normalised only.",
        Kind::Segments(&["Off", "Both views", "Normalised"]),
    ),
    row(
        Command::Scan,
        "-e",
        "Decode payloads",
        "Decodes base64 and hex text: off, in place, or also as files of their own.",
        Kind::Segments(&["Off", "Inline", "Files"]),
    ),
    row(
        Command::Scan,
        "-t",
        "Threshold",
        "A chunk this close to known malware, or closer, is flagged.",
        DISTANCE,
    ),
    row(
        Command::Scan,
        "-s",
        "Install-script threshold",
        "The same limit for install scripts.",
        DISTANCE,
    ),
    row(
        Command::Scan,
        "-u",
        "Normalised threshold",
        "The same limit for the normalised view; empty uses the threshold.",
        MAYBE_DISTANCE,
    ),
    row(
        Command::Scan,
        "-g",
        "Benign margin",
        "How much closer to malware than to harmless code a chunk must be.",
        DISTANCE,
    ),
    row(
        Command::Scan,
        "-G",
        "Normalised benign margin",
        "The same margin for the normalised view.",
        DISTANCE,
    ),
    row(
        Command::Scan,
        "-m",
        "Shortest chunk",
        "JavaScript chunks shorter than this many bytes do not count.",
        whole(0.0, 16384.0),
    ),
    row(
        Command::Scan,
        "-M",
        "Shortest normalised chunk",
        "Normalised chunks shorter than this many bytes do not count.",
        whole(0.0, 16384.0),
    ),
    row(
        Command::Scan,
        "-p",
        "Candidates",
        "Compares each chunk with this many most similar references; 0 compares all.",
        whole(0.0, 1_000_000.0),
    ),
    row(
        Command::Scan,
        "-q",
        "Benign candidates",
        "The same for harmless references; empty uses the number above.",
        maybe_whole(0.0, 1_000_000.0),
    ),
    row(
        Command::Scan,
        "-j",
        "Threads",
        "How many processor threads to use; empty uses all.",
        maybe_whole(1.0, 1024.0),
    ),
    row(
        Command::Scan,
        "-k",
        "Listed groups",
        "Adds this many closest malware groups per chunk to the report.",
        whole(0.0, 256.0),
    ),
    row(
        Command::Scan,
        "-C",
        "Calibration file",
        "Judges chunks by the rule a calibration run chose.",
        Kind::Path,
    ),
    app(
        Command::Scan,
        "--ref-zip",
        "Malware references",
        "Zip files of known malware, read in memory.",
        Kind::Path,
        BY_REFERENCES,
    ),
    app(
        Command::Scan,
        "--benign-zip",
        "Benign references",
        "Zip files of harmless packages, read in memory.",
        Kind::Path,
        BY_REFERENCES,
    ),
    app(
        Command::Scan,
        "--zip-password",
        "Zip password",
        "The password of the reference zips.",
        Kind::Text,
        "the scanner's default",
    ),
    app(
        Command::Scan,
        "--jobs",
        "Keep loaded",
        "Loads the references once and then scans packages as they come.",
        Kind::Switch,
        "every scan the app starts",
    ),
    app(
        Command::Scan,
        "--all-code",
        "Code of every package",
        "Puts the code of every package into its light mode report, so that Stage 2 can read them all.",
        Kind::Switch,
        "light mode with Stage 2 on",
    ),
    app(
        Command::Scan,
        "-o",
        "Report file",
        "Writes one report to a file.",
        Kind::Path,
        "export of the results",
    ),
    app(
        Command::Scan,
        "-d",
        "Report folder",
        "Writes a report per package to a folder.",
        Kind::Path,
        "export of the results",
    ),
    app(
        Command::Scan,
        "reference_dir",
        "Reference folder",
        "Malware references as plain files.",
        Kind::Path,
        BY_REFERENCES,
    ),
    app(
        Command::Scan,
        "package_path",
        "Packages",
        "What to scan.",
        Kind::Path,
        BY_PACKAGES,
    ),
    app(
        Command::Calibrate,
        "-B",
        "Benign references",
        "Harmless packages to measure false alarms with.",
        Kind::Path,
        BY_REFERENCES,
    ),
    row(
        Command::Calibrate,
        "--sample",
        "Sample",
        "How many packages are drawn from each reference set.",
        whole(1.0, 4_294_967_295.0),
    ),
    row(
        Command::Calibrate,
        "--seed",
        "Seed",
        "The number that fixes which packages are drawn.",
        whole(0.0, 9_007_199_254_740_992.0),
    ),
    row(
        Command::Calibrate,
        "--recall-tolerance",
        "Recall tolerance",
        "How many points of caught malware a rule may lose.",
        POINTS,
    ),
    row(
        Command::Calibrate,
        "--ast",
        "Try the AST view",
        "Also chooses a threshold for the AST view, or leaves it off.",
        Kind::Switch,
    ),
    row(
        Command::Calibrate,
        "--alarm-tolerance",
        "False-alarm tolerance",
        "How many points of false alarms the AST view may add.",
        POINTS,
    ),
    row(
        Command::Calibrate,
        "-j",
        "Threads",
        "How many processor threads to use; empty uses all.",
        maybe_whole(1.0, 1024.0),
    ),
    row(
        Command::Calibrate,
        "--packages",
        "Verdict table",
        "Also writes every sampled package's verdicts as CSV.",
        Kind::Path,
    ),
    app(
        Command::Calibrate,
        "-o",
        "Result file",
        "Where the chosen calibration is written.",
        Kind::Path,
        "the save dialog of the calibrate page",
    ),
    row(
        Command::Calibrate,
        "--clean",
        "Undo obfuscation",
        "Off, only cleaned code, or both, as for a scan.",
        CLEAN,
    ),
    row(
        Command::Calibrate,
        "--fixed-names",
        "Readable fixed names",
        "Measures with the names that Node or the browser fix left readable. Set it as for the scan.",
        Kind::Switch,
    ),
    app(
        Command::Calibrate,
        "--ref-zip",
        "Malware references",
        "Zip files of known malware.",
        Kind::Path,
        BY_REFERENCES,
    ),
    app(
        Command::Calibrate,
        "--benign-zip",
        "Benign references",
        "Zip files of harmless packages.",
        Kind::Path,
        BY_REFERENCES,
    ),
    app(
        Command::Calibrate,
        "--zip-password",
        "Zip password",
        "The password of the reference zips.",
        Kind::Text,
        "the scanner's default",
    ),
    app(
        Command::Calibrate,
        "reference_dir",
        "Reference folder",
        "Malware references as plain files.",
        Kind::Path,
        BY_REFERENCES,
    ),
    row(
        Command::Light,
        "--view",
        "View",
        "What is counted of JavaScript: raw, its bytes; normalised, its tokens with names made the same; AST, its \
         syntax tree.",
        Kind::Segments(&["Raw", "Normalised", "AST"]),
    ),
    row(
        Command::Light,
        "--fixed-names",
        "Readable fixed names",
        "Keeps names that Node or the browser fix readable. A scan with the model does the same.",
        Kind::Switch,
    ),
    row(
        Command::Light,
        "--clean",
        "Undo obfuscation",
        "Off, only cleaned code, or both, as for a scan.",
        CLEAN,
    ),
    row(
        Command::Light,
        "--false-alarms",
        "Usual false alarms",
        "The level kept in the files as their usual one. A scan in the app uses the level chosen for the scan.",
        POINTS,
    ),
    row(
        Command::Light,
        "--order",
        "Order",
        "How many pieces before a piece are looked at; empty is 3, or 5 for raw. Above 3 needs raw.",
        maybe_whole(1.0, 6.0),
    ),
    row(
        Command::Light,
        "--window",
        "Window",
        "How many pieces are judged together; empty is 256, or 1024 for raw.",
        maybe_whole(1.0, 65_536.0),
    ),
    row(
        Command::Light,
        "--least-count",
        "Least count",
        "Leaves out what was seen fewer times, for a smaller file; 1 keeps everything.",
        whole(1.0, 4_294_967_295.0),
    ),
    row(
        Command::Light,
        "--max-runs",
        "Most runs",
        "How many different runs of pieces are kept in memory, about 100 bytes each; beyond that the rarest are \
         dropped.",
        whole(1_000.0, 1_000_000_000.0),
    ),
    row(
        Command::Light,
        "-j",
        "Threads",
        "How many processor threads to use; empty uses all.",
        maybe_whole(1.0, 1024.0),
    ),
    app(
        Command::Light,
        "-B",
        "Harmless packages",
        "Harmless packages to count.",
        Kind::Path,
        BY_SOURCES,
    ),
    app(
        Command::Light,
        "-o",
        "Where it writes",
        "The file or files that are written.",
        Kind::Path,
        "the save dialog of the model page",
    ),
    app(
        Command::Light,
        "--side",
        "One side",
        "Trains only the malware file or only the harmless file.",
        Kind::Text,
        "the buttons of the model page",
    ),
    app(
        Command::Light,
        "--limits",
        "Measure limits",
        "Measures from which score on a package is flagged.",
        Kind::Text,
        "the buttons of the model page",
    ),
    app(
        Command::Light,
        "--model",
        "Model files",
        "The two files whose limits are measured.",
        Kind::Path,
        "the files chosen on the model page",
    ),
    app(
        Command::Light,
        "--merge",
        "Merge parts",
        "Adds up files of one side that were counted in parts.",
        Kind::Text,
        "the command line only",
    ),
    app(
        Command::Light,
        "--ref-zip",
        "Malware references",
        "Zip files of known malware.",
        Kind::Path,
        BY_SOURCES,
    ),
    app(
        Command::Light,
        "--benign-zip",
        "Benign references",
        "Zip files of harmless packages.",
        Kind::Path,
        BY_SOURCES,
    ),
    app(
        Command::Light,
        "--zip-password",
        "Zip password",
        "The password of the reference zips.",
        Kind::Text,
        BY_SOURCES,
    ),
    app(
        Command::Light,
        "reference_dir",
        "Malware folder",
        "Malware packages as plain files.",
        Kind::Path,
        BY_SOURCES,
    ),
    app(
        Command::Clean,
        "file",
        "File",
        "The JavaScript file whose obfuscation is undone.",
        Kind::Path,
        "the file chosen on the clean page",
    ),
];

/// Every option of `packguard scan` that the user chooses.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct ScanOptions {
    pub mode: Mode,
    pub threads: Option<u32>,
    pub candidates: u32,
    pub min_js_bytes: u32,
    pub min_norm_bytes: u32,
    pub drop_boilerplate: bool,
    pub chunking: u8,
    pub normalised: bool,
    pub decode: u8,
    pub collapse: bool,
    pub threshold: f64,
    pub script_threshold: f64,
    pub norm_threshold: Option<f64>,
    pub benign_check: bool,
    pub benign_candidates: Option<u32>,
    pub margin: f64,
    pub norm_margin: f64,
    pub near_groups: u32,
    pub calibration: Option<PathBuf>,
    pub ast_threshold: Option<f64>,
    pub clean: CleanMode,
    pub script_rule: bool,
    pub count_model: bool,
    pub grammar: bool,
    pub trace: bool,
    pub script_model: bool,
    pub fixed_names: bool,
    pub word_points: bool,
    pub malware_model: Option<PathBuf>,
    pub harmless_model: Option<PathBuf>,
    pub false_alarms: f64,
}

pub const FALSE_ALARMS: [f64; 7] = [0.1, 0.5, 1.0, 2.0, 3.0, 5.0, 10.0];

pub const GRAMMAR_ON_IN_KNOWN_MODE: bool = false;
pub const TRACE_ON_IN_KNOWN_MODE: bool = true;
pub const SCRIPT_MODEL_ON_IN_KNOWN_MODE: bool = true;
pub const FIXED_NAMES_ON_IN_KNOWN_MODE: bool = true;
pub const WORD_POINTS_ON_IN_KNOWN_MODE: bool = false;

impl Default for ScanOptions {
    /// The options of known mode.
    fn default() -> Self {
        ScanOptions::for_mode(Mode::Known)
    }
}

impl ScanOptions {
    /// The values `packguard scan --mode known|new` starts from, as set_known_mode() and parse_args() set them.
    /// Each `..._ON_IN_KNOWN_MODE` is meant to say what its `KNOWN_...` in the scanner says, such as `KNOWN_GRAMMAR`.
    /// Light mode reads none of them and keeps those of known mode.
    pub fn for_mode(mode: Mode) -> Self {
        let known = mode != Mode::New;
        ScanOptions {
            mode,
            threads: None,
            candidates: 256,
            min_js_bytes: 256,
            min_norm_bytes: if known { 256 } else { 0 },
            drop_boilerplate: true,
            chunking: if known { 2 } else { 0 },
            normalised: known,
            decode: if known { 2 } else { 0 },
            collapse: known,
            threshold: if known { 0.70 } else { 0.50 },
            script_threshold: 0.50,
            norm_threshold: known.then_some(0.65),
            benign_check: known,
            benign_candidates: known.then_some(64),
            margin: if known { 0.10 } else { 0.0 },
            norm_margin: if known { 0.07 } else { 0.0 },
            near_groups: 0,
            calibration: None,
            ast_threshold: None,
            clean: CleanMode::Off,
            script_rule: known,
            count_model: known,
            grammar: known && GRAMMAR_ON_IN_KNOWN_MODE,
            trace: known && TRACE_ON_IN_KNOWN_MODE,
            script_model: known && SCRIPT_MODEL_ON_IN_KNOWN_MODE,
            fixed_names: known && FIXED_NAMES_ON_IN_KNOWN_MODE,
            word_points: known && WORD_POINTS_ON_IN_KNOWN_MODE,
            malware_model: None,
            harmless_model: None,
            false_alarms: 2.0,
        }
    }

    /// Changes the mode and moves every mode-dependent value to that mode's default, keeping the others.
    pub fn set_mode(&mut self, mode: Mode) {
        let old = std::mem::replace(self, ScanOptions::for_mode(mode));
        self.threads = old.threads;
        self.candidates = old.candidates;
        self.min_js_bytes = old.min_js_bytes;
        self.near_groups = old.near_groups;
        self.calibration = old.calibration;
        self.clean = old.clean;
        self.malware_model = old.malware_model;
        self.harmless_model = old.harmless_model;
        self.false_alarms = old.false_alarms;
    }

    /// Returns the malware file and the harmless file that a light scan reads: the chosen one, or else the one that
    /// comes with the scanner `exe`.
    pub fn light_files(&self, exe: Option<&Path>) -> [Option<PathBuf>; 2] {
        let [malware, harmless] = exe.map(shipped_light_files).unwrap_or_default();
        [
            self.malware_model.clone().or(malware),
            self.harmless_model.clone().or(harmless),
        ]
    }

    /// The scanner arguments: `--mode` and only the values that differ from that
    /// mode's defaults. Values that cannot be used with the others are left out.
    /// `--grammar 1`, `--trace 1`, `--script-model 1`, `--fixed-names 1` and `--word-points 1` are always stated, so
    /// that the switches hold whatever the scanner's defaults are.
    /// Reference arguments and `--jobs` are added by the caller. Light mode takes only the two model files, the level
    /// of false alarms and threads.
    pub fn to_args(&self) -> Vec<OsString> {
        let base = ScanOptions::for_mode(self.mode);
        let mut args: Vec<OsString> = Vec::new();
        let mut push = |flag: &str, value: OsString| {
            args.push(flag.into());
            args.push(value);
        };
        let number = |v: f64| OsString::from(v.to_string());
        let whole = |v: u32| OsString::from(v.to_string());
        let switch = |v: bool| OsString::from(if v { "1" } else { "0" });
        let mode = match self.mode {
            Mode::Known => "known",
            Mode::New => "new",
            Mode::Light => "light",
        };
        push("--mode", mode.into());
        if let Some(n) = self.threads {
            push("-j", whole(n));
        }
        if self.mode == Mode::Light {
            for model in [&self.malware_model, &self.harmless_model]
                .into_iter()
                .flatten()
            {
                push("--model", model.into());
            }
            push("--false-alarms", number(self.false_alarms));
            return args;
        }
        if self.candidates != base.candidates {
            push("-p", whole(self.candidates));
        }
        if self.min_js_bytes != base.min_js_bytes {
            push("-m", whole(self.min_js_bytes));
        }
        if self.normalised && self.min_norm_bytes != base.min_norm_bytes {
            push("-M", whole(self.min_norm_bytes));
        }
        if self.drop_boilerplate != base.drop_boilerplate {
            push("-b", switch(self.drop_boilerplate));
        }
        if self.chunking != base.chunking {
            push("-c", whole(self.chunking.into()));
        }
        if self.normalised != base.normalised {
            push("-n", switch(self.normalised));
        }
        if self.decode != base.decode {
            push("-e", whole(self.decode.into()));
        }
        if self.normalised && self.collapse != base.collapse {
            push("-x", switch(self.collapse));
        }
        if self.threshold != base.threshold {
            push("-t", number(self.threshold));
        }
        if self.script_threshold != base.script_threshold {
            push("-s", number(self.script_threshold));
        }
        let norm_threshold = self
            .norm_threshold
            .or(base.norm_threshold.map(|_| self.threshold));
        if let Some(u) = norm_threshold
            && self.normalised
            && Some(u) != base.norm_threshold
        {
            push("-u", number(u));
        }
        if self.benign_check {
            if let Some(q) = self.benign_candidates
                && Some(q) != base.benign_candidates
            {
                push("-q", whole(q));
            } else if self.benign_candidates.is_none() && base.benign_candidates.is_some() {
                push("-q", whole(self.candidates));
            }
            if self.margin != base.margin {
                push("-g", number(self.margin));
            }
            if self.normalised && self.norm_margin != base.norm_margin {
                push("-G", number(self.norm_margin));
            }
        }
        if self.near_groups != base.near_groups {
            push("-k", whole(self.near_groups));
        }
        if let Some(file) = &self.calibration {
            push("-C", file.into());
        }
        if let Some(a) = self.ast_threshold
            && self.normalised
        {
            push("-a", number(a));
        }
        if self.clean != base.clean {
            push("--clean", clean_name(self.clean).into());
        }
        if self.mode == Mode::Known && self.script_rule != base.script_rule {
            push("--script-rule", switch(self.script_rule));
        }
        if self.count_model != base.count_model {
            push("--count-model", switch(self.count_model));
        }
        if self.count_model && (self.grammar || base.grammar) {
            push("--grammar", switch(self.grammar));
        }
        if self.trace || base.trace {
            push("--trace", switch(self.trace));
        }
        if self.script_model || base.script_model {
            push("--script-model", switch(self.script_model));
        }
        if self.fixed_names || base.fixed_names {
            push("--fixed-names", switch(self.fixed_names));
        }
        if self.word_points || base.word_points {
            push("--word-points", switch(self.word_points));
        }
        args
    }

    /// Why the option `flag` cannot be used with the current values, or `None`.
    /// `have_benign` says whether benign references are there.
    pub fn unavailable(&self, flag: &str, have_benign: bool) -> Option<&'static str> {
        if self.mode == Mode::Light {
            let used = matches!(flag, "--mode" | "--model" | "--false-alarms" | "-j");
            return (!used).then_some(LIGHT_DECIDES);
        }
        match flag {
            "--model" | "--false-alarms" => Some("Only used in light mode."),
            "-a" | "-u" | "-M" if !self.normalised => Some("Needs the normalised view."),
            "-x" if !self.normalised => Some("Only changes the normalised view, which is off."),
            "-B" if !have_benign => Some("Needs benign references."),
            "-q" | "-g" | "-G" if !have_benign => Some("Needs benign references."),
            "-q" | "-g" | "-G" if !self.benign_check => Some("Needs the benign check."),
            "-G" if !self.normalised => Some("Needs the normalised view."),
            "--script-rule" if self.mode == Mode::New => {
                Some("New mode always applies this rule, to JavaScript too.")
            }
            _ => None,
        }
    }

    /// The current value of the option `flag`, for the options the user sets; `None` for the others.
    pub fn value(&self, flag: &str) -> Option<Value> {
        let whole = |v: u32| Value::Number(Some(v.into()));
        Some(match flag {
            "--mode" => Value::Segment(self.mode as usize),
            "-n" => Value::Switch(self.normalised),
            "-a" => Value::Number(self.ast_threshold),
            "--script-rule" => Value::Switch(self.script_rule || self.mode == Mode::New),
            "--count-model" => Value::Switch(self.count_model),
            "--grammar" => Value::Switch(self.grammar && self.count_model),
            "--trace" => Value::Switch(self.trace),
            "--script-model" => Value::Switch(self.script_model),
            "--fixed-names" => Value::Switch(self.fixed_names),
            "--word-points" => Value::Switch(self.word_points),
            "-x" => Value::Switch(self.collapse),
            "-b" => Value::Switch(self.drop_boilerplate),
            "-B" => Value::Switch(self.benign_check),
            "--clean" => Value::Segment(self.clean as usize),
            "-c" => Value::Segment(self.chunking.into()),
            "-e" => Value::Segment(self.decode.into()),
            "-t" => Value::Number(Some(self.threshold)),
            "-s" => Value::Number(Some(self.script_threshold)),
            "-u" => Value::Number(self.norm_threshold),
            "-g" => Value::Number(Some(self.margin)),
            "-G" => Value::Number(Some(self.norm_margin)),
            "-m" => whole(self.min_js_bytes),
            "-M" => whole(self.min_norm_bytes),
            "-p" => whole(self.candidates),
            "-q" => Value::Number(self.benign_candidates.map(f64::from)),
            "-j" => Value::Number(self.threads.map(f64::from)),
            "-k" => whole(self.near_groups),
            "-C" => Value::Path(self.calibration.clone()),
            "--false-alarms" => {
                let at = FALSE_ALARMS
                    .iter()
                    .position(|level| *level >= self.false_alarms);
                Value::Segment(at.unwrap_or(FALSE_ALARMS.len() - 1))
            }
            _ => return None,
        })
    }

    /// Sets the option `flag`. A number outside the option's range is brought
    /// into it; a value of the wrong kind changes nothing and gives `false`.
    pub fn set(&mut self, flag: &str, value: Value) -> bool {
        let Some(info) = OPTIONS
            .iter()
            .find(|o| o.command == Command::Scan && o.flag == flag)
        else {
            return false;
        };
        let value = match (info.kind, value) {
            (
                Kind::Number {
                    min,
                    max,
                    whole,
                    optional,
                },
                Value::Number(n),
            ) => {
                let n = n.filter(|n| n.is_finite()).map(|n| {
                    let n = n.clamp(min, max);
                    if whole { n.round() } else { n }
                });
                if n.is_none() && !optional {
                    return false;
                }
                Value::Number(n)
            }
            (Kind::Segments(names), Value::Segment(i)) if i < names.len() => Value::Segment(i),
            (Kind::Switch, Value::Switch(on)) => Value::Switch(on),
            (Kind::Path, Value::Path(p)) => Value::Path(p),
            _ => return false,
        };
        match (flag, value) {
            ("--mode", Value::Segment(i)) => {
                let mode = MODES[i];
                if mode != self.mode {
                    self.set_mode(mode);
                }
            }
            ("-n", Value::Switch(on)) => self.normalised = on,
            ("-a", Value::Number(n)) => self.ast_threshold = n,
            ("--script-rule", Value::Switch(on)) => self.script_rule = on,
            ("--count-model", Value::Switch(on)) => {
                self.count_model = on;
                self.grammar &= on;
            }
            ("--grammar", Value::Switch(on)) => {
                self.grammar = on;
                self.count_model |= on;
            }
            ("--trace", Value::Switch(on)) => self.trace = on,
            ("--script-model", Value::Switch(on)) => self.script_model = on,
            ("--fixed-names", Value::Switch(on)) => self.fixed_names = on,
            ("--word-points", Value::Switch(on)) => self.word_points = on,
            ("-x", Value::Switch(on)) => self.collapse = on,
            ("-b", Value::Switch(on)) => self.drop_boilerplate = on,
            ("-B", Value::Switch(on)) => self.benign_check = on,
            ("--clean", Value::Segment(i)) => {
                self.clean = [CleanMode::Off, CleanMode::Only, CleanMode::Both][i];
            }
            ("-c", Value::Segment(i)) => self.chunking = i as u8,
            ("-e", Value::Segment(i)) => self.decode = i as u8,
            ("-t", Value::Number(Some(n))) => self.threshold = n,
            ("-s", Value::Number(Some(n))) => self.script_threshold = n,
            ("-u", Value::Number(n)) => self.norm_threshold = n,
            ("-g", Value::Number(Some(n))) => self.margin = n,
            ("-G", Value::Number(Some(n))) => self.norm_margin = n,
            ("-m", Value::Number(Some(n))) => self.min_js_bytes = n as u32,
            ("-M", Value::Number(Some(n))) => self.min_norm_bytes = n as u32,
            ("-p", Value::Number(Some(n))) => self.candidates = n as u32,
            ("-q", Value::Number(n)) => self.benign_candidates = n.map(|n| n as u32),
            ("-j", Value::Number(n)) => self.threads = n.map(|n| n as u32),
            ("-k", Value::Number(Some(n))) => self.near_groups = n as u32,
            ("-C", Value::Path(p)) => self.calibration = p,
            ("--false-alarms", Value::Segment(i)) => self.false_alarms = FALSE_ALARMS[i],
            _ => return false,
        }
        true
    }

    /// The number a field shows when an empty optional option is switched on.
    pub fn starting_number(&self, flag: &str) -> f64 {
        match flag {
            "-a" => self.norm_threshold.unwrap_or(self.threshold),
            "-u" => self.threshold,
            "-q" => self.candidates.into(),
            "-j" => std::thread::available_parallelism().map_or(1, |n| n.get()) as f64,
            _ => 0.0,
        }
    }
}

/// The word `--clean` takes for `mode`.
pub fn clean_name(mode: CleanMode) -> &'static str {
    match mode {
        CleanMode::Off => "off",
        CleanMode::Only => "only",
        CleanMode::Both => "both",
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum LightView {
    Raw,
    Normalised,
    #[default]
    Ast,
}

/// Every option of `packguard light`, with the packages to count: empty lists stand for the chosen reference set.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct LightOptions {
    pub view: LightView,
    pub fixed_names: bool,
    pub clean: CleanMode,
    pub false_alarms: f64,
    pub order: Option<u32>,
    pub window: Option<u32>,
    pub least_count: u32,
    pub max_runs: u32,
    pub threads: Option<u32>,
    pub malware: Vec<PathBuf>,
    pub benign: Vec<PathBuf>,
    pub zip_password: Option<String>,
}

impl Default for LightOptions {
    /// The scanner's defaults for light, counting the chosen reference set.
    fn default() -> Self {
        LightOptions {
            view: LightView::Ast,
            fixed_names: true,
            clean: CleanMode::Off,
            false_alarms: 2.0,
            order: None,
            window: None,
            least_count: 1,
            max_runs: 4_000_000,
            threads: None,
            malware: Vec::new(),
            benign: Vec::new(),
            zip_password: None,
        }
    }
}

impl LightOptions {
    /// The arguments that differ from the scanner's defaults, without the packages and `-o`. Fixed names are
    /// stated in the views that have names. Measuring limits reads code as the files say, so it takes only the
    /// level of false alarms and the threads.
    pub fn to_args(&self, training: &Training) -> Vec<OsString> {
        let base = LightOptions::default();
        let reads = !matches!(training, Training::Limits { .. });
        let mut args: Vec<OsString> = Vec::new();
        let mut push = |flag: &str, value: String| {
            let kept = reads || matches!(flag, "--false-alarms" | "-j");
            if kept {
                args.push(flag.into());
                args.push(value.into());
            }
        };
        match self.view {
            LightView::Raw => push("--view", "raw".into()),
            LightView::Normalised => push("--view", "normalised".into()),
            LightView::Ast => {}
        }
        if self.view != LightView::Raw {
            let on = if self.fixed_names { "1" } else { "0" };
            push("--fixed-names", on.into());
        }
        if self.clean != base.clean {
            push("--clean", clean_name(self.clean).into());
        }
        if self.false_alarms != base.false_alarms {
            push("--false-alarms", self.false_alarms.to_string());
        }
        if let Some(order) = self.order {
            push("--order", order.to_string());
        }
        if let Some(window) = self.window {
            push("--window", window.to_string());
        }
        if self.least_count != base.least_count {
            push("--least-count", self.least_count.to_string());
        }
        if self.max_runs != base.max_runs {
            push("--max-runs", self.max_runs.to_string());
        }
        if let Some(threads) = self.threads {
            push("-j", threads.to_string());
        }
        args
    }

    /// The number of the option `flag`; `None` for an empty optional one and for flags that are no number.
    pub fn number(&self, flag: &str) -> Option<f64> {
        match flag {
            "--false-alarms" => Some(self.false_alarms),
            "--order" => self.order.map(f64::from),
            "--window" => self.window.map(f64::from),
            "--least-count" => Some(self.least_count.into()),
            "--max-runs" => Some(self.max_runs.into()),
            "-j" => self.threads.map(f64::from),
            _ => None,
        }
    }

    /// Sets the number of the option `flag`, which the caller has checked against its range.
    pub fn set_number(&mut self, flag: &str, value: Option<f64>) {
        let whole = value.map(|value| value as u32);
        match flag {
            "--false-alarms" => self.false_alarms = value.unwrap_or(self.false_alarms),
            "--order" => self.order = whole,
            "--window" => self.window = whole,
            "--least-count" => self.least_count = whole.unwrap_or(self.least_count),
            "--max-runs" => self.max_runs = whole.unwrap_or(self.max_runs),
            "-j" => self.threads = whole,
            _ => {}
        }
    }

    /// Why the number of the option `flag` cannot be used with the view, or `None`.
    pub fn conflict(&self, flag: &str) -> Option<&'static str> {
        let too_long = flag == "--order" && self.order.is_some_and(|order| order > 3);
        (too_long && self.view != LightView::Raw).then_some("Above 3 needs the raw view.")
    }
}

/// Every option of `packguard calibrate` that the user chooses, except the references and the result file.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct CalibrateOptions {
    pub sample: u32,
    pub seed: u64,
    pub recall_tolerance: f64,
    pub alarm_tolerance: f64,
    pub ast: bool,
    pub threads: Option<u32>,
    pub packages_csv: Option<PathBuf>,
    pub clean: CleanMode,
    pub fixed_names: bool,
}

impl Default for CalibrateOptions {
    /// The scanner's defaults for calibrate.
    fn default() -> Self {
        CalibrateOptions {
            sample: 2000,
            seed: 1,
            recall_tolerance: 1.0,
            alarm_tolerance: 1.0,
            ast: false,
            threads: None,
            packages_csv: None,
            clean: CleanMode::Off,
            fixed_names: FIXED_NAMES_ON_IN_KNOWN_MODE,
        }
    }
}

impl CalibrateOptions {
    /// The arguments that differ from the defaults, without references and `-o`.
    pub fn to_args(&self) -> Vec<OsString> {
        let base = CalibrateOptions::default();
        let mut args: Vec<OsString> = Vec::new();
        let mut push = |flag: &str, value: OsString| {
            args.push(flag.into());
            args.push(value);
        };
        if self.sample != base.sample {
            push("--sample", self.sample.to_string().into());
        }
        if self.seed != base.seed {
            push("--seed", self.seed.to_string().into());
        }
        if self.recall_tolerance != base.recall_tolerance {
            push(
                "--recall-tolerance",
                self.recall_tolerance.to_string().into(),
            );
        }
        if self.alarm_tolerance != base.alarm_tolerance {
            push("--alarm-tolerance", self.alarm_tolerance.to_string().into());
        }
        if self.ast {
            push("--ast", "1".into());
        }
        if let Some(n) = self.threads {
            push("-j", n.to_string().into());
        }
        if let Some(file) = &self.packages_csv {
            push("--packages", file.into());
        }
        if self.clean != base.clean {
            push("--clean", clean_name(self.clean).into());
        }
        if self.fixed_names || base.fixed_names {
            push(
                "--fixed-names",
                if self.fixed_names { "1" } else { "0" }.into(),
            );
        }
        args
    }
}
