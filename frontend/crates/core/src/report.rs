use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::PathBuf;

const MAX_CHUNKS: usize = 20;
const MAX_TEXT: usize = 16 * 1024;
const MAX_SHAPES: usize = 5;
const MAX_SHAPE_LETTERS: usize = 200;
const MAX_STARTED: usize = 20;
const MAX_WORDS: usize = 10;
const MAX_WORD_LETTERS: usize = 60;
const MAX_STEPS: usize = 8;
const MAX_RULES: usize = 20;
const MAX_RULE_LETTERS: usize = 300;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "reason", rename_all = "snake_case")]
pub enum Verdict {
    Harmless,
    #[serde(alias = "safe")]
    NotFlagged(Option<String>),
    #[serde(alias = "cleared_by_stage2")]
    FlaggedByStage1,
    FlaggedByStage2,
    FlaggedStage2DidNotRun(String),
    Malicious,
    Failed(String),
}

impl Verdict {
    /// The verdict on a package that both stages judged: malicious when both flag it, flagged when only one does, and
    /// harmless when neither does. `unread` files of packages bundled inside it, which nobody judged, keep it from being
    /// harmless.
    pub fn of_both(stage1: bool, stage2: bool, unread: u64) -> Verdict {
        match (stage1, stage2, unread) {
            (true, true, _) => Verdict::Malicious,
            (true, false, _) => Verdict::FlaggedByStage1,
            (false, true, _) => Verdict::FlaggedByStage2,
            (false, false, 0) => Verdict::Harmless,
            (false, false, n) => Verdict::Failed(format!(
                "Neither stage flagged its own code, but {n} files of packages bundled inside it were not judged"
            )),
        }
    }

    /// The verdict on a package that Stage 2 did not check, for this reason. It is never harmless.
    pub fn of_stage1(stage1: bool, unread: u64, reason: String) -> Verdict {
        match (stage1, unread) {
            (true, _) => Verdict::FlaggedStage2DidNotRun(reason),
            (false, 0) => Verdict::NotFlagged(Some(reason)),
            (false, n) => Verdict::Failed(format!(
                "Its own code was not flagged, but {n} files of packages bundled inside it were not judged"
            )),
        }
    }

    /// Whether exactly one stage flagged the package, or Stage 1 did and Stage 2 did not check it.
    pub fn is_flagged(&self) -> bool {
        matches!(
            self,
            Verdict::FlaggedByStage1
                | Verdict::FlaggedByStage2
                | Verdict::FlaggedStage2DidNotRun(_)
        )
    }

    /// How bad the verdict is, higher first, for lists sorted worst first.
    pub fn severity(&self) -> u8 {
        match self {
            Verdict::Malicious => 4,
            Verdict::FlaggedByStage1
            | Verdict::FlaggedByStage2
            | Verdict::FlaggedStage2DidNotRun(_) => 3,
            Verdict::Failed(_) => 2,
            Verdict::NotFlagged(_) => 1,
            Verdict::Harmless => 0,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum View {
    Raw,
    Normalised,
    Ast,
}

/// The known malware a package is closest to.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Closest {
    pub package: String,
    pub group: Option<String>,
    pub ncd: Option<f64>,
}

/// Stage 2's answer about one package, and whether the package was so large that Stage 2 read only a part of its code.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct Stage2Answer {
    pub prob: f64,
    pub threshold: f64,
    pub flagged: bool,
    #[serde(default)]
    pub is_part: bool,
}

/// What the JavaScript count model found: how many bits per token the package's worst stretch of code looks more
/// like malware than like harmless code, the score above which it flags, and the file of that stretch.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CountAnswer {
    pub score: f64,
    pub threshold: f64,
    pub flagged: bool,
    pub file: String,
    #[serde(default)]
    pub shapes: Vec<CountShape>,
}

/// A piece of code that counted towards the count model's score: its text, its bits and how often it occurs.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct CountShape {
    pub shape: String,
    pub bits: f64,
    pub times: u64,
}

/// What the count model of install commands found: how many bits per character the worst stretch of the commands looks
/// more like malware than like harmless ones (`None` without commands), the score above which it flags, whether the
/// keyword rule would have flagged them, and that stretch.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct CommandAnswer {
    pub score: Option<f64>,
    pub threshold: f64,
    pub flagged: bool,
    pub keywords: bool,
    pub text: String,
}

/// One thing install scripts start: its name, kind ("js", "shell", "script" or "unread"), what starts it, the keywords
/// of a JavaScript file and whether they flag it, and why it is unread.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Started {
    pub name: String,
    pub kind: String,
    pub from: Option<String>,
    pub hits: String,
    pub flagged: bool,
    pub reason: String,
}

/// What install scripts start: whether the keyword rule flags a started file, whether that counts towards the verdict,
/// the first of the things started and how many there are in all.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct InstallTrace {
    pub flagged: bool,
    pub votes: bool,
    pub items: Vec<Started>,
    pub total: u64,
}

/// One telling word: the word or, for a kind of text, what it is, its kind ("name", "module" or "string") and points.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct TellingWord {
    pub word: String,
    pub kind: String,
    pub points: f64,
}

/// The points for telling words: their sum (`None` without JavaScript), its limit, the heaviest words, how many in all.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct WordAnswer {
    pub score: Option<f64>,
    pub threshold: f64,
    pub flagged: bool,
    pub words: Vec<TellingWord>,
    pub total: u64,
}

/// What light mode says about the code that install scripts start: how much it looks like malware (`None` when they start
/// none), the limit, whether that flags the package, and the file.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct StartedAnswer {
    pub score: Option<f64>,
    pub threshold: f64,
    pub flagged: bool,
    pub file: String,
}

/// One thing a package does that speaks for malware: an action, the action its result goes into, if any, and its points.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Step {
    pub action: String,
    pub into: Option<String>,
    pub points: f64,
}

/// What light mode says about what the whole package does: how much more it is like known malware than like known harmless
/// packages (`None` when it does nothing known), the limit, whether that flags it, how many files were too large to be
/// looked at as a whole, and what speaks most for malware.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct BehaviourAnswer {
    pub score: Option<f64>,
    pub threshold: f64,
    pub flagged: bool,
    pub in_parts: u64,
    pub steps: Vec<Step>,
}

/// One written rule that is true for a package: its name, what it says about itself, whether it flags alone, the points
/// it adds otherwise, and the file with its first text, if any.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct RuleHit {
    pub name: String,
    pub about: String,
    pub strong: bool,
    pub points: i64,
    pub file: Option<String>,
}

/// What the written rules of light mode say: the points of the weak ones that are true, how many flag, whether the rules
/// flag the package, whether part of it was not searched and why, the true ones, strong first, and how many in all.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct RulesAnswer {
    pub points: i64,
    pub limit: i64,
    pub flagged: bool,
    pub unfinished: bool,
    pub because: String,
    pub matched: Vec<RuleHit>,
    pub total: u64,
}

/// One flagged chunk. `text` is raw file text from `text_start` on, for other views that of the closest raw chunk.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FlaggedChunk {
    pub view: View,
    pub file: String,
    pub start: u64,
    pub kind: String,
    pub ncd: f64,
    pub threshold: f64,
    pub matched: String,
    pub text_start: u64,
    #[serde(skip)]
    pub text: String,
}

/// Everything the detail view shows about one package.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PackageResult {
    pub id: u64,
    pub name: String,
    pub version: String,
    pub path: PathBuf,
    pub claims: Option<String>,
    pub verdict: Verdict,
    pub score: Option<f64>,
    pub threshold: Option<f64>,
    pub score_view: Option<String>,
    pub closest: Option<Closest>,
    pub install_rule: bool,
    pub rule_hits: Vec<String>,
    #[serde(default)]
    pub count_model: Option<CountAnswer>,
    #[serde(default)]
    pub script_model: Option<CommandAnswer>,
    #[serde(default)]
    pub install_trace: Option<InstallTrace>,
    #[serde(default)]
    pub word_points: Option<WordAnswer>,
    #[serde(default)]
    pub started_code: Option<StartedAnswer>,
    #[serde(default)]
    pub behaviour: Option<BehaviourAnswer>,
    #[serde(default)]
    pub rules: Option<RulesAnswer>,
    pub benign_vetoed: u64,
    pub low_confidence: bool,
    pub seconds: f64,
    pub stage2: Option<Stage2Answer>,
    pub flagged_chunks: u64,
    pub chunks: Vec<FlaggedChunk>,
    #[serde(default)]
    pub model: Option<String>,
}

impl PackageResult {
    /// A result with nothing known but who the package is and its verdict.
    pub fn bare(id: u64, name: &str, version: &str, path: PathBuf, verdict: Verdict) -> Self {
        PackageResult {
            id,
            name: name.into(),
            version: version.into(),
            path,
            claims: None,
            verdict,
            score: None,
            threshold: None,
            score_view: None,
            closest: None,
            install_rule: false,
            rule_hits: Vec::new(),
            count_model: None,
            script_model: None,
            install_trace: None,
            word_points: None,
            started_code: None,
            behaviour: None,
            rules: None,
            benign_vetoed: 0,
            low_confidence: false,
            seconds: 0.0,
            stage2: None,
            flagged_chunks: 0,
            chunks: Vec::new(),
            model: None,
        }
    }
}

/// The `match` object of a raw chunk.
#[derive(Deserialize, Default)]
#[serde(default)]
struct RawMatch {
    file: String,
    package: Option<String>,
}

/// One entry of the report's `chunks`.
#[derive(Deserialize, Default)]
#[serde(default)]
struct RawChunk {
    file: String,
    kind: String,
    start: u64,
    ncd: Option<f64>,
    threshold: Option<f64>,
    flagged: bool,
    ignored: bool,
    #[serde(rename = "match")]
    matched: RawMatch,
    text: String,
}

/// One entry of the report's `normalized_chunks` or `ast_chunks`.
#[derive(Deserialize, Default)]
#[serde(default)]
struct ViewChunk {
    file: String,
    start: u64,
    ncd: Option<f64>,
    threshold: Option<f64>,
    flagged: bool,
    ignored: bool,
    #[serde(rename = "match")]
    matched: String,
}

/// One entry of the report's `matched_packages`.
#[derive(Deserialize, Default)]
#[serde(default)]
struct Matched {
    package: String,
    group: Option<String>,
    ncd: Option<f64>,
}

/// The report's `normalized_match` object.
#[derive(Deserialize, Default)]
#[serde(default)]
struct ViewMatch {
    package: Option<String>,
    ncd: Option<f64>,
}

/// The report's `count_match` object.
#[derive(Deserialize, Default)]
#[serde(default)]
struct CountMatch {
    file: String,
}

/// The fields of a Stage 1 report that the app reads.
#[derive(Deserialize, Default)]
#[serde(default)]
pub struct Report {
    mode: Option<String>,
    model: Option<String>,
    score: Option<f64>,
    threshold: Option<f64>,
    flagged: Option<bool>,
    score_view: Option<String>,
    primitive_flagged: bool,
    primitive_hits: String,
    count_score: Option<f64>,
    count_threshold: f64,
    count_flagged: bool,
    count_match: CountMatch,
    count_shapes: Vec<CountShape>,
    script_model: Option<CommandAnswer>,
    install_trace: Option<InstallTrace>,
    word_points: Option<WordAnswer>,
    started_code: Option<StartedAnswer>,
    behaviour: Option<BehaviourAnswer>,
    rules: Option<RulesAnswer>,
    benign_vetoed: u64,
    low_confidence: bool,
    seconds: f64,
    matched_packages: Vec<Matched>,
    normalized_match: Option<ViewMatch>,
    chunks: Vec<RawChunk>,
    normalized_chunks: Vec<ViewChunk>,
    ast_chunks: Vec<ViewChunk>,
}

/// Cuts `text` to at most `MAX_TEXT` bytes at a character boundary.
fn capped(text: &str) -> String {
    text[..text.floor_char_boundary(MAX_TEXT)].to_string()
}

impl Report {
    /// Whether Stage 1 flagged the package; `None` when the report has no verdict.
    pub fn flagged(&self) -> Option<bool> {
        self.flagged
    }

    /// Whether the report holds code that Stage 2 can read. Stage 2 answers "clean" for a report without any, so such a
    /// report must never be put to it. Blank means what Python's `strip` leaves nothing of.
    pub fn has_code(&self) -> bool {
        let is_blank = |letter: char| letter.is_whitespace() || ('\x1c'..='\x1f').contains(&letter);
        self.chunks
            .iter()
            .any(|chunk| !chunk.text.chars().all(is_blank))
    }

    /// The closest known malware: the normalised view's match when that view
    /// set the score, otherwise the first of the matched packages.
    fn closest(&self) -> Option<Closest> {
        let normalised = self.score_view.as_deref() == Some("normalized");
        if normalised
            && let Some(m) = &self.normalized_match
            && let Some(package) = &m.package
        {
            let group = self
                .matched_packages
                .iter()
                .find(|p| &p.package == package)
                .and_then(|p| p.group.clone());
            return Some(Closest {
                package: package.clone(),
                group,
                ncd: m.ncd,
            });
        }
        self.matched_packages.first().map(|p| Closest {
            package: p.package.clone(),
            group: p.group.clone(),
            ncd: p.ncd,
        })
    }

    /// The worst flagged chunks of every view, and how many there are in all.
    fn flagged_chunks(&self) -> (Vec<FlaggedChunk>, u64) {
        let mut found: Vec<(FlaggedChunk, Option<usize>)> = Vec::new();
        for (i, c) in self.chunks.iter().enumerate() {
            if c.flagged && !c.ignored {
                found.push((
                    FlaggedChunk {
                        view: View::Raw,
                        file: c.file.clone(),
                        start: c.start,
                        kind: c.kind.clone(),
                        ncd: c.ncd.unwrap_or(1.0),
                        threshold: c.threshold.unwrap_or(0.0),
                        matched: c.matched.package.clone().unwrap_or(c.matched.file.clone()),
                        text_start: c.start,
                        text: String::new(),
                    },
                    Some(i),
                ));
            }
        }
        for (view, chunks) in [
            (View::Normalised, &self.normalized_chunks),
            (View::Ast, &self.ast_chunks),
        ] {
            for c in chunks.iter().filter(|c| c.flagged && !c.ignored) {
                let source = self
                    .chunks
                    .iter()
                    .enumerate()
                    .filter(|(_, r)| r.file == c.file)
                    .min_by(|a, b| a.1.ncd.unwrap_or(1.0).total_cmp(&b.1.ncd.unwrap_or(1.0)));
                found.push((
                    FlaggedChunk {
                        view,
                        file: c.file.clone(),
                        start: c.start,
                        kind: source.map_or_else(|| "js".into(), |s| s.1.kind.clone()),
                        ncd: c.ncd.unwrap_or(1.0),
                        threshold: c.threshold.unwrap_or(0.0),
                        matched: c.matched.clone(),
                        text_start: source.map_or(0, |s| s.1.start),
                        text: String::new(),
                    },
                    source.map(|s| s.0),
                ));
            }
        }
        let total = found.len() as u64;
        found.sort_by(|a, b| a.0.ncd.total_cmp(&b.0.ncd));
        found.truncate(MAX_CHUNKS);
        let mut used = HashSet::new();
        let chunks = found
            .into_iter()
            .map(|(mut chunk, source)| {
                if let Some(i) = source
                    && used.insert(i)
                {
                    chunk.text = capped(&self.chunks[i].text);
                }
                chunk
            })
            .collect();
        (chunks, total)
    }

    /// The heaviest code shapes of a package the count model flagged, with overlong text cut.
    fn shapes(&self) -> Vec<CountShape> {
        let shapes = self.count_shapes.iter().filter(|_| self.count_flagged);
        shapes
            .take(MAX_SHAPES)
            .map(|s| CountShape {
                shape: s.shape.chars().take(MAX_SHAPE_LETTERS).collect(),
                ..*s
            })
            .collect()
    }

    /// What install scripts start, with the flagged files first and a long list cut.
    fn trace(&self) -> Option<InstallTrace> {
        let trace = self.install_trace.as_ref()?;
        let mut items = trace.items.clone();
        items.sort_by_key(|item| !item.flagged);
        items.truncate(MAX_STARTED);
        Some(InstallTrace {
            total: trace.items.len() as u64,
            items,
            ..*trace
        })
    }

    /// The points for telling words, with the heaviest words first, a long list cut and overlong words cut.
    fn words(&self) -> Option<WordAnswer> {
        let answer = self.word_points.as_ref()?;
        let mut words = answer.words.clone();
        words.sort_by(|a, b| b.points.total_cmp(&a.points));
        words.truncate(MAX_WORDS);
        for word in &mut words {
            word.word = word.word.chars().take(MAX_WORD_LETTERS).collect();
        }
        Some(WordAnswer {
            total: answer.words.len() as u64,
            words,
            ..*answer
        })
    }

    /// Fills what `result` shows from this report; the verdict is left alone.
    pub fn fill(&self, result: &mut PackageResult) {
        let (chunks, total) = self.flagged_chunks();
        result.score = self.score;
        result.threshold = self.threshold;
        result.score_view = self.score_view.clone();
        result.closest = self.closest();
        result.install_rule = self.primitive_flagged;
        result.rule_hits = self
            .primitive_hits
            .split([' ', ','])
            .filter(|w| !w.is_empty())
            .map(String::from)
            .collect();
        result.count_model = self.count_score.map(|score| CountAnswer {
            score,
            threshold: self.count_threshold,
            flagged: self.count_flagged,
            file: self.count_match.file.clone(),
            shapes: self.shapes(),
        });
        result.script_model = self.script_model.clone().map(|answer| CommandAnswer {
            text: capped(&answer.text),
            ..answer
        });
        result.install_trace = self.trace();
        result.word_points = self.words();
        result.started_code = self.started_code.clone();
        result.behaviour = self.behaviour.clone().map(|mut answer| {
            answer.steps.truncate(MAX_STEPS);
            answer
        });
        result.rules = self.rules.clone().map(|mut answer| {
            answer.total = answer.matched.len() as u64;
            answer.matched.sort_by_key(|rule| !rule.strong);
            answer.matched.truncate(MAX_RULES);
            answer.because = answer.because.chars().take(MAX_RULE_LETTERS).collect();
            for rule in &mut answer.matched {
                rule.about = rule.about.chars().take(MAX_RULE_LETTERS).collect();
            }
            answer
        });
        result.benign_vetoed = self.benign_vetoed;
        result.low_confidence = self.low_confidence;
        result.seconds = self.seconds;
        result.chunks = chunks;
        result.flagged_chunks = total;
        let is_light = self.mode.as_deref() == Some("light");
        result.model = self.model.clone().filter(|_| is_light);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    /// The count model's answer of a report with these fields.
    fn answer(report: serde_json::Value) -> CountAnswer {
        let report: Report = serde_json::from_value(report).unwrap();
        let mut result = PackageResult::bare(1, "x", "1.0.0", "x".into(), Verdict::Harmless);
        report.fill(&mut result);
        result.count_model.unwrap()
    }

    #[test]
    fn code_shapes_are_read_capped_and_only_of_a_flagged_package() {
        let shape = json!({ "shape": "I.I(S)", "bits": 12.34, "times": 4 });
        let long = json!({ "shape": "…".repeat(5000), "bits": 1, "times": 1 });
        let mut shapes = vec![shape, long];
        shapes.resize(9, json!({ "shape": "I", "bits": 0.5, "times": 2 }));
        let mut report = json!({
            "count_score": 0.4, "count_flagged": true, "count_grammar": true, "count_shapes": shapes
        });
        let found = answer(report.clone()).shapes;
        assert_eq!(found.len(), MAX_SHAPES);
        assert_eq!(
            (found[0].shape.as_str(), found[0].bits, found[0].times),
            ("I.I(S)", 12.34, 4)
        );
        assert_eq!(found[1].shape.chars().count(), MAX_SHAPE_LETTERS);
        report["count_flagged"] = json!(false);
        assert!(answer(report).shapes.is_empty());
        assert!(answer(json!({ "count_score": 0.4 })).shapes.is_empty());
    }

    #[test]
    fn what_install_scripts_start_is_read_with_the_flagged_files_first() {
        let mut items =
            vec![json!({ "name": "a.js", "kind": "js", "hits": "", "flagged": false }); 30];
        items.push(json!({ "name": "x", "kind": "unread", "from": "a.js", "reason": "why" }));
        items.push(json!({ "name": "b.dat", "kind": "js", "hits": "net host", "flagged": true }));
        let report: Report = serde_json::from_value(json!({
            "install_trace": { "flagged": true, "votes": true, "items": items },
            "script_model": { "score": null, "threshold": 1.5, "flagged": false, "keywords": false }
        }))
        .unwrap();
        let mut result = PackageResult::bare(1, "x", "1.0.0", "x".into(), Verdict::Harmless);
        report.fill(&mut result);
        let trace = result.install_trace.unwrap();
        assert!(trace.flagged && trace.votes && trace.total == 32);
        assert_eq!(trace.items.len(), MAX_STARTED);
        assert_eq!(trace.items[0].name, "b.dat");
        let model = result.script_model.unwrap();
        assert!(model.score.is_none() && model.threshold == 1.5 && model.text.is_empty());
    }

    /// The result filled from a report with these fields.
    fn filled(report: serde_json::Value) -> PackageResult {
        let report: Report = serde_json::from_value(report).unwrap();
        let mut result = PackageResult::bare(1, "x", "1.0.0", "x".into(), Verdict::Harmless);
        report.fill(&mut result);
        result
    }

    #[test]
    fn telling_words_are_read_with_the_most_points_first_and_a_long_list_cut() {
        let mut words = vec![json!({ "word": "a", "kind": "name", "points": 1.0 }); 248];
        words.push(json!({ "word": "child_process", "kind": "module", "points": 3.25 }));
        words.push(json!({ "word": "w".repeat(5000), "kind": "new kind", "points": 4.5 }));
        let answer = filled(json!({
            "names": "fixed",
            "word_points": { "score": 255.75, "threshold": 9.8, "flagged": true, "words": words }
        }))
        .word_points
        .unwrap();
        assert!(answer.flagged && answer.score == Some(255.75) && answer.threshold == 9.8);
        assert_eq!((answer.total, answer.words.len()), (250, MAX_WORDS));
        assert_eq!(answer.words[0].word.len(), MAX_WORD_LETTERS);
        assert_eq!(answer.words[0].kind, "new kind");
        assert_eq!(answer.words[1].word, "child_process");
    }

    #[test]
    fn reports_without_telling_words_or_without_javascript_load() {
        assert!(filled(json!({})).word_points.is_none());
        let none = json!({ "score": null, "threshold": 9.8, "flagged": false, "words": [] });
        let answer = filled(json!({ "word_points": none })).word_points.unwrap();
        assert!(answer.score.is_none() && answer.words.is_empty() && answer.total == 0);
        let mut stored = serde_json::to_value(filled(json!({}))).unwrap();
        stored.as_object_mut().unwrap().remove("word_points");
        let old: PackageResult = serde_json::from_value(stored).unwrap();
        assert!(old.word_points.is_none());
    }

    #[test]
    fn a_report_of_light_mode_is_read() {
        let report = json!({
            "package": "x", "version": "1.0.0", "mode": "light", "model": "4fe8d0905583b782", "flagged": true,
            "score": null, "names": "fixed", "count_score": 1.5578, "count_threshold": 0.0, "count_flagged": true,
            "count_match": { "file": "index.js", "token": 0, "tokens": 208 },
            "word_points": { "score": 0.0, "threshold": 0.0, "flagged": false, "words": [] },
            "started_code": { "score": 0.81, "threshold": 0.35, "flagged": true, "file": "setup.js" },
            "behaviour": { "score": 0.21, "threshold": 0.08, "flagged": true, "steps": [
                { "action": "env.all", "into": "web.send", "points": 5.5 }, { "action": "web.send", "points": 3.25 }
            ] },
            "install_trace": { "flagged": false, "votes": false, "items": [] }, "seconds": 0.0004, "chunks": []
        });
        let read: Report = serde_json::from_value(report.clone()).unwrap();
        assert_eq!(read.flagged(), Some(true));
        let result = filled(report);
        assert_eq!(result.model.as_deref(), Some("4fe8d0905583b782"));
        assert!(result.score.is_none() && result.chunks.is_empty());
        assert!(
            result
                .count_model
                .is_some_and(|a| a.flagged && a.file == "index.js")
        );
        let started = result.started_code.unwrap();
        assert!(started.flagged && started.score == Some(0.81) && started.file == "setup.js");
        let none = json!({ "score": null, "threshold": 0.35, "flagged": false });
        let started = filled(json!({ "started_code": none }))
            .started_code
            .unwrap();
        assert!(started.score.is_none() && started.file.is_empty());
        let behaviour = result.behaviour.unwrap();
        assert!(behaviour.flagged && behaviour.score == Some(0.21) && behaviour.steps.len() == 2);
        assert_eq!(behaviour.steps[0].into.as_deref(), Some("web.send"));
        assert!(behaviour.steps[1].into.is_none());
        assert!(filled(json!({ "model": "x" })).model.is_none());
        let mut stored = serde_json::to_value(filled(json!({}))).unwrap();
        for new in ["model", "started_code", "behaviour", "rules"] {
            stored.as_object_mut().unwrap().remove(new);
        }
        let old: PackageResult = serde_json::from_value(stored).unwrap();
        assert!(old.model.is_none() && old.started_code.is_none() && old.behaviour.is_none());
        assert!(old.rules.is_none());
    }

    #[test]
    fn the_rules_that_are_true_are_read_strong_ones_first_and_counted() {
        let weak = json!({ "name": "w", "group": "web", "about": "…".repeat(400), "strong": false, "points": 3 });
        let strong = json!({
            "name": "s", "group": "web", "about": "sends keys", "strong": true, "points": 0, "file": "index.js"
        });
        let mut matched = vec![weak; 30];
        matched.push(strong);
        let rules = json!({ "points": 90, "limit": 10, "flagged": true, "matched": matched });
        let answer = filled(json!({ "rules": rules })).rules.unwrap();
        assert!(answer.flagged && !answer.unfinished && answer.points == 90 && answer.limit == 10);
        assert!(answer.total == 31 && answer.matched.len() == MAX_RULES);
        assert!(answer.matched[0].strong && answer.matched[0].about == "sends keys");
        assert_eq!(answer.matched[0].file.as_deref(), Some("index.js"));
        assert_eq!(answer.matched[1].about.chars().count(), MAX_RULE_LETTERS);
        let cut = json!({ "points": 0, "limit": 10, "flagged": true, "unfinished": true, "because": "it is large", "matched": [] });
        let answer = filled(json!({ "rules": cut })).rules.unwrap();
        assert!(answer.unfinished && answer.because == "it is large");
        assert!(filled(json!({})).rules.is_none());
    }

    #[test]
    fn the_pieces_of_a_light_report_are_code_for_stage_2_and_no_matches() {
        let report = json!({
            "mode": "light", "model": "x", "flagged": true,
            "chunks": [{ "file": "index.js", "kind": "js", "start": 0, "text": "eval(x)" }]
        });
        let read: Report = serde_json::from_value(report.clone()).unwrap();
        assert!(read.has_code());
        let result = filled(report);
        assert!(result.chunks.is_empty() && result.flagged_chunks == 0 && result.closest.is_none());
        for chunks in [
            json!([]),
            json!([{ "file": "a.js", "text": "" }]),
            json!([{ "text": " \n\t\u{1c}" }]),
        ] {
            let read: Report = serde_json::from_value(json!({ "chunks": chunks })).unwrap();
            assert!(!read.has_code());
        }
    }

    #[test]
    fn a_stored_answer_without_code_shapes_still_loads() {
        let old = r#"{"score": 0.4, "threshold": 0.2, "flagged": true, "file": "a.js"}"#;
        let answer: CountAnswer = serde_json::from_str(old).unwrap();
        assert!(answer.shapes.is_empty());
    }
}
