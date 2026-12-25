use serde::{Deserialize, Serialize};
use std::collections::HashSet;
use std::path::PathBuf;

const MAX_CHUNKS: usize = 20;
const MAX_TEXT: usize = 16 * 1024;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "reason", rename_all = "snake_case")]
pub enum Verdict {
    Safe,
    ClearedByStage2,
    Malicious,
    FlaggedStage2DidNotRun(String),
    Failed(String),
}

impl Verdict {
    /// How bad the verdict is, higher first, for lists sorted worst first.
    pub fn severity(&self) -> u8 {
        match self {
            Verdict::Malicious => 4,
            Verdict::FlaggedStage2DidNotRun(_) => 3,
            Verdict::Failed(_) => 2,
            Verdict::ClearedByStage2 => 1,
            Verdict::Safe => 0,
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

/// Stage 2's answer about one package.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct Stage2Answer {
    pub prob: f64,
    pub threshold: f64,
    pub flagged: bool,
}

/// What the JavaScript count model found: how many bits per token the package's worst stretch of code looks more
/// like malware than like harmless code, the score above which it flags, and the file of that stretch.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CountAnswer {
    pub score: f64,
    pub threshold: f64,
    pub flagged: bool,
    pub file: String,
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
    pub benign_vetoed: u64,
    pub low_confidence: bool,
    pub seconds: f64,
    pub stage2: Option<Stage2Answer>,
    pub flagged_chunks: u64,
    pub chunks: Vec<FlaggedChunk>,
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
            benign_vetoed: 0,
            low_confidence: false,
            seconds: 0.0,
            stage2: None,
            flagged_chunks: 0,
            chunks: Vec::new(),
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
        });
        result.benign_vetoed = self.benign_vetoed;
        result.low_confidence = self.low_confidence;
        result.seconds = self.seconds;
        result.chunks = chunks;
        result.flagged_chunks = total;
    }
}
