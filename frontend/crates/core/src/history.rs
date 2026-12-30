use crate::report::{PackageResult, Verdict};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const CAP: usize = 200;

/// What a scan was asked to do, without any package content.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ScanMeta {
    pub date: u64,
    pub target: String,
    pub options: String,
    pub references: String,
    pub stage2: bool,
}

/// One package of a past scan.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct PackageRecord {
    pub name: String,
    pub version: String,
    pub claims: Option<String>,
    pub verdict: Verdict,
    pub score: Option<f64>,
    pub stage2_prob: Option<f64>,
    pub closest: Option<String>,
    pub rule_hits: Vec<String>,
}

impl From<&PackageResult> for PackageRecord {
    /// Keeps only what history may keep: no paths, code or chunk text.
    fn from(result: &PackageResult) -> Self {
        PackageRecord {
            name: result.name.clone(),
            version: result.version.clone(),
            claims: result.claims.clone(),
            verdict: result.verdict.clone(),
            score: result.score,
            stage2_prob: result.stage2.map(|s| s.prob),
            closest: result.closest.as_ref().map(|c| c.package.clone()),
            rule_hits: result.rule_hits.clone(),
        }
    }
}

/// One past scan as it is stored.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ScanRecord {
    #[serde(default)]
    pub id: String,
    pub meta: ScanMeta,
    pub packages: Vec<PackageRecord>,
}

/// Seconds since 1970, now.
pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The folder of the history files.
fn folder(data_dir: &Path) -> PathBuf {
    data_dir.join("history")
}

/// The file of the scan `id`, when `id` is one this module makes.
fn file(data_dir: &Path, id: &str) -> Option<PathBuf> {
    let plain = !id.is_empty() && id.bytes().all(|b| b.is_ascii_digit() || b == b'-');
    plain.then(|| folder(data_dir).join(format!("{id}.json")))
}

/// The ids of all stored scans, oldest first.
fn ids(data_dir: &Path) -> Vec<String> {
    let mut ids: Vec<String> = fs::read_dir(folder(data_dir))
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            let id = name.strip_suffix(".json")?;
            file(data_dir, id).map(|_| id.to_string())
        })
        .collect();
    ids.sort();
    ids
}

/// Stores a scan, drops the oldest beyond the cap and returns the record with its new id.
pub fn add(data_dir: &Path, mut record: ScanRecord) -> Result<ScanRecord, String> {
    let fail = |e: std::io::Error| format!("The scan could not be saved to history: {e}");
    fs::create_dir_all(folder(data_dir)).map_err(fail)?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos());
    let mut number = 0;
    let path = loop {
        record.id = format!("{nanos:024}-{number}");
        let path = folder(data_dir).join(format!("{}.json", record.id));
        if !path.exists() {
            break path;
        }
        number += 1;
    };
    let text = serde_json::to_string(&record).map_err(|e| e.to_string())?;
    let partial = path.with_extension("partial");
    fs::write(&partial, text).map_err(fail)?;
    fs::rename(&partial, &path).map_err(fail)?;
    let stored = ids(data_dir);
    for old in stored.iter().take(stored.len().saturating_sub(CAP)) {
        delete(data_dir, old);
    }
    Ok(record)
}

/// One stored scan; `None` when it is missing or damaged.
pub fn load(data_dir: &Path, id: &str) -> Option<ScanRecord> {
    let text = fs::read_to_string(file(data_dir, id)?).ok()?;
    let mut record: ScanRecord = serde_json::from_str(&text).ok()?;
    record.id = id.into();
    Some(record)
}

/// Every readable scan, newest first; damaged files are skipped.
pub fn list(data_dir: &Path) -> Vec<ScanRecord> {
    ids(data_dir)
        .iter()
        .rev()
        .filter_map(|id| load(data_dir, id))
        .collect()
}

/// Deletes one stored scan; `false` when there is none with this id.
pub fn delete(data_dir: &Path, id: &str) -> bool {
    file(data_dir, id).is_some_and(|path| fs::remove_file(path).is_ok())
}

/// Deletes every stored scan.
pub fn clear(data_dir: &Path) {
    for id in ids(data_dir) {
        delete(data_dir, &id);
    }
}

/// The results of a scan as a JSON file holds them.
#[derive(Serialize)]
struct Export<'a> {
    meta: &'a ScanMeta,
    packages: &'a [PackageResult],
}

/// Writes the results as pretty JSON to `path`. Chunk text is never written.
pub fn export(path: &Path, meta: &ScanMeta, packages: &[PackageResult]) -> Result<(), String> {
    let text =
        serde_json::to_string_pretty(&Export { meta, packages }).map_err(|e| e.to_string())?;
    fs::write(path, text).map_err(|e| format!("{} could not be written: {e}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::report::{FlaggedChunk, View};

    /// A flagged result whose chunk text must never reach a file.
    fn result() -> PackageResult {
        let mut result =
            PackageResult::bare(1, "a", "1.0.0", PathBuf::from("C:/x/a"), Verdict::Malicious);
        result.chunks.push(FlaggedChunk {
            view: View::Raw,
            file: "index.js".into(),
            start: 0,
            kind: "js".into(),
            ncd: 0.1,
            threshold: 0.7,
            matched: "evil".into(),
            text_start: 0,
            text: "SECRET-CODE".into(),
        });
        result
    }

    #[test]
    fn history_and_export_hold_no_code_and_are_capped() {
        let data = crate::scratch("history_cap");
        let record = ScanRecord {
            id: String::new(),
            meta: ScanMeta::default(),
            packages: vec![PackageRecord::from(&result())],
        };
        let first = add(&data, record.clone()).unwrap();
        let stored = fs::read_to_string(file(&data, &first.id).unwrap()).unwrap();
        assert!(!stored.contains("SECRET-CODE") && !stored.contains("index.js"));
        let out = data.join("export.json");
        export(&out, &ScanMeta::default(), &[result()]).unwrap();
        assert!(!fs::read_to_string(out).unwrap().contains("SECRET-CODE"));
        fs::write(folder(&data).join("000-0.json"), "{damaged").unwrap();
        for _ in 0..CAP + 2 {
            add(&data, record.clone()).unwrap();
        }
        assert_eq!(list(&data).len(), CAP);
        assert!(load(&data, &first.id).is_none());
        assert!(load(&data, "../settings").is_none());
        let newest = list(&data)[0].id.clone();
        assert!(delete(&data, &newest));
        assert_eq!(list(&data).len(), CAP - 1);
        clear(&data);
        assert!(list(&data).is_empty());
    }

    #[test]
    fn scans_kept_before_stage_2_read_every_package_can_still_be_read() {
        for (stored, verdict) in [
            (r#"{"kind":"safe"}"#, Verdict::NotFlagged(None)),
            (r#"{"kind":"cleared_by_stage2"}"#, Verdict::FlaggedByStage1),
            (r#"{"kind":"malicious"}"#, Verdict::Malicious),
            (
                r#"{"kind":"flagged_stage2_did_not_run","reason":"off"}"#,
                Verdict::FlaggedStage2DidNotRun("off".into()),
            ),
            (
                r#"{"kind":"failed","reason":"damaged"}"#,
                Verdict::Failed("damaged".into()),
            ),
        ] {
            let old: Verdict = serde_json::from_str(stored).unwrap();
            assert_eq!(old, verdict);
            let new = serde_json::to_string(&old).unwrap();
            assert_eq!(serde_json::from_str::<Verdict>(&new).unwrap(), verdict);
        }
    }
}
