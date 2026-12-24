use crate::paths;
use serde::{Deserialize, Serialize};
use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};

pub const FULL_NEEDS_BYTES: u64 = 1_600_000_000;
pub const HALF_NEEDS_BYTES: u64 = 900_000_000;
pub const STAGE2_NEEDS_BYTES: u64 = 1_000_000_000;

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "set", rename_all = "lowercase")]
pub enum ReferenceSet {
    #[default]
    Full,
    Half,
    Custom {
        malware: Vec<PathBuf>,
        benign: Vec<PathBuf>,
        #[serde(default)]
        password: Option<String>,
    },
}

/// The zips and folders a choice stands for on this PC.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolved {
    pub malware: Vec<PathBuf>,
    pub benign: Vec<PathBuf>,
    pub password: Option<String>,
}

impl Resolved {
    /// The `--ref-zip` and `--benign-zip` arguments, benign ones only with
    /// `benign_check`, and `--zip-password` when one was given.
    pub fn args(&self, benign_check: bool) -> Vec<OsString> {
        let mut args = Vec::new();
        if let Some(password) = self.password.as_ref().filter(|p| !p.is_empty()) {
            args.push("--zip-password".into());
            args.push(password.into());
        }
        for path in &self.malware {
            args.push("--ref-zip".into());
            args.push(path.into());
        }
        for path in self.benign.iter().filter(|_| benign_check) {
            args.push("--benign-zip".into());
            args.push(path.into());
        }
        args
    }
}

/// Whether `dir` directly holds a zip file.
fn has_zip(dir: &Path) -> bool {
    fs::read_dir(dir).is_ok_and(|entries| {
        entries.flatten().any(|e| {
            e.path()
                .extension()
                .is_some_and(|x| x.eq_ignore_ascii_case("zip"))
        })
    })
}

/// Where the offered sets are looked for: `data_dir/references`, then `build/references` of a checkout.
pub fn folders(data_dir: &Path) -> Vec<PathBuf> {
    let mut folders = vec![data_dir.join("references")];
    folders.extend(paths::find_upwards("build/references"));
    folders
}

/// The first folder of `folders` that holds malware zips for the set named `name`.
fn find(folders: &[PathBuf], name: &str) -> Option<Resolved> {
    folders.iter().find_map(|folder| {
        let set = folder.join(name);
        let malware = set.join("malware");
        let benign = set.join("benign");
        has_zip(&malware).then(|| Resolved {
            malware: vec![malware],
            benign: if has_zip(&benign) {
                vec![benign]
            } else {
                Vec::new()
            },
            password: None,
        })
    })
}

impl ReferenceSet {
    /// The paths of this choice, searched in `folders`, or why it cannot be used.
    pub fn resolve(&self, folders: &[PathBuf]) -> Result<Resolved, String> {
        match self {
            ReferenceSet::Full => find(folders, "full")
                .ok_or_else(|| "The full reference set is not on this PC.".into()),
            ReferenceSet::Half => find(folders, "half")
                .ok_or_else(|| "The half reference set is not on this PC.".into()),
            ReferenceSet::Custom {
                malware,
                benign,
                password,
            } => {
                if malware.is_empty() {
                    return Err("Choose at least one malware zip or folder.".into());
                }
                if let Some(gone) = malware.iter().chain(benign).find(|p| !p.exists()) {
                    return Err(format!("{} is not there.", gone.display()));
                }
                Ok(Resolved {
                    malware: malware.clone(),
                    benign: benign.clone(),
                    password: password.clone(),
                })
            }
        }
    }

    /// A short name for lists and history.
    pub fn label(&self) -> String {
        match self {
            ReferenceSet::Full => "full".into(),
            ReferenceSet::Half => "half".into(),
            ReferenceSet::Custom {
                malware, benign, ..
            } => format!(
                "custom ({} malware, {} benign paths)",
                malware.len(),
                benign.len()
            ),
        }
    }
}

/// Physical memory that is free right now, in bytes; `None` when Windows does not say.
/// The unsafe call gets a struct whose length field is set, as it requires.
pub fn free_memory() -> Option<u64> {
    #[cfg(windows)]
    {
        use windows::Win32::System::SystemInformation::{GlobalMemoryStatusEx, MEMORYSTATUSEX};
        let mut status = MEMORYSTATUSEX {
            dwLength: size_of::<MEMORYSTATUSEX>() as u32,
            ..Default::default()
        };
        unsafe { GlobalMemoryStatusEx(&mut status).ok()? };
        Some(status.ullAvailPhys)
    }
    #[cfg(not(windows))]
    None
}

/// Which offered sets are there, the free memory and which set to take.
#[derive(Clone, Debug)]
pub struct Offer {
    pub full: bool,
    pub half: bool,
    pub free_bytes: Option<u64>,
    pub suggested: Option<ReferenceSet>,
    pub note: String,
}

/// Chooses the set to suggest for the sets present and the free memory, of which Stage 2 needs a part when it runs.
fn suggest(full: bool, half: bool, stage2: bool, free_bytes: Option<u64>) -> Offer {
    let spare = if stage2 { STAGE2_NEEDS_BYTES } else { 0 };
    let free = free_bytes.map_or(u64::MAX, |free| free.saturating_sub(spare));
    let suggested = if full && (free >= FULL_NEEDS_BYTES || !half) {
        Some(ReferenceSet::Full)
    } else if half {
        Some(ReferenceSet::Half)
    } else {
        None
    };
    let note = match suggested {
        None => "No reference set is on this PC. Choose zip files or folders yourself.",
        Some(ReferenceSet::Full) if free < FULL_NEEDS_BYTES => {
            "The full set needs about 1.6 GB, and Stage 2 up to 1 GB. Less is free, so scans may be slow or fail."
        }
        Some(ReferenceSet::Full) => "There is memory for the full set, which catches the most.",
        Some(_) if !full => "Only the half set is here. It catches less than the full set.",
        Some(_) => "Memory is short for the full set. The half set catches less.",
    };
    Offer {
        full,
        half,
        free_bytes,
        suggested,
        note: note.into(),
    }
}

/// Looks at the folders and the memory and says what to take, with or without Stage 2 running beside it.
pub fn offer(folders: &[PathBuf], stage2: bool) -> Offer {
    suggest(
        find(folders, "full").is_some(),
        find(folders, "half").is_some(),
        stage2,
        free_memory(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_needs_cover_the_measured_peaks() {
        assert_eq!(HALF_NEEDS_BYTES, 900_000_000);
        assert_eq!(FULL_NEEDS_BYTES, 1_600_000_000);
        for (needs, peak_mib) in [
            (HALF_NEEDS_BYTES, 556),
            (FULL_NEEDS_BYTES, 1403),
            (STAGE2_NEEDS_BYTES, 904),
        ] {
            assert!(needs > peak_mib << 20);
        }
    }

    #[test]
    fn sets_are_found_and_suggested_by_memory() {
        let root = crate::scratch("references_sets");
        for dir in ["half/malware", "half/benign", "full/malware"] {
            fs::create_dir_all(root.join(dir)).unwrap();
        }
        fs::write(root.join("half/malware/a.zip"), "").unwrap();
        fs::write(root.join("half/benign/a.ZIP"), "").unwrap();
        let folders = [root.clone()];
        let half = ReferenceSet::Half.resolve(&folders).unwrap();
        assert_eq!(half.benign.len(), 1);
        assert_eq!(half.args(false).len(), 2);
        assert_eq!(half.args(true).len(), 4);
        assert!(ReferenceSet::Full.resolve(&folders).is_err());
        for (stage2, enough) in [
            (false, FULL_NEEDS_BYTES),
            (true, FULL_NEEDS_BYTES + STAGE2_NEEDS_BYTES),
        ] {
            let both = |free| suggest(true, true, stage2, Some(free)).suggested;
            assert_eq!(both(enough), Some(ReferenceSet::Full));
            assert_eq!(both(enough - 1), Some(ReferenceSet::Half));
        }
        assert_eq!(suggest(false, false, true, None).suggested, None);
        assert!(free_memory().is_some_and(|free| free > 0));
    }

    #[test]
    fn a_zip_password_reaches_the_scanner_and_old_settings_still_load() {
        let zip = crate::scratch("references_password").join("a.zip");
        fs::create_dir_all(zip.parent().unwrap()).unwrap();
        fs::write(&zip, "").unwrap();
        let text = serde_json::json!({"set": "custom", "malware": [zip], "benign": []});
        let mut set: ReferenceSet = serde_json::from_value(text).unwrap();
        let args = |set: &ReferenceSet| set.resolve(&[]).unwrap().args(false);
        assert!(!args(&set).contains(&"--zip-password".into()));
        if let ReferenceSet::Custom { password, .. } = &mut set {
            *password = Some("other secret".into());
        }
        let args = args(&set);
        assert_eq!(
            args[..2],
            ["--zip-password", "other secret"].map(OsString::from)
        );
        assert!(!set.label().contains("secret"));
    }
}
