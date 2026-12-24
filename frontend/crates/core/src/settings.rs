use crate::options::ScanOptions;
use crate::references::ReferenceSet;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

const FILE: &str = "settings.json";

/// What the app remembers between runs.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub options: ScanOptions,
    pub references: ReferenceSet,
    pub stage2: bool,
    pub reduced_motion: Option<bool>,
}

impl Default for Settings {
    /// Known mode, the full set, Stage 2 on and motion as Windows says.
    fn default() -> Self {
        Settings {
            options: ScanOptions::default(),
            references: ReferenceSet::default(),
            stage2: true,
            reduced_motion: None,
        }
    }
}

/// The stored settings; a missing or damaged file gives the defaults.
pub fn load(data_dir: &Path) -> Settings {
    fs::read_to_string(data_dir.join(FILE))
        .ok()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

/// Whether settings were ever stored in this folder.
pub fn are_stored(data_dir: &Path) -> bool {
    data_dir.join(FILE).is_file()
}

/// Stores the settings, replacing the file in one step.
pub fn save(data_dir: &Path, settings: &Settings) -> Result<(), String> {
    let fail = |e: std::io::Error| format!("The settings could not be saved: {e}");
    fs::create_dir_all(data_dir).map_err(fail)?;
    let text = serde_json::to_string_pretty(settings).map_err(|e| e.to_string())?;
    let partial = data_dir.join("settings.partial");
    fs::write(&partial, text).map_err(fail)?;
    fs::rename(partial, data_dir.join(FILE)).map_err(fail)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_damaged_and_saved_settings() {
        let data = crate::scratch("settings_round");
        assert_eq!(load(&data), Settings::default());
        assert!(!are_stored(&data));
        fs::create_dir_all(&data).unwrap();
        fs::write(data.join(FILE), "not json").unwrap();
        assert_eq!(load(&data), Settings::default());
        let mut settings = Settings {
            stage2: false,
            references: ReferenceSet::Half,
            ..Default::default()
        };
        settings.options.threshold = 0.6;
        save(&data, &settings).unwrap();
        assert_eq!(load(&data), settings);
        assert!(are_stored(&data));
    }
}
