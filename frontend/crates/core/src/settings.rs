use crate::options::{LightOptions, ScanOptions};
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
    pub light: LightOptions,
}

impl Default for Settings {
    /// Known mode, the full set, Stage 2 on and motion as Windows says.
    fn default() -> Self {
        Settings {
            options: ScanOptions::default(),
            references: ReferenceSet::default(),
            stage2: true,
            reduced_motion: None,
            light: LightOptions::default(),
        }
    }
}

/// Reads settings. A file from before the count model, its code shapes, install tracing, the count model of install
/// commands, the readable fixed names or the points for telling words does not name them: they then get the default of
/// the stored mode, not the one of known mode. Code shapes without the count model are switched off.
fn read(text: &str) -> Option<Settings> {
    let stored: serde_json::Value = serde_json::from_str(text).ok()?;
    let is_named = |name: &str| stored.pointer(&format!("/options/{name}")).is_some();
    let names = [
        "count_model",
        "grammar",
        "trace",
        "script_model",
        "fixed_names",
        "word_points",
    ]
    .map(is_named);
    let mut settings: Settings = serde_json::from_value(stored).ok()?;
    let base = ScanOptions::for_mode(settings.options.mode);
    let options = &mut settings.options;
    let switches = [
        (&mut options.count_model, base.count_model),
        (&mut options.grammar, base.grammar),
        (&mut options.trace, base.trace),
        (&mut options.script_model, base.script_model),
        (&mut options.fixed_names, base.fixed_names),
        (&mut options.word_points, base.word_points),
    ];
    for ((switch, default), is_named) in switches.into_iter().zip(names) {
        if !is_named {
            *switch = default;
        }
    }
    settings.options.grammar &= settings.options.count_model;
    Some(settings)
}

/// The stored settings; a missing or damaged file gives the defaults.
pub fn load(data_dir: &Path) -> Settings {
    fs::read_to_string(data_dir.join(FILE))
        .ok()
        .and_then(|text| read(&text))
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
    use crate::options::{LightView, Mode};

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

    #[test]
    fn settings_from_before_light_mode_load_and_the_new_ones_survive_a_restart() {
        let old = r#"{"options": {"mode": "known", "threshold": 0.6}, "stage2": false}"#;
        let settings = read(old).unwrap();
        assert_eq!(settings.options.mode, Mode::Known);
        assert_eq!(settings.options.threshold, 0.6);
        assert_eq!(settings.options.malware_model, None);
        assert_eq!(settings.light, LightOptions::default());
        let single = r#"{"options": {"mode": "light", "model": "C:/models/one.model"}}"#;
        let single = read(single).unwrap();
        assert_eq!(single.options.harmless_model, None);
        let data = crate::scratch("settings_light");
        let mut settings = settings;
        settings.options.set_mode(Mode::Light);
        settings.options.malware_model = Some("C:/models/my-malware.model".into());
        settings.options.harmless_model = Some("C:/models/my-harmless.model".into());
        settings.options.false_alarms = 0.5;
        settings.light.view = LightView::Raw;
        settings.light.order = Some(5);
        settings.light.malware = vec!["C:/packages/bad".into()];
        save(&data, &settings).unwrap();
        assert_eq!(load(&data), settings);
    }

    #[test]
    fn settings_from_before_the_count_model_get_the_default_of_their_mode() {
        for (mode, on) in [("known", true), ("new", false)] {
            let old = format!(r#"{{"options": {{"mode": "{mode}"}}, "stage2": false}}"#);
            let settings = read(&old).unwrap();
            assert_eq!(settings.options.count_model, on, "{mode}");
            assert!(!settings.stage2);
        }
        let kept = r#"{"options": {"mode": "new", "count_model": true}}"#;
        assert!(read(kept).unwrap().options.count_model);
    }

    #[test]
    fn settings_from_before_the_code_shapes_get_the_default_of_their_mode() {
        for mode in [Mode::Known, Mode::New] {
            let name = serde_json::to_string(&mode).unwrap();
            let old = format!(r#"{{"options": {{"mode": {name}}}}}"#);
            let base = ScanOptions::for_mode(mode);
            let options = read(&old).unwrap().options;
            assert_eq!(options.grammar, base.grammar, "{name}");
            assert_eq!(options.trace, base.trace, "{name}");
            assert_eq!(options.script_model, base.script_model, "{name}");
            assert_eq!(options.fixed_names, base.fixed_names, "{name}");
            assert_eq!(options.word_points, base.word_points, "{name}");
            for on in [false, true] {
                let kept = format!(
                    r#"{{"options": {{"mode": {name}, "fixed_names": {on}, "word_points": {on}}}}}"#
                );
                let options = read(&kept).unwrap().options;
                assert_eq!((options.fixed_names, options.word_points), (on, on));
            }
            let off = format!(r#"{{"options": {{"mode": {name}, "count_model": false}}}}"#);
            assert!(!read(&off).unwrap().options.grammar, "{name}");
        }
        let kept = r#"{"options": {"mode": "new", "count_model": true, "grammar": true}}"#;
        assert!(read(kept).unwrap().options.grammar);
        let both = r#"{"options": {"mode": "new", "trace": true, "script_model": true}}"#;
        let options = read(both).unwrap().options;
        assert!(options.trace && options.script_model);
        let pair = r#"{"options": {"mode": "known", "count_model": false, "grammar": true}}"#;
        let repaired = read(pair).unwrap().options;
        assert!(!repaired.grammar && !repaired.count_model);
    }
}
