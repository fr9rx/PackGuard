use std::env;
use std::path::{Path, PathBuf};

/// The app's data folder: `PACKGUARD_DATA` when set, else `%LOCALAPPDATA%\PackGuard`.
pub fn data_dir() -> PathBuf {
    if let Some(dir) = env::var_os("PACKGUARD_DATA").filter(|v| !v.is_empty()) {
        return PathBuf::from(dir);
    }
    let base = env::var_os("LOCALAPPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(env::temp_dir);
    base.join("PackGuard")
}

/// Finds `packguard.exe`: `PACKGUARD_EXE`, then next to this program, then
/// `build/packguard.exe` of a checkout above this program or the current folder.
pub fn scanner_exe() -> Option<PathBuf> {
    if let Some(path) = env::var_os("PACKGUARD_EXE").map(PathBuf::from)
        && path.is_file()
    {
        return Some(path);
    }
    let beside = env::current_exe()
        .ok()
        .and_then(|exe| Some(exe.parent()?.join("packguard.exe")));
    beside
        .filter(|p| p.is_file())
        .or_else(|| find_upwards("build/packguard.exe").filter(|p| p.is_file()))
}

/// Returns the malware file and the harmless file for light mode that come with the scanner `exe`, each if it is there.
pub fn shipped_light_files(exe: &Path) -> [Option<PathBuf>; 2] {
    ["light-malware.model", "light-harmless.model"]
        .map(|name| Some(exe.with_file_name(name)).filter(|file| file.is_file()))
}

/// Looks for `relative` in every folder above this program and above the current folder.
pub fn find_upwards(relative: &str) -> Option<PathBuf> {
    let starts = [env::current_exe().ok(), env::current_dir().ok()];
    starts
        .iter()
        .flatten()
        .flat_map(|start| start.ancestors())
        .map(|dir: &Path| dir.join(relative))
        .find(|path| path.exists())
}
