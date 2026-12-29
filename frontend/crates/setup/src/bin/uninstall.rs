#![windows_subsystem = "windows"]

use std::{env, fs, io::ErrorKind, path::Path, process};

use anyhow::{Context as _, Result};
use packguard_setup::{
    APP, CORE, KEY_NAME, MODELS, Places, UNINSTALL, UNINSTALL_KEYS, ask, has_argument, is_quiet,
    report,
};
use windows_registry::CURRENT_USER;

const DATA_FOLDERS: [&str; 3] = ["history", "stage2", "downloads"];
const DATA_FILES: [&str; 1] = ["settings.json"];

/// Removes what the installer made. `--quiet` asks nothing; with it, `--remove-data` also removes the app's data.
fn main() -> Result<()> {
    report(run(), "PackGuard couldn't be removed")
}

/// Asks, then removes the programs first, because that is what fails while PackGuard is open: then nothing is gone
/// yet. A running program cannot be deleted but can move, so the uninstaller itself goes to the temp folder, which
/// Windows clears. When that is on another drive it stays, and the last box says so. Only an empty folder goes, as
/// anything else in it is not ours.
fn run() -> Result<()> {
    let places = Places::find()?;
    let mut with_data = has_argument("--remove-data");
    if !is_quiet() {
        let answer = ask(
            "Remove PackGuard?",
            "Your projects stay as they are. Reference zips are never removed.",
            Some("Remove"),
            "Cancel",
            Some((
                "Also remove past scans, settings and the Stage 2 files",
                false,
            )),
        )?;
        if !answer.is_yes {
            return Ok(());
        }
        with_data = answer.is_checked;
    }
    for name in [APP, CORE].into_iter().chain(MODELS) {
        remove(&places.folder.join(name))
            .context("Close PackGuard if it's open, then try again")?;
    }
    remove(&places.start_menu)?;
    remove(&places.desktop)?;
    if with_data {
        remove_data(&places.data)?;
    }

    let temp = env::temp_dir();
    env::set_current_dir(&temp)?;
    let old = temp.join(format!("packguard-uninstall-{}.exe", process::id()));
    let is_moved = fs::rename(places.folder.join(UNINSTALL), old).is_ok();
    let _ = fs::remove_dir(&places.folder);
    CURRENT_USER
        .open(UNINSTALL_KEYS)?
        .remove_tree(KEY_NAME)
        .context("PackGuard couldn't be taken off the list of apps")?;
    if !is_quiet() {
        let rest = if is_moved {
            String::new()
        } else {
            format!(
                "Only this uninstaller is left. You can delete the folder {}.",
                places.folder.display()
            )
        };
        ask("PackGuard is removed", &rest, None, "Close", None)?;
    }
    Ok(())
}

/// Removes the folders and files the app made in its data folder, and the folder when nothing else is in it.
fn remove_data(data: &Path) -> Result<()> {
    for name in DATA_FOLDERS {
        let folder = data.join(name);
        match fs::remove_dir_all(&folder) {
            Err(error) if error.kind() != ErrorKind::NotFound => {
                return Err(error)
                    .with_context(|| format!("{} couldn't be removed", folder.display()));
            }
            _ => {}
        }
    }
    for name in DATA_FILES {
        remove(&data.join(name))?;
    }
    let _ = fs::remove_dir(data);
    Ok(())
}

/// Removes a file if it is there.
fn remove(file: &Path) -> Result<()> {
    match fs::remove_file(file) {
        Err(error) if error.kind() != ErrorKind::NotFound => {
            Err(error).with_context(|| format!("{} couldn't be removed", file.display()))
        }
        _ => Ok(()),
    }
}
