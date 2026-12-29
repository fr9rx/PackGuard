#![windows_subsystem = "windows"]

use std::{fs, path::Path, process::Command};

use anyhow::{Context as _, Result, ensure};
use packguard_setup::{
    APP, CORE, KEY_NAME, MODELS, Places, UNINSTALL, UNINSTALL_KEYS, ask, has_argument, is_quiet,
    report,
};
use windows::{
    Win32::{
        System::Com::{
            CLSCTX_INPROC_SERVER, COINIT_APARTMENTTHREADED, CoCreateInstance, CoInitializeEx,
            IPersistFile,
        },
        UI::Shell::{IShellLinkW, ShellLink},
    },
    core::{HSTRING, Interface as _},
};
use windows_registry::CURRENT_USER;

static PROGRAMS: [(&str, &[u8]); 6] = [
    (APP, include_bytes!(env!("PACKGUARD_APP_FILE"))),
    (CORE, include_bytes!(env!("PACKGUARD_CORE_FILE"))),
    (MODELS[0], include_bytes!(env!("PACKGUARD_MODEL_FILE"))),
    (
        MODELS[1],
        include_bytes!(env!("PACKGUARD_LIGHT_MALWARE_FILE")),
    ),
    (
        MODELS[2],
        include_bytes!(env!("PACKGUARD_LIGHT_HARMLESS_FILE")),
    ),
    (UNINSTALL, include_bytes!(env!("PACKGUARD_UNINSTALL_FILE"))),
];
const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Installs PackGuard for the current user, so Windows does not ask for an administrator. `--quiet` asks nothing;
/// with it, `--no-desktop` leaves out the shortcut on the desktop.
fn main() -> Result<()> {
    report(run(), "PackGuard couldn't be installed")
}

/// Asks, installs and offers to open the app.
fn run() -> Result<()> {
    ensure!(
        PROGRAMS.iter().all(|(_, bytes)| !bytes.is_empty()),
        "This installer is empty. Make it with frontend/scripts/build-installer.ps1."
    );
    let places = Places::find()?;
    let mut on_desktop = !has_argument("--no-desktop");
    if !is_quiet() {
        let answer = ask(
            &format!("Install PackGuard {VERSION}?"),
            &format!(
                "It goes in {} and in the Start menu, for your account only.",
                places.folder.display()
            ),
            Some("Install"),
            "Cancel",
            Some(("Put a shortcut on the desktop", true)),
        )?;
        if !answer.is_yes {
            return Ok(());
        }
        on_desktop = answer.is_checked;
    }
    install(&places, on_desktop)?;
    if !is_quiet() {
        let answer = ask(
            "PackGuard is installed",
            "You can find it in the Start menu.",
            Some("Open PackGuard"),
            "Close",
            None,
        )?;
        if answer.is_yes {
            Command::new(places.folder.join(APP))
                .spawn()
                .context("PackGuard couldn't be opened")?;
        }
    }
    Ok(())
}

/// Writes the programs with the scanner's model files, the shortcuts and the entry in Windows' list of apps. COM is started once, before its only
/// use on this thread.
fn install(places: &Places, on_desktop: bool) -> Result<()> {
    let folder = &places.folder;
    fs::create_dir_all(folder).with_context(|| format!("{} couldn't be made", folder.display()))?;
    for (name, bytes) in PROGRAMS {
        replace(&folder.join(name), bytes)
            .context("Close PackGuard if it's open, then try again")?;
    }

    unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED).ok()? };
    let app = folder.join(APP);
    make_shortcut(&places.start_menu, &app)?;
    if on_desktop {
        make_shortcut(&places.desktop, &app)?;
    }

    let command = format!("\"{}\"", folder.join(UNINSTALL).display());
    let key = CURRENT_USER.create(format!(r"{UNINSTALL_KEYS}\{KEY_NAME}"))?;
    key.set_string("DisplayName", "PackGuard")?;
    key.set_string("DisplayVersion", VERSION)?;
    key.set_string("Publisher", "PackGuard")?;
    key.set_string("DisplayIcon", app.display().to_string())?;
    key.set_string("InstallLocation", folder.display().to_string())?;
    key.set_string("UninstallString", &command)?;
    key.set_string("QuietUninstallString", format!("{command} --quiet"))?;
    let size: usize = PROGRAMS.iter().map(|(_, bytes)| bytes.len()).sum();
    key.set_u32("EstimatedSize", (size / 1024) as u32)?;
    key.set_u32("NoModify", 1)?;
    key.set_u32("NoRepair", 1)?;
    Ok(())
}

/// Writes a file beside its place first, so that a failure never leaves half a program behind. The first error is
/// the one to show.
fn replace(file: &Path, bytes: &[u8]) -> Result<()> {
    let new = file.with_extension("new");
    let result = fs::write(&new, bytes).and_then(|()| fs::rename(&new, file));
    if result.is_err() {
        let _ = fs::remove_file(&new);
    }
    result.with_context(|| format!("{} couldn't be written", file.display()))
}

/// Makes a shortcut to the app. COM is ready on this thread, and the strings outlive the calls that read them.
fn make_shortcut(shortcut: &Path, app: &Path) -> Result<()> {
    unsafe {
        let link: IShellLinkW = CoCreateInstance(&ShellLink, None, CLSCTX_INPROC_SERVER)?;
        link.SetPath(&HSTRING::from(app))?;
        link.SetDescription(&HSTRING::from("Finds malicious npm packages"))?;
        link.cast::<IPersistFile>()?
            .Save(&HSTRING::from(shortcut), true)
            .with_context(|| format!("{} couldn't be made", shortcut.display()))
    }
}
