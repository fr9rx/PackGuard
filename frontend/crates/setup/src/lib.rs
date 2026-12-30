use std::{ffi::OsStr, path::PathBuf};

use anyhow::Result;
use windows::{
    Win32::{
        System::{Com::CoTaskMemFree, LibraryLoader::GetModuleHandleW},
        UI::{
            Controls::{
                TASKDIALOG_BUTTON, TASKDIALOG_FLAGS, TASKDIALOGCONFIG, TASKDIALOGCONFIG_0,
                TDF_ALLOW_DIALOG_CANCELLATION, TDF_VERIFICATION_FLAG_CHECKED, TaskDialogIndirect,
            },
            Shell::{
                FOLDERID_Desktop, FOLDERID_LocalAppData, FOLDERID_Programs,
                FOLDERID_UserProgramFiles, KF_FLAG_CREATE, SHGetKnownFolderPath,
            },
        },
    },
    core::{BOOL, GUID, HSTRING, PCWSTR},
};

pub const APP: &str = "packguard-app.exe";
pub const CORE: &str = "packguard.exe";
pub const MODELS: [&str; 3] = [
    "packguard.model",
    "light-malware.model",
    "light-harmless.model",
];
pub const UNINSTALL: &str = "uninstall.exe";
pub const UNINSTALL_KEYS: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall";
pub const KEY_NAME: &str = "PackGuard";

/// Where the installer puts things, and where the app keeps its data.
pub struct Places {
    pub folder: PathBuf,
    pub start_menu: PathBuf,
    pub desktop: PathBuf,
    pub data: PathBuf,
}

impl Places {
    /// Asks Windows for the folders of the current user.
    pub fn find() -> Result<Self> {
        Ok(Self {
            folder: known_folder(&FOLDERID_UserProgramFiles)?.join("PackGuard"),
            start_menu: known_folder(&FOLDERID_Programs)?.join("PackGuard.lnk"),
            desktop: known_folder(&FOLDERID_Desktop)?.join("PackGuard.lnk"),
            data: known_folder(&FOLDERID_LocalAppData)?.join("PackGuard"),
        })
    }
}

/// Returns the path of a folder that Windows knows. Windows returns a string that ends in zero, which is copied and
/// then freed once.
fn known_folder(id: &GUID) -> Result<PathBuf> {
    unsafe {
        let path = SHGetKnownFolderPath(id, KF_FLAG_CREATE, None)?;
        let folder = path.to_hstring().to_os_string();
        CoTaskMemFree(Some(path.0.cast()));
        Ok(folder.into())
    }
}

/// Returns whether the program was started with this argument.
pub fn has_argument(wanted: &str) -> bool {
    std::env::args_os().any(|argument| argument == OsStr::new(wanted))
}

/// Returns whether nothing may be asked or shown.
pub fn is_quiet() -> bool {
    has_argument("--quiet")
}

/// What was pressed in a box, and whether its checkbox was ticked.
pub struct Answer {
    pub is_yes: bool,
    pub is_checked: bool,
}

/// Shows a box with a `yes` button (if any), a `no` button and a checkbox (if any), given as its text and whether it
/// starts ticked. Esc and the close button count as `no`. Every string and the button list live until the box has
/// closed, which is what makes the call into Windows sound; icon number 1 is the one in the exe file.
pub fn ask(
    title: &str,
    text: &str,
    yes: Option<&str>,
    no: &str,
    checkbox: Option<(&str, bool)>,
) -> Result<Answer> {
    const YES: i32 = 100;
    const NO: i32 = 2;
    let (title, text, no) = (HSTRING::from(title), HSTRING::from(text), HSTRING::from(no));
    let yes = yes.map(HSTRING::from);
    let ticked = checkbox.is_some_and(|(_, ticked)| ticked);
    let checkbox = checkbox.map(|(text, _)| HSTRING::from(text));
    let window_title = HSTRING::from("PackGuard");
    let mut buttons = Vec::new();
    if let Some(yes) = &yes {
        buttons.push(TASKDIALOG_BUTTON {
            nButtonID: YES,
            pszButtonText: PCWSTR(yes.as_ptr()),
        });
    }
    buttons.push(TASKDIALOG_BUTTON {
        nButtonID: NO,
        pszButtonText: PCWSTR(no.as_ptr()),
    });
    let mut pressed = 0;
    let mut checked = BOOL(0);
    unsafe {
        let config = TASKDIALOGCONFIG {
            cbSize: size_of::<TASKDIALOGCONFIG>() as u32,
            hInstance: GetModuleHandleW(None)?.into(),
            dwFlags: TDF_ALLOW_DIALOG_CANCELLATION
                | if ticked {
                    TDF_VERIFICATION_FLAG_CHECKED
                } else {
                    TASKDIALOG_FLAGS(0)
                },
            pszWindowTitle: PCWSTR(window_title.as_ptr()),
            Anonymous1: TASKDIALOGCONFIG_0 {
                pszMainIcon: PCWSTR(std::ptr::without_provenance(1)),
            },
            pszMainInstruction: PCWSTR(title.as_ptr()),
            pszContent: PCWSTR(text.as_ptr()),
            cButtons: buttons.len() as u32,
            pButtons: buttons.as_ptr(),
            pszVerificationText: checkbox
                .as_ref()
                .map_or(PCWSTR::null(), |text| PCWSTR(text.as_ptr())),
            ..Default::default()
        };
        TaskDialogIndirect(&config, Some(&mut pressed), None, Some(&mut checked))?;
    }
    Ok(Answer {
        is_yes: pressed == YES,
        is_checked: checked.as_bool(),
    })
}

/// Shows what went wrong, if anything did, unless the program must stay quiet.
pub fn report(result: Result<()>, title: &str) -> Result<()> {
    if let Err(error) = &result
        && !is_quiet()
    {
        ask(title, &format!("{error:#}"), None, "Close", None)?;
    }
    result
}
