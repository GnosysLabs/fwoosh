//! Where the window goes when it is dismissed: the Windows tray or the taskbar.

use super::*;

#[derive(Serialize)]
pub struct WindowSettingsDto {
    /// Whether this platform can hide the window in the tray at all.
    pub tray_supported: bool,
    pub keep_on_taskbar: bool,
}

#[tauri::command]
pub async fn window_settings(state: State<'_, Arc<AppState>>) -> Result<WindowSettingsDto, String> {
    Ok(WindowSettingsDto {
        tray_supported: cfg!(target_os = "windows"),
        keep_on_taskbar: state.settings.lock().await.keep_on_taskbar,
    })
}

#[tauri::command]
pub async fn set_keep_on_taskbar(
    state: State<'_, Arc<AppState>>,
    keep: bool,
) -> Result<(), String> {
    state.settings.lock().await.keep_on_taskbar = keep;
    persist_settings(state.inner()).await
}

/// What dismissing the window should do.
#[cfg(any(target_os = "windows", test))]
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Dismissal {
    Minimize,
    HideToTray { show_tip: bool },
}

/// Decide how to dismiss the window, and record the tip as shown when this is
/// the first time it goes to the tray.
#[cfg(any(target_os = "windows", test))]
pub(super) fn next_dismissal(settings: &mut AppSettings) -> Dismissal {
    if settings.keep_on_taskbar {
        return Dismissal::Minimize;
    }
    Dismissal::HideToTray {
        show_tip: !std::mem::replace(&mut settings.tray_tip_shown, true),
    }
}

/// Send the window to the tray or the taskbar, whichever the person chose.
/// Also used at startup, when the window hasn't been shown yet.
#[cfg(target_os = "windows")]
pub fn dismiss(app: &tauri::AppHandle, win: tauri::WebviewWindow) {
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        let state = app.state::<Arc<AppState>>().inner().clone();
        let dismissal = next_dismissal(&mut *state.settings.lock().await);
        match dismissal {
            Dismissal::Minimize => {
                let _ = win.minimize();
                // Does nothing unless the window is still hidden from startup.
                let _ = win.show();
            }
            Dismissal::HideToTray { show_tip } => {
                let _ = win.hide();
                if show_tip {
                    if let Err(e) = show_notification(
                        &app,
                        "Fwoosh is still running here",
                        "Click its icon near the clock to open it. It may be behind the ^ arrow.",
                    ) {
                        eprintln!("[tray] could not show the tip: {e}");
                    }
                    if let Err(e) = persist_settings(&state).await {
                        eprintln!("[tray] could not save that the tip was shown: {e}");
                    }
                }
            }
        }
    });
}

/// The app's identity when it runs from its Store (MSIX) package.
#[cfg(target_os = "windows")]
pub(super) fn packaged_app_id() -> Option<String> {
    use windows::core::PWSTR;
    use windows::Win32::Foundation::ERROR_SUCCESS;
    use windows::Win32::Storage::Packaging::Appx::{
        GetCurrentApplicationUserModelId, APPLICATION_USER_MODEL_ID_MAX_LENGTH,
    };

    let mut buffer = [0u16; APPLICATION_USER_MODEL_ID_MAX_LENGTH as usize + 1];
    let mut len = buffer.len() as u32;
    // SAFETY: `len` holds the capacity of `buffer`, and both outlive the call.
    let result =
        unsafe { GetCurrentApplicationUserModelId(&mut len, Some(PWSTR(buffer.as_mut_ptr()))) };
    if result != ERROR_SUCCESS {
        return None;
    }
    // `len` counts the terminating null.
    let id = buffer.get(..(len as usize).checked_sub(1)?)?;
    String::from_utf16(id).ok()
}
