pub mod commands;
pub mod crypto;
pub mod fsutil;
pub mod keychain;
pub mod link;
pub mod network;
pub mod ntfy;
pub mod pairing;
pub mod pq;
pub mod roster;
pub mod store;
#[cfg(any(target_os = "windows", target_os = "macos"))]
mod edge;

use commands::AppState;
use std::sync::Arc;
use tauri::{Emitter, Manager};

#[cfg(desktop)]
use std::path::PathBuf;
#[cfg(all(desktop, not(target_os = "macos")))]
use tauri::{
    menu::{Menu, MenuItem},
    tray::TrayIconBuilder,
};
#[cfg(desktop)]
use tauri::{DragDropEvent, WebviewEvent, WindowEvent};
#[cfg(desktop)]
use tauri_plugin_global_shortcut::{Code, Modifiers, Shortcut, ShortcutState};

#[cfg(desktop)]
/// Toggle the popup window: show + focus, or dismiss if already visible.
fn toggle_popup(app: &tauri::AppHandle) {
    if let Some(win) = app.get_webview_window("main") {
        let visible = win.is_visible().unwrap_or(false);
        let minimized = win.is_minimized().unwrap_or(false);
        let focused = win.is_focused().unwrap_or(false);

        if visible && !minimized && focused {
            let _ = commands::dismiss_main_window(app.clone());
        } else {
            let _ = commands::reveal_main_window(app);
        }
    }
}

#[cfg(desktop)]
/// Show and focus the popup window.
fn show_popup(app: &tauri::AppHandle) {
    let _ = commands::reveal_main_window(app);
}

#[cfg(desktop)]
fn grant_dropped_paths(app: tauri::AppHandle, paths: &[PathBuf]) {
    let path = match paths {
        [path] => path.clone(),
        _ => {
            let _ = app.emit("file-drop-rejected", "Drop one file at a time");
            return;
        }
    };
    let state = app.state::<Arc<AppState>>().inner().clone();
    tauri::async_runtime::spawn(async move {
        match commands::grant_dropped_file(&state, path).await {
            Ok(grant) => {
                let _ = app.emit("file-drop-granted", grant);
            }
            Err(e) => {
                let _ = app.emit("file-drop-rejected", e);
            }
        }
    });
}

fn restart_relay_subscribers(app: &tauri::AppHandle) {
    let state = app.state::<Arc<AppState>>().inner().clone();
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        commands::restart_subscribers(&state, app).await;
    });
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    let builder = tauri::Builder::default();
    // Opening Fwoosh again (Start menu, a pinned icon) brings back the window
    // hidden in the tray rather than starting a second copy. This has to be
    // the first plugin. Debug builds skip it so they run beside an installed
    // Fwoosh.
    #[cfg(all(target_os = "windows", not(debug_assertions)))]
    let builder = builder.plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
        show_popup(app);
    }));
    let builder = builder
        .plugin(tauri_plugin_clipboard_manager::init())
        .plugin(tauri_plugin_notification::init())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_fs::init())
        .plugin(tauri_plugin_os::init());
    #[cfg(desktop)]
    let builder = builder.plugin(
        tauri_plugin_global_shortcut::Builder::new()
            .with_handler(move |app, _shortcut, event| {
                if event.state == ShortcutState::Pressed {
                    toggle_popup(app);
                }
            })
            .build(),
    );
    #[cfg(mobile)]
    let builder = builder.plugin(tauri_plugin_barcode_scanner::init());

    builder
        .setup(|app| {
            // Register the popup hotkey here rather than in the plugin
            // builder: if another app (or another Fwoosh install) already
            // holds Ctrl+Shift+V, keep running without it instead of
            // failing to start. The tray icon still opens the popup.
            #[cfg(desktop)]
            {
                use tauri_plugin_global_shortcut::GlobalShortcutExt;
                let shortcut =
                    Shortcut::new(Some(Modifiers::SHIFT | Modifiers::CONTROL), Code::KeyV);
                if let Err(err) = app.global_shortcut().register(shortcut) {
                    eprintln!("Ctrl+Shift+V is unavailable, continuing without it: {err}");
                }
            }

            // --- Load device keypairs + history DB key ---
            // Set the file-fallback dir for tests or explicit development
            // opt-in. Normal runs fail closed if OS credential storage fails.
            let app_data = app
                .path()
                .app_data_dir()
                .unwrap_or_else(|_| std::env::temp_dir());
            keychain::set_fallback_dir(app_data.clone());

            let (device, db_key) = keychain::load_or_create_core_secrets()
                .expect("failed to load app secrets (and no file fallback)");
            let db_path = app_data.join("history.db");
            let store =
                store::HistoryStore::open(&db_path, &db_key).expect("failed to open history store");

            let state = Arc::new(AppState::new(device, store));

            // Load settings and migrate the legacy single-room roster into the
            // named sync-group catalog. Each group keeps an independent,
            // verified roster chain under `groups/`.
            let legacy_roster_path = app_data.join("roster.bin");
            let groups_dir = app_data.join("groups");
            let settings_path = app_data.join("settings.json");
            #[cfg(target_os = "linux")]
            let is_first_launch = !settings_path.exists();
            if let Ok(mut gd) = state.groups_dir.try_lock() {
                *gd = Some(groups_dir.clone());
            }
            if let Ok(mut sp) = state.settings_path.try_lock() {
                *sp = Some(settings_path.clone());
            }
            let mut loaded_settings = commands::load_settings_with_secrets(&settings_path);
            if let Ok(mut invitations) = state.invitations.try_lock() {
                *invitations = commands::load_invitations_from_keychain();
            }
            if let Some((roster_path, verified)) = commands::prepare_sync_groups(
                &mut loaded_settings,
                &groups_dir,
                &legacy_roster_path,
            )
            .expect("failed to prepare sync groups")
            {
                if let Ok(mut rp) = state.roster_path.try_lock() {
                    *rp = Some(roster_path);
                }
                if let Some(verified) = verified {
                    if let Ok(mut r) = state.roster.try_lock() {
                        *r = Some(verified);
                    }
                }
            }
            commands::save_settings_with_secrets(&settings_path, &loaded_settings)
                .expect("failed to persist sync group settings");
            if let Some(active_group_id) = loaded_settings.active_sync_group_id.as_deref() {
                state
                    .store
                    .assign_legacy_group(active_group_id)
                    .expect("failed to migrate legacy clip history");
            }
            commands::register_relay_tokens(&loaded_settings);
            if let Some(active_group_id) = loaded_settings.active_sync_group_id.as_deref() {
                if let Some(relay) = loaded_settings
                    .sync_groups
                    .iter()
                    .find(|group| group.id == active_group_id)
                    .and_then(|group| group.relay.as_ref())
                {
                    if let Ok(mut base) = state.ntfy_base.try_lock() {
                        *base = relay.url.clone();
                    }
                }
            }
            if let Ok(mut settings) = state.settings.try_lock() {
                *settings = loaded_settings;
            }

            app.manage(state.clone());
            #[cfg(any(target_os = "windows", target_os = "macos"))]
            if let Err(error) = edge::install(app) {
                eprintln!("Desktop effects unavailable: {error}");
            }

            // On mobile, this same helper is called on `RunEvent::Resumed`.
            // It reconnects through the normal relay catch-up path without a
            // push provider or a second backend.
            restart_relay_subscribers(app.handle());
            tauri::async_runtime::spawn(commands::run_move_resender(state.clone()));

            #[cfg(all(desktop, not(target_os = "macos")))]
            {
                // --- Tray icon + menu ---
                let show_item = MenuItem::with_id(app, "show", "Show Fwoosh", true, None::<&str>)?;
                let quit_item = MenuItem::with_id(app, "quit", "Quit", true, None::<&str>)?;
                let menu = Menu::with_items(app, &[&show_item, &quit_item])?;
                let _tray = TrayIconBuilder::new()
                    // Bare arrows mark: reads better than the app tile at tray size.
                    .icon(tauri::image::Image::from_bytes(include_bytes!(
                        "../icons/tray.png"
                    ))?)
                    .menu(&menu)
                    // Let the click handler below open the popup; keep the menu
                    // accessible with a secondary click.
                    .show_menu_on_left_click(false)
                    .tooltip("Fwoosh")
                    .on_menu_event(|app, event| match event.id.as_ref() {
                        "show" => show_popup(app),
                        "quit" => app.exit(0),
                        _ => {}
                    })
                    .on_tray_icon_event(|tray, event| {
                        if let tauri::tray::TrayIconEvent::Click {
                            button: tauri::tray::MouseButton::Left,
                            button_state: tauri::tray::MouseButtonState::Up,
                            ..
                        } = event
                        {
                            toggle_popup(tray.app_handle());
                        }
                    })
                    .build(app)?;

                if let Some(win) = app.get_webview_window("main") {
                    // Fwoosh has no start at sign-in, so on Windows every
                    // launch is someone opening it: show the window. Straight
                    // to the tray would look like nothing happened.
                    #[cfg(target_os = "windows")]
                    {
                        let _ = win.set_shadow(false);
                        show_popup(app.handle());
                    }

                    // Linux shows the first launch and starts minimized after
                    // that.
                    #[cfg(target_os = "linux")]
                    if is_first_launch {
                        show_popup(app.handle());
                    } else {
                        let _ = win.minimize();
                        let _ = win.show();
                    }
                }
            }

            Ok(())
        })
        .on_window_event(|window, event| {
            #[cfg(desktop)]
            {
                if window.label() != "main" {
                    #[cfg(any(target_os = "windows", target_os = "macos"))]
                    if let WindowEvent::DragDrop(drag) = event {
                        edge::drag(window.app_handle(), drag);
                    }
                    return;
                }
                // Keep the process alive: Windows hides the popup in the tray
                // (or minimizes it, if the person prefers), others minimize.
                if let WindowEvent::CloseRequested { api, .. } = event {
                    api.prevent_close();
                    let _ = commands::dismiss_main_window(window.app_handle().clone());
                }
                if let WindowEvent::DragDrop(DragDropEvent::Drop { paths, .. }) = event {
                    grant_dropped_paths(window.app_handle().clone(), paths);
                }
                if let WindowEvent::Focused(true) = event {
                    let app_handle = window.app_handle().clone();
                    if let Some(state) = app_handle.try_state::<Arc<AppState>>() {
                        let state = state.inner().clone();
                        tauri::async_runtime::spawn(async move {
                            state.reconnect_notify.notify_waiters();
                        });
                    }
                }
            }
            #[cfg(not(desktop))]
            let _ = (window, event);
        })
        .on_webview_event(|webview, event| {
            #[cfg(desktop)]
            {
                if webview.label() != "main" {
                    #[cfg(any(target_os = "windows", target_os = "macos"))]
                    if let WebviewEvent::DragDrop(drag) = event {
                        edge::drag(webview.app_handle(), drag);
                    }
                    return;
                }
                if let WebviewEvent::DragDrop(DragDropEvent::Drop { paths, .. }) = event {
                    grant_dropped_paths(webview.app_handle().clone(), paths);
                }
            }
            #[cfg(not(desktop))]
            let _ = (webview, event);
        })
        .invoke_handler(tauri::generate_handler![
            #[cfg(any(target_os = "windows", target_os = "macos"))]
            edge::configure_edge,
            #[cfg(any(target_os = "windows", target_os = "macos"))]
            edge::edge_target,
            #[cfg(any(target_os = "windows", target_os = "macos"))]
            edge::transfer_effect,
            commands::sync_groups::create_room,
            commands::sync_groups::create_sync_group,
            commands::pairing_commands::create_link_code,
            commands::pairing_commands::cancel_link_code,
            commands::pairing_commands::pending_join_requests,
            commands::pairing_commands::device_fingerprint,
            commands::pairing_commands::approve_join_request,
            commands::pairing_commands::reject_join_request,
            commands::pairing_commands::join_room,
            commands::pairing_commands::join_sync_group,
            commands::sync_groups::leave_room,
            commands::sync_groups::sync_groups,
            commands::sync_groups::switch_sync_group,
            commands::sync_groups::set_default_sync_group,
            commands::sync_groups::rename_sync_group,
            commands::sync_groups::suggest_device_label,
            commands::sync_groups::rename_device,
            commands::sync_groups::network_settings,
            commands::sync_groups::set_network_settings,
            commands::relay_settings::relay_settings,
            commands::relay_settings::set_default_relay,
            commands::relay_settings::test_relay,
            commands::sync_groups::room_state,
            commands::sync_groups::roster_devices,
            commands::sync_groups::revoke_device,
            commands::relay::relay_status,
            commands::relay::reconnect_relay,
            commands::send_clip,
            commands::transfer::start_file_send,
            commands::transfer::pending_file_offers,
            commands::transfer::accept_file_transfer,
            commands::transfer::reject_file_transfer,
            commands::transfer::cancel_file_transfer,
            commands::transfer::diagnose_file_transfer_connectivity,
            commands::transfer::reveal_received_file,
            commands::history_commands::recent_clips,
            commands::history_commands::search_clips,
            commands::history_commands::delete_clip,
            commands::history_commands::delete_all_clips,
            commands::history_commands::copy_to_clipboard,
            commands::dismiss_main_window,
            commands::show_main_window,
            commands::notify_incoming_clip,
            commands::tray::window_settings,
            commands::tray::set_keep_on_taskbar,
        ])
        .build(tauri::generate_context!())
        .expect("error while building Fwoosh")
        .run(|app, event| {
            #[cfg(mobile)]
            if matches!(event, tauri::RunEvent::Resumed) {
                restart_relay_subscribers(app);
            }

            // Restore the window when the macOS Dock icon is clicked.
            #[cfg(target_os = "macos")]
            if let tauri::RunEvent::Reopen { .. } = event {
                show_popup(app);
            }

            #[cfg(not(any(target_os = "macos", mobile)))]
            let _ = (app, event);
        });
}
