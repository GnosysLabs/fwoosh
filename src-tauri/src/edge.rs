//! A non-activating desktop surface shared by file drops and transfer pulses.
//! Only a held mouse button brought to the edge arms the narrow drop target.
//! The full panel requires a real OS file drag. Paths never come from JS.
use crate::commands::{self, AppState};
use serde::{Deserialize, Serialize};
use std::{
    path::PathBuf,
    sync::{mpsc, Arc},
    time::{Duration, Instant},
};
#[cfg(not(target_os = "macos"))]
use tauri::PhysicalSize;
use tauri::{
    AppHandle, DragDropEvent, Emitter, Manager, Monitor, PhysicalPosition, WebviewUrl,
    WebviewWindow, WebviewWindowBuilder,
};
#[cfg(target_os = "macos")]
use tauri::{LogicalPosition, LogicalSize};

#[derive(Clone, Deserialize, Serialize, PartialEq)]
pub struct Peer {
    id: String,
    label: String,
}

#[derive(Clone, Deserialize, Serialize, PartialEq)]
pub struct Group {
    id: String,
    name: String,
    #[serde(default)]
    show_group: bool,
    peers: Vec<Peer>,
}

enum Message {
    Configure(Option<Group>),
    Enter(usize),
    Leave,
    Drop(Vec<PathBuf>, f64, f64),
    Target(u64, Option<String>),
    Pulse(bool),
}

type Sender = mpsc::Sender<Message>;

#[cfg(target_os = "windows")]
#[path = "edge_windows.rs"]
mod windows_drop;

#[cfg(target_os = "windows")]
fn button_down() -> bool {
    #[link(name = "user32")]
    extern "system" {
        fn GetAsyncKeyState(key: i32) -> i16;
    }
    // Only inspect the current left mouse button state, never keyboard input.
    unsafe { GetAsyncKeyState(1) < 0 }
}

#[cfg(target_os = "macos")]
fn button_down() -> bool {
    #[link(name = "CoreGraphics", kind = "framework")]
    extern "C" {
        fn CGEventSourceButtonState(state: i32, button: u32) -> bool;
    }
    // Combined session state, primary mouse button.
    unsafe { CGEventSourceButtonState(0, 0) }
}

/// Holding a file over any window makes macOS bring that window's app to the
/// front after a moment. The strip only borrows the drag, so this remembers
/// what was in front and puts everything back.
#[cfg(target_os = "macos")]
struct Front {
    app: objc2::rc::Retained<objc2_app_kit::NSRunningApplication>,
    /// The window right above Fwoosh's own, while that one is on screen.
    above: Option<isize>,
    /// Checks left in which to put the window back after a switch.
    disturbed: u8,
}

#[cfg(target_os = "macos")]
impl Front {
    /// None when Fwoosh itself is in front, and so may stay there.
    fn other(win: &WebviewWindow) -> Option<Self> {
        let app = objc2::rc::autoreleasepool(|_| {
            objc2_app_kit::NSWorkspace::sharedWorkspace().frontmostApplication()
        })?;
        (app.processIdentifier() != std::process::id() as i32).then(|| Self {
            app,
            above: with_main_window(win, |main| window_above(main.windowNumber())).flatten(),
            disturbed: 0,
        })
    }

    /// Call repeatedly. Focus is only taken back while a file is over the
    /// strip, so that Fwoosh can still come forward to report a problem.
    fn restore(&mut self, win: &WebviewWindow, dragging: bool) {
        if !dragging && self.disturbed == 0 {
            return;
        }
        let active = objc2::rc::autoreleasepool(|_| {
            objc2_app_kit::NSRunningApplication::currentApplication().isActive()
        });
        if active && dragging {
            objc2::rc::autoreleasepool(|_| {
                let options = objc2_app_kit::NSApplicationActivationOptions::empty();
                self.app.activateWithOptions(options);
            });
            self.disturbed = 10;
        } else if active {
            self.disturbed -= 1;
        } else if self.disturbed > 0 {
            // The other app is back. Switching also raised Fwoosh's window.
            self.disturbed = 0;
            if let Some(above) = self.above {
                with_main_window(win, move |main| {
                    main.orderWindow_relativeTo(objc2_app_kit::NSWindowOrderingMode::Below, above);
                });
            }
        }
    }
}

/// Run on the UI thread with the main window, unless it is hidden or minimized.
#[cfg(target_os = "macos")]
fn with_main_window<T: Send + 'static>(
    win: &WebviewWindow,
    f: impl FnOnce(&objc2_app_kit::NSWindow) -> T + Send + 'static,
) -> Option<T> {
    let main = win.app_handle().get_webview_window("main")?;
    let (tx, rx) = mpsc::channel();
    let window = main.clone();
    main.run_on_main_thread(move || {
        let Ok(pointer) = window.ns_window() else {
            return;
        };
        // SAFETY: `window` keeps the NSWindow alive, and this is its thread.
        let native = unsafe { &*pointer.cast::<objc2_app_kit::NSWindow>() };
        if native.isVisible() && !native.isMiniaturized() {
            let _ = tx.send(f(native));
        }
    })
    .ok()?;
    rx.recv_timeout(Duration::from_millis(200)).ok()
}

/// The number of the window right above this one, in any app.
#[cfg(target_os = "macos")]
fn window_above(number: isize) -> Option<isize> {
    use std::ffi::c_void;
    #[link(name = "CoreGraphics", kind = "framework")]
    extern "C" {
        fn CGWindowListCreate(option: u32, window: u32) -> *const c_void;
    }
    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        fn CFArrayGetCount(array: *const c_void) -> isize;
        fn CFArrayGetValueAtIndex(array: *const c_void, index: isize) -> *const c_void;
        fn CFRelease(object: *const c_void);
    }
    const ON_SCREEN_ABOVE_WINDOW: u32 = 1 << 1;
    let number = u32::try_from(number).ok()?;
    // SAFETY: the array holds plain window numbers, front to back, and is
    // released once after its last use.
    unsafe {
        let list = CGWindowListCreate(ON_SCREEN_ABOVE_WINDOW, number);
        if list.is_null() {
            return None;
        }
        let count = CFArrayGetCount(list);
        let above = (count > 0).then(|| CFArrayGetValueAtIndex(list, count - 1) as isize);
        CFRelease(list);
        above
    }
}

fn play_sound(incoming: bool) {
    let wave: &'static [u8] = if incoming {
        include_bytes!("../../static/sounds/arrival.wav")
    } else {
        include_bytes!("../../static/sounds/departure.wav")
    };
    #[cfg(target_os = "windows")]
    {
        #[link(name = "winmm")]
        extern "system" {
            fn PlaySoundW(sound: *const u8, module: isize, flags: u32) -> i32;
        }
        // SND_MEMORY | SND_NODEFAULT | SND_ASYNC. Static bytes outlive playback.
        unsafe {
            PlaySoundW(wave.as_ptr(), 0, 0x0004 | 0x0002 | 0x0001);
        }
    }
    #[cfg(target_os = "macos")]
    {
        use objc2::AnyThread;
        use objc2_app_kit::NSSound;
        use objc2_foundation::NSData;
        if let Some(sound) = NSSound::initWithData(NSSound::alloc(), &NSData::with_bytes(wave)) {
            sound.play();
        }
    }
}

#[tauri::command]
pub fn transfer_effect(
    window: WebviewWindow,
    incoming: bool,
    sound: bool,
    motion: bool,
) -> Result<(), String> {
    if window.label() != "main" {
        return Err("Unknown effect source".into());
    }
    if sound {
        play_sound(incoming);
    }
    if motion {
        window
            .try_state::<Sender>()
            .ok_or("Desktop overlay unavailable")?
            .send(Message::Pulse(incoming))
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

#[tauri::command]
pub fn configure_edge(window: WebviewWindow, group: Option<Group>) -> Result<(), String> {
    if window.label() != "main" {
        return Err("Unknown group source".into());
    }
    window
        .try_state::<Sender>()
        .ok_or("Desktop overlay unavailable")?
        .send(Message::Configure(group.filter(|g| !g.peers.is_empty())))
        .map_err(|e| e.to_string())
}

#[tauri::command]
pub fn edge_target(window: WebviewWindow, ticket: u64, recipient: Option<String>) {
    if window.label() == "edge" {
        if let Some(tx) = window.try_state::<Sender>() {
            let _ = tx.send(Message::Target(ticket, recipient));
        }
    }
}

pub fn drag(app: &AppHandle, event: &DragDropEvent) {
    let Some(tx) = app.try_state::<Sender>() else {
        return;
    };
    let message = match event {
        DragDropEvent::Over { position } => {
            let _ = app.emit_to(
                "edge",
                "edge-point",
                serde_json::json!({
                    "x": position.x, "y": position.y, "points": cfg!(target_os = "macos")
                }),
            );
            return;
        }
        DragDropEvent::Enter { paths, .. } if !paths.is_empty() => Message::Enter(paths.len()),
        DragDropEvent::Leave => Message::Leave,
        DragDropEvent::Drop { paths, position } => {
            Message::Drop(paths.clone(), position.x, position.y)
        }
        _ => return,
    };
    let _ = tx.send(message);
}

pub fn install(app: &tauri::App) -> tauri::Result<()> {
    let overlay = WebviewWindowBuilder::new(app, "edge", WebviewUrl::App("edge".into()))
        .title("Fwoosh")
        .transparent(true)
        .decorations(false)
        // On Windows a resizable borderless window puts a resize handle
        // over the outer pixels. That handle intercepts Explorer file drags.
        .resizable(false)
        .shadow(false)
        .visible(false)
        .focused(false)
        .focusable(false)
        .always_on_top(true)
        .skip_taskbar(true)
        .visible_on_all_workspaces(true)
        .inner_size(SENSOR, 400.)
        .build()?;
    let (tx, rx) = mpsc::channel();
    #[cfg(target_os = "windows")]
    windows_drop::install(&overlay, tx.clone())?;
    app.manage(tx);
    std::thread::spawn(move || run(overlay, rx));
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq)]
struct Bounds {
    right: i32,
    top: i32,
    height: u32,
    scale: f64,
}

impl Bounds {
    // Keep a single coordinate space for the entire drag. Moving the native
    // window with the pointer would interrupt OS drag events at its ends.
    fn edge(m: &Monitor) -> Self {
        let pos = m.position();
        let size = m.size();
        Self {
            right: pos.x + size.width as i32,
            top: pos.y,
            height: size.height,
            scale: m.scale_factor(),
        }
    }

    fn pulse(mut self, y: f64) -> Self {
        let height = ((GLOW_HEIGHT * self.scale).round() as u32).min(self.height);
        self.top = (y.round() as i32 - height as i32 / 2)
            .clamp(self.top, self.top + (self.height - height) as i32);
        self.height = height;
        self
    }

    // Keep the device stack near the entry point, with room at both ends.
    fn device_anchor(self, y: f64) -> f64 {
        let height = self.height.max(1) as f64;
        let margin = (235. * self.scale).min(height / 2.);
        (y - self.top as f64).clamp(margin, height - margin) * 100. / height
    }

    fn contains(self, x: f64, y: f64, width: f64) -> bool {
        let distance = self.right as f64 - x;
        distance > 0.
            && distance <= self.scale * width
            && y >= self.top as f64
            && y < self.top as f64 + self.height as f64
    }

    fn place(self, win: &WebviewWindow, width: f64) -> tauri::Result<()> {
        #[cfg(not(target_os = "macos"))]
        {
            let width = (width * self.scale).round() as u32;
            win.set_position(PhysicalPosition::new(self.right - width as i32, self.top))?;
            win.set_size(PhysicalSize::new(width, self.height))?;
        }
        // Points mean the same on every display. Pixels would be converted
        // with the scale of the display the window was last on.
        #[cfg(target_os = "macos")]
        {
            let right = self.right as f64 / self.scale;
            win.set_position(LogicalPosition::new(
                right - width,
                self.top as f64 / self.scale,
            ))?;
            win.set_size(LogicalSize::new(width, self.height as f64 / self.scale))?;
        }
        win.show()
    }
}

/// The pointer in the pixels of the display it is on, and that display.
#[cfg(not(target_os = "macos"))]
fn cursor(win: &WebviewWindow) -> Option<(PhysicalPosition<f64>, Monitor)> {
    let p = win.cursor_position().ok()?;
    let m = win.monitor_from_point(p.x, p.y).ok()??;
    Some((p, m))
}

/// macOS looks displays up in points, but reports the pointer scaled by the
/// primary display and each display's bounds scaled by its own.
#[cfg(target_os = "macos")]
fn cursor(win: &WebviewWindow) -> Option<(PhysicalPosition<f64>, Monitor)> {
    let primary = win.primary_monitor().ok()??.scale_factor();
    let p = win.cursor_position().ok()?.to_logical::<f64>(primary);
    let m = win.monitor_from_point(p.x, p.y).ok()??;
    Some((p.to_physical(m.scale_factor()), m))
}

const STRIP: f64 = 440.;
const SENSOR: f64 = 32.;
const GLOW_WIDTH: f64 = 332.;
const GLOW_HEIGHT: f64 = 840.;

enum Mode {
    Idle,
    Armed(Bounds, f64),
    Open(Bounds, Instant),
    Pending(u64, PathBuf, Instant),
    Pulse(Instant),
}

impl Mode {
    /// Resolve a UI hit test against the still-active native drop. A stale
    /// response must neither consume a newer file nor select another group.
    fn resolve(&self, id: u64, group: &Group, recipient: &str) -> Option<&PathBuf> {
        let Self::Pending(current, path, since) = self else {
            return None;
        };
        if id != *current || since.elapsed() >= Duration::from_secs(1) {
            return None;
        }

        group
            .peers
            .iter()
            .any(|p| p.id == recipient)
            .then_some(path)
    }
}

fn dismiss(win: &WebviewWindow, mode: &mut Mode) {
    if !matches!(mode, Mode::Idle) {
        let _ = win.hide();
        let _ = win.emit_to("edge", "edge-clear", ());
        if matches!(mode, Mode::Pulse(_)) {
            let _ = win.set_ignore_cursor_events(false);
        }
        *mode = Mode::Idle;
    }
}

fn grant(app: AppHandle, group: String, recipient: String, path: PathBuf) {
    tauri::async_runtime::spawn(async move {
        let state = app.state::<Arc<AppState>>();
        match commands::grant_dropped_file(state.inner(), path).await {
            Ok(file) => {
                let _ = app.emit_to(
                    "main",
                    "edge-granted",
                    serde_json::json!({
                        "group": group, "recipient": recipient, "file": file
                    }),
                );
            }
            Err(error) => {
                let _ = commands::reveal_main_window(&app);
                let _ = app.emit("file-drop-rejected", error);
            }
        }
    });
}

fn run(win: WebviewWindow, rx: mpsc::Receiver<Message>) {
    let mut group: Option<Group> = None;
    let mut mode = Mode::Idle;
    let mut ticket = 0;
    let mut held = false;
    // A press that starts at the edge is a click or a scrollbar drag. The
    // sensor would open under it, so wait until the pointer comes from outside.
    let mut travelled = false;
    let mut released = None;
    let mut left = None;
    #[cfg(target_os = "macos")]
    let mut front = None;
    loop {
        // Sleep indefinitely without a paired destination. No global hooks.
        let timeout = if matches!(mode, Mode::Idle) && group.is_none() {
            Duration::from_secs(3600)
        } else if held || !matches!(mode, Mode::Idle) {
            Duration::from_millis(16)
        } else {
            Duration::from_millis(80)
        };
        match rx.recv_timeout(timeout) {
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
            Ok(Message::Configure(next)) => {
                if next != group && !matches!(mode, Mode::Pulse(_)) {
                    dismiss(&win, &mut mode);
                }
                group = next;
            }
            Ok(Message::Pulse(incoming)) => {
                if !matches!(mode, Mode::Idle | Mode::Pulse(_)) {
                    continue;
                }
                let Some((p, m)) = cursor(&win) else {
                    continue;
                };
                let width = (m.size().width as f64 / m.scale_factor()).min(GLOW_WIDTH);
                let mut bounds = Bounds::edge(&m).pulse(p.y);
                if incoming {
                    bounds.right = m.position().x + (width * bounds.scale).round() as i32;
                }
                if win.set_ignore_cursor_events(true).is_ok() {
                    mode = Mode::Pulse(Instant::now());
                    if bounds.place(&win, width).is_ok() {
                        let _ = win.emit_to("edge", "edge-pulse", incoming);
                    }
                }
            }
            Ok(Message::Enter(count)) => {
                left = None;
                if let Mode::Armed(bounds, anchor) = mode {
                    #[cfg(target_os = "macos")]
                    {
                        front = Front::other(&win);
                    }
                    if bounds.place(&win, STRIP).is_ok() {
                        mode = Mode::Open(bounds, Instant::now());
                        let _ = win.emit_to(
                            "edge",
                            "edge-open",
                            serde_json::json!({
                                "group": group, "count": count, "anchor": anchor
                            }),
                        );
                    }
                }
            }
            Ok(Message::Leave) => {
                // Resizing the sensor may cause a brief leave/enter pair.
                if matches!(mode, Mode::Open(..)) {
                    left = Some(Instant::now());
                }
            }
            Ok(Message::Drop(paths, x, y)) => {
                if let Mode::Open(_, opened) = mode {
                    // Never send on an invisible target or before the strip slides in.
                    if paths.len() != 1 || opened.elapsed() < Duration::from_millis(200) {
                        dismiss(&win, &mut mode);
                        continue;
                    }
                    ticket += 1;
                    mode = Mode::Pending(ticket, paths[0].clone(), Instant::now());
                    let _ = win.emit_to(
                        "edge",
                        "edge-release",
                        serde_json::json!({
                            "ticket": ticket, "x": x, "y": y, "points": cfg!(target_os = "macos")
                        }),
                    );
                }
            }
            Ok(Message::Target(id, recipient)) => {
                if let Mode::Pending(current, ..) = &mode {
                    if id != *current {
                        continue;
                    }
                    let mut sent = false;
                    if let (Some(g), Some(peer)) = (&group, recipient) {
                        if let Some(path) = mode.resolve(id, g, &peer) {
                            grant(win.app_handle().clone(), g.id.clone(), peer, path.clone());
                            sent = true;
                        }
                    }
                    // Let the page slide the device away, without blocking clicks.
                    if sent && win.set_ignore_cursor_events(true).is_ok() {
                        // This drag is over, even if the button still reads as down.
                        travelled = false;
                        mode = Mode::Pulse(Instant::now());
                    } else {
                        dismiss(&win, &mut mode);
                    }
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                #[cfg(target_os = "macos")]
                if let Some(front) = &mut front {
                    front.restore(&win, matches!(mode, Mode::Open(..) | Mode::Pending(..)));
                }
                let expired = match &mode {
                    Mode::Pulse(t) => Some(t.elapsed() > Duration::from_millis(920)),
                    Mode::Pending(_, _, t) => Some(t.elapsed() > Duration::from_secs(1)),
                    _ => None,
                };
                if let Some(done) = expired {
                    if done {
                        dismiss(&win, &mut mode);
                    }
                    // Keep following the pointer during an effect, so that a
                    // drag that reaches the edge meanwhile still opens the strip.
                    if done || !matches!(mode, Mode::Pulse(_)) {
                        continue;
                    }
                }
                held = button_down();
                // The OS can report button-up just before dispatching Drop.
                if held {
                    released = None;
                } else if matches!(mode, Mode::Open(..))
                    && released.get_or_insert_with(Instant::now).elapsed()
                        < Duration::from_millis(150)
                {
                    continue;
                }
                if matches!(mode, Mode::Open(..))
                    && left.is_some_and(|t| t.elapsed() > Duration::from_millis(150))
                {
                    dismiss(&win, &mut mode);
                    continue;
                }
                travelled &= held;
                let effect = matches!(mode, Mode::Pulse(_));
                if !held || group.is_none() {
                    if !effect {
                        dismiss(&win, &mut mode);
                    }
                    continue;
                }
                let Some((p, m)) = cursor(&win) else {
                    if !effect {
                        dismiss(&win, &mut mode);
                    }
                    continue;
                };
                match mode {
                    Mode::Idle | Mode::Pulse(_) => {
                        let b = Bounds::edge(&m);
                        if !b.contains(p.x, p.y, SENSOR) {
                            travelled = true;
                        } else if travelled {
                            // Ends an effect early, and makes the strip take drops again.
                            dismiss(&win, &mut mode);
                            if b.place(&win, SENSOR).is_ok() {
                                mode = Mode::Armed(b, b.device_anchor(p.y));
                            }
                        }
                    }
                    Mode::Armed(b, _) if b.contains(p.x, p.y, SENSOR) => {}
                    Mode::Open(b, _) if b.contains(p.x, p.y, STRIP) => {}
                    _ => dismiss(&win, &mut mode),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_current_drop_can_reach_a_listed_peer() {
        let group = Group {
            id: "home".into(),
            name: "Home".into(),
            show_group: false,
            peers: vec![Peer {
                id: "laptop".into(),
                label: "Laptop".into(),
            }],
        };
        let path = PathBuf::from("song.wav");
        let pending = Mode::Pending(2, path.clone(), Instant::now());
        let check = |mode: &Mode, id, peer: &str| mode.resolve(id, &group, peer).cloned();
        assert_eq!(check(&pending, 2, "laptop"), Some(path.clone()));
        assert_eq!(check(&pending, 1, "laptop"), None);
        assert_eq!(check(&pending, 2, "unknown"), None);
        assert_eq!(check(&Mode::Idle, 2, "laptop"), None);
        let expired = Mode::Pending(2, path, Instant::now() - Duration::from_secs(2));
        assert_eq!(check(&expired, 2, "laptop"), None);
    }

    #[test]
    fn drag_spans_the_monitor_while_pulses_stay_local() {
        let b = Bounds {
            right: 1920,
            top: -2160,
            height: 2160,
            scale: 1.5,
        };
        assert!(b.contains(1919., -2160., STRIP));
        assert!(b.contains(1919., -1., STRIP));
        assert!(!b.contains(1919., 0., STRIP));
        assert_eq!(b.pulse(-2160.).top, -2160);
        assert_eq!(b.pulse(-1080.).top, -1710);
        assert_eq!(b.pulse(-1.).top, -1260);
        assert_eq!(b.pulse(-1.).height, 1260);
    }

    #[test]
    fn taller_glow_keeps_devices_within_reach() {
        let b = Bounds {
            right: 0,
            top: -400,
            height: 1500,
            scale: 2.,
        };
        assert_eq!(b.device_anchor(-400.), 47000. / 1500.);
        assert_eq!(b.device_anchor(350.), 50.);
        assert_eq!(b.device_anchor(1099.), 103000. / 1500.);
        assert_eq!(Bounds { height: 700, ..b }.device_anchor(-400.), 50.);
    }

    #[test]
    fn scaled_edge_on_left_monitor_excludes_neighbour() {
        let b = Bounds {
            right: 0,
            top: -50,
            height: 700,
            scale: 1.5,
        };
        assert!(b.contains(-48., -50., SENSOR));
        assert!(!b.contains(-49., 100., SENSOR));
        assert!(b.contains(-1., 100., SENSOR));
        assert!(b.contains(-400., 649., STRIP));
        assert!(!b.contains(-1., 650., STRIP));
        assert!(!b.contains(0., 50., STRIP));
    }
}
