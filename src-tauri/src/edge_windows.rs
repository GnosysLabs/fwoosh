//! The transient strip needs a drop target on its own HWND. WebView2's child
//! hierarchy can change when a previously hidden webview first becomes visible.
use super::{Message, Sender};
use std::{cell::Cell, ffi::OsString, os::windows::ffi::OsStringExt, path::PathBuf};
use tauri::{Emitter, WebviewWindow};
use windows::{
    core::{implement, w, Ref, Result, BOOL},
    Win32::{
        Foundation::{HWND, POINT, POINTL},
        Graphics::{
            Dwm::{DwmSetWindowAttribute, DWMWA_TRANSITIONS_FORCEDISABLED},
            Gdi::ScreenToClient,
        },
        System::{
            Com::{IDataObject, DVASPECT_CONTENT, FORMATETC, TYMED_HGLOBAL},
            Ole::{
                IDropTarget, IDropTarget_Impl, RegisterDragDrop, ReleaseStgMedium, RevokeDragDrop,
                CF_HDROP, DROPEFFECT, DROPEFFECT_COPY, DROPEFFECT_NONE,
            },
            SystemServices::MODIFIERKEYS_FLAGS,
        },
        UI::{
            Input::KeyboardAndMouse::EnableWindow,
            Shell::{DragQueryFileW, HDROP},
            WindowsAndMessaging::FindWindowExW,
        },
    },
};

#[implement(IDropTarget)]
struct FileTarget {
    hwnd: HWND,
    tx: Sender,
    win: WebviewWindow,
    active: Cell<bool>,
}

fn paths(data: Ref<'_, IDataObject>) -> Option<Vec<PathBuf>> {
    let format = FORMATETC {
        cfFormat: CF_HDROP.0,
        dwAspect: DVASPECT_CONTENT.0,
        lindex: -1,
        tymed: TYMED_HGLOBAL.0 as u32,
        ..Default::default()
    };
    // GetData owns the returned medium until ReleaseStgMedium. Copy the UTF-16
    // name while that medium is alive, without opening the file.
    unsafe {
        let mut medium = data.as_ref()?.GetData(&format).ok()?;
        let files = HDROP(medium.u.hGlobal.0);
        let count = DragQueryFileW(files, u32::MAX, None);
        let mut result = Vec::new();
        for index in 0..count.min(2) {
            let len = DragQueryFileW(files, index, None);
            let mut name = vec![0; len as usize + 1];
            if len == 0 || DragQueryFileW(files, index, Some(&mut name)) != len {
                result.clear();
                break;
            }
            result.push(OsString::from_wide(&name[..len as usize]).into());
        }
        ReleaseStgMedium(&mut medium);
        (!result.is_empty()).then_some(result)
    }
}

impl FileTarget_Impl {
    fn coords(&self, pt: &POINTL) -> (f64, f64) {
        let mut p = POINT { x: pt.x, y: pt.y };
        if unsafe { ScreenToClient(self.hwnd, &mut p) }.as_bool() {
            (p.x as f64, p.y as f64)
        } else {
            (-1., -1.)
        }
    }
}

#[allow(non_snake_case)]
impl IDropTarget_Impl for FileTarget_Impl {
    fn DragEnter(
        &self,
        data: Ref<'_, IDataObject>,
        _: MODIFIERKEYS_FLAGS,
        pt: &POINTL,
        effect: *mut DROPEFFECT,
    ) -> Result<()> {
        let files = paths(data);
        self.active.set(files.is_some());
        if let Some(files) = files {
            let _ = self.tx.send(Message::Enter(files.len()));
        }
        self.DragOver(MODIFIERKEYS_FLAGS(0), pt, effect)
    }
    fn DragOver(&self, _: MODIFIERKEYS_FLAGS, pt: &POINTL, effect: *mut DROPEFFECT) -> Result<()> {
        if self.active.get() {
            let (x, y) = self.coords(pt);
            let _ = self.win.emit_to(
                "edge",
                "edge-point",
                serde_json::json!({"x":x, "y":y, "points":false}),
            );
        }
        unsafe {
            *effect = if self.active.get() {
                DROPEFFECT_COPY
            } else {
                DROPEFFECT_NONE
            };
        }
        Ok(())
    }
    fn DragLeave(&self) -> Result<()> {
        if self.active.replace(false) {
            let _ = self.tx.send(Message::Leave);
        }
        Ok(())
    }
    fn Drop(
        &self,
        data: Ref<'_, IDataObject>,
        _: MODIFIERKEYS_FLAGS,
        pt: &POINTL,
        effect: *mut DROPEFFECT,
    ) -> Result<()> {
        unsafe {
            *effect = DROPEFFECT_NONE;
        }
        if self.active.replace(false) {
            if let Some(files) = paths(data) {
                let (x, y) = self.coords(pt);
                let _ = self.tx.send(Message::Drop(files, x, y));
                unsafe {
                    *effect = DROPEFFECT_COPY;
                }
            }
        }
        Ok(())
    }
}

pub(super) fn install(win: &WebviewWindow, tx: Sender) -> tauri::Result<()> {
    let hwnd = HWND(win.hwnd()?.0);
    let target: IDropTarget = FileTarget {
        hwnd,
        tx,
        win: win.clone(),
        active: Cell::new(false),
    }
    .into();
    // Windows grows a window from its centre as it opens, which pulls the strip
    // off the screen edge. The page has its own entrance.
    let off = BOOL(1);
    let _ = unsafe {
        DwmSetWindowAttribute(
            hwnd,
            DWMWA_TRANSITIONS_FORCEDISABLED,
            (&raw const off).cast(),
            size_of::<BOOL>() as u32,
        )
    };
    // This overlay only renders. Its WebView2 renderer can intercept OLE
    // without forwarding DragEnter. Disable input on its container so the
    // outer HWND owns the full gesture, including the resize under the cursor.
    // Called during setup on the window's UI thread. The main UI is untouched.
    unsafe {
        let view = FindWindowExW(Some(hwnd), None, w!("WRY_WEBVIEW"), None)
            .map_err(std::io::Error::other)?;
        let _ = RevokeDragDrop(hwnd);
        RegisterDragDrop(hwnd, &target).map_err(std::io::Error::other)?;
        let _ = EnableWindow(view, false);
    }
    Ok(())
}
