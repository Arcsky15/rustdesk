use super::{PrivacyMode, PrivacyModeState, INVALID_PRIVACY_MODE_CONN_ID};
use base::platform::windows::is_windows_version_or_greater;
use hbb_common::{allow_err, bail, log, ResultType};
use std::{
    ffi::OsStr,
    io::Error,
    mem::{size_of, zeroed},
    os::windows::{ffi::OsStrExt, process::CommandExt},
    path::PathBuf,
    process::Command,
    ptr::{null, null_mut},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread::{self, JoinHandle},
    time::Duration,
};
use winapi::{
    shared::{
        minwindef::{BOOL, DWORD, FALSE, HINSTANCE, HMODULE, LPARAM, LRESULT, TRUE, UINT, WPARAM},
        ntdef::{HANDLE, NULL},
        windef::{HBRUSH, HCURSOR, HDC, HICON, HMONITOR, HWND, POINT, RECT},
        winerror::ERROR_CLASS_ALREADY_EXISTS,
    },
    um::{
        errhandlingapi::GetLastError,
        fileapi::{CreateFileW, OPEN_EXISTING},
        handleapi::{CloseHandle, INVALID_HANDLE_VALUE},
        ioapiset::DeviceIoControl,
        libloaderapi::{
            FreeLibrary, GetModuleHandleA, GetModuleHandleW, GetProcAddress, LoadLibraryA,
            LoadLibraryExA, LOAD_LIBRARY_SEARCH_SYSTEM32,
        },
        winbase::CREATE_NO_WINDOW,
        wingdi::{GetStockObject, BLACK_BRUSH},
        winnt::{FILE_SHARE_READ, FILE_SHARE_WRITE, GENERIC_READ, GENERIC_WRITE},
        winuser::{
            BeginPaint, CopyIcon, CreateCursor, CreateWindowExW, DefWindowProcW, DestroyCursor,
            DestroyWindow, DispatchMessageW, EndPaint, EnumDisplayMonitors, FillRect,
            GetClientRect, GetMessageW, GetSystemMetrics, KillTimer, LoadImageW, PostMessageW,
            PostQuitMessage, RegisterClassExW, SetLayeredWindowAttributes, SetSystemCursor,
            SetTimer, SetWindowPos, ShowWindow, SystemParametersInfoW, TranslateMessage,
            UpdateWindow, CS_HREDRAW, CS_VREDRAW, HTTRANSPARENT, HWND_TOPMOST, IMAGE_CURSOR,
            LR_DEFAULTSIZE, LR_SHARED, LWA_ALPHA, MA_NOACTIVATE, MSG, PAINTSTRUCT, SM_CXCURSOR,
            SM_CXSCREEN, SM_CXVIRTUALSCREEN, SM_CYCURSOR, SM_CYSCREEN, SM_CYVIRTUALSCREEN,
            SM_XVIRTUALSCREEN, SM_YVIRTUALSCREEN, SPI_SETCURSORS, SWP_NOACTIVATE,
            SWP_NOOWNERZORDER, SWP_SHOWWINDOW, SW_SHOWNOACTIVATE, WM_APP, WM_DESTROY,
            WM_DISPLAYCHANGE, WM_ERASEBKGND, WM_MOUSEACTIVATE, WM_NCHITTEST, WM_PAINT, WM_TIMER,
            WNDCLASSEXW, WS_EX_LAYERED, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW, WS_EX_TOPMOST,
            WS_EX_TRANSPARENT, WS_POPUP,
        },
    },
};

pub(super) const PRIVACY_MODE_IMPL: &str = super::PRIVACY_MODE_IMPL_WIN_SCREEN_OFF;

// Win32 WDA_EXCLUDEFROMCAPTURE (Windows 10 version 2004 / build 19041+).
const WDA_EXCLUDEFROMCAPTURE: DWORD = 0x0000_0011;

// ntddvdeo.h brightness IOCTLs for \\.\LCD (laptops & eDP/LVDS AIO PCs).
const IOCTL_VIDEO_QUERY_SUPPORTED_BRIGHTNESS: DWORD = 0x0023_0494;
const IOCTL_VIDEO_QUERY_DISPLAY_BRIGHTNESS: DWORD = 0x0023_0498;
const IOCTL_VIDEO_SET_DISPLAY_BRIGHTNESS: DWORD = 0x0023_049C;
const DISPLAYPOLICY_BOTH: u8 = 0x03;

// DDC/CI VCP codes (MCCS).
const VCP_LUMINANCE: u8 = 0x10;
const VCP_CONTRAST: u8 = 0x12;

// Overlay window control messages & watchdog timer.
const OVERLAY_CLASS_NAME: &str = "RustDeskScreenOffOverlayClass";
const OVERLAY_WINDOW_TITLE: &str = "RustDeskScreenOffOverlay";
const WM_SCREEN_OFF_CLOSE: UINT = WM_APP + 10;
const TIMER_KEEP_TOPMOST: usize = 1;
const TIMER_KEEP_TOPMOST_MS: UINT = 1_000;

const PHYSICAL_MONITOR_DESCRIPTION_SIZE: usize = 128;

// Standard Windows OCR_* system cursor resource IDs.
const SYSTEM_CURSOR_IDS: &[DWORD] = &[
    32512, // OCR_NORMAL
    32513, // OCR_IBEAM
    32514, // OCR_WAIT
    32515, // OCR_CROSS
    32516, // OCR_UP
    32642, // OCR_SIZENWSE
    32643, // OCR_SIZENESW
    32644, // OCR_SIZEWE
    32645, // OCR_SIZENS
    32646, // OCR_SIZEALL
    32648, // OCR_NO
    32649, // OCR_HAND
    32650, // OCR_APPSTARTING
    32651, // OCR_HELP
    32671, // OCR_PIN
    32672, // OCR_PERSON
];

const CURSOR_LOCK_FILE_NAME: &str = "rustdesk_screen_off_cursor.lock";

static SYSTEM_CURSOR_BLANKED: AtomicBool = AtomicBool::new(false);

/// Returns true while Screen Off has temporarily replaced Windows system cursors
/// with transparent cursors so remote cursor capture does not send a blank cursor
/// to the controlling peer.
#[inline]
pub(crate) fn is_system_cursor_blanked() -> bool {
    SYSTEM_CURSOR_BLANKED.load(Ordering::SeqCst)
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DisplayBrightness {
    uc_display_policy: u8,
    uc_ac_brightness: u8,
    uc_dc_brightness: u8,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct PhysicalMonitor {
    h_physical_monitor: HANDLE,
    sz_physical_monitor_description: [u16; PHYSICAL_MONITOR_DESCRIPTION_SIZE],
}

type SetWindowDisplayAffinityFn = unsafe extern "system" fn(HWND, DWORD) -> BOOL;
type MagInitializeFn = unsafe extern "system" fn() -> BOOL;
type MagUninitializeFn = unsafe extern "system" fn() -> BOOL;
type MagShowSystemCursorFn = unsafe extern "system" fn(BOOL) -> BOOL;
type GetNumberOfPhysicalMonitorsFromHmonitorFn =
    unsafe extern "system" fn(HMONITOR, *mut DWORD) -> BOOL;
type GetPhysicalMonitorsFromHmonitorFn =
    unsafe extern "system" fn(HMONITOR, DWORD, *mut PhysicalMonitor) -> BOOL;
type DestroyPhysicalMonitorsFn = unsafe extern "system" fn(DWORD, *mut PhysicalMonitor) -> BOOL;
type GetMonitorBrightnessFn =
    unsafe extern "system" fn(HANDLE, *mut DWORD, *mut DWORD, *mut DWORD) -> BOOL;
type SetMonitorBrightnessFn = unsafe extern "system" fn(HANDLE, DWORD) -> BOOL;
type GetVcpFeatureFn =
    unsafe extern "system" fn(HANDLE, u8, *mut u32, *mut DWORD, *mut DWORD) -> BOOL;
type SetVcpFeatureFn = unsafe extern "system" fn(HANDLE, u8, DWORD) -> BOOL;

#[derive(Clone, Debug)]
struct SavedDdcMonitor {
    ordinal: usize,
    description: Vec<u16>,
    hl_brightness: Option<DWORD>,
    hl_min: DWORD,
    vcp_luminance: Option<DWORD>,
    vcp_contrast: Option<DWORD>,
}

#[derive(Default, Debug)]
struct SavedBrightnessState {
    lcd: Option<DisplayBrightness>,
    ddc_monitors: Vec<SavedDdcMonitor>,
    wmi_brightness: Option<u8>,
}

#[derive(Default, Debug)]
struct SavedSystemCursors {
    handles: Vec<(DWORD, usize)>,
    replaced_count: usize,
}

struct OverlayHandle {
    hwnd: usize,
    thread: Option<JoinHandle<()>>,
}

impl OverlayHandle {
    fn close(&mut self) {
        if self.hwnd != 0 {
            unsafe {
                let _ = PostMessageW(self.hwnd as HWND, WM_SCREEN_OFF_CLOSE, 0, 0);
            }
            self.hwnd = 0;
        }
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for OverlayHandle {
    fn drop(&mut self) {
        self.close();
    }
}

pub(super) fn is_supported() -> bool {
    // Requires Windows 10 2004 (build 19041+) for WDA_EXCLUDEFROMCAPTURE.
    is_windows_version_or_greater(10, 0, 19041, 0, 0)
}

pub struct PrivacyModeImpl {
    impl_key: String,
    conn_id: i32,
    topmost_broker: Option<super::win_topmost_window::PrivacyModeImpl>,
    overlay: Option<OverlayHandle>,
    saved_cursors: Option<SavedSystemCursors>,
    saved_brightness: Option<SavedBrightnessState>,
    input_hooked: bool,
}

impl PrivacyModeImpl {
    pub fn new(impl_key: &str) -> Self {
        recover_stale_cursors_if_needed();
        Self {
            impl_key: impl_key.to_owned(),
            conn_id: INVALID_PRIVACY_MODE_CONN_ID,
            topmost_broker: None,
            overlay: None,
            saved_cursors: None,
            saved_brightness: None,
            input_hooked: false,
        }
    }

    fn hook_local_input_with_retry() -> ResultType<()> {
        let mut last_err = None;
        for attempt in 0..5 {
            match super::win_input::hook() {
                Ok(()) => return Ok(()),
                Err(e) => {
                    let msg = e.to_string();
                    if msg.contains("Already hooked") && attempt < 4 {
                        thread::sleep(Duration::from_millis(30));
                        last_err = Some(e);
                        continue;
                    }
                    return Err(e);
                }
            }
        }
        match last_err {
            Some(e) => Err(e),
            None => Ok(()),
        }
    }
}

impl Drop for PrivacyModeImpl {
    fn drop(&mut self) {
        if self.conn_id != INVALID_PRIVACY_MODE_CONN_ID
            || self.topmost_broker.is_some()
            || self.overlay.is_some()
            || self.saved_cursors.is_some()
            || self.saved_brightness.is_some()
            || self.input_hooked
        {
            allow_err!(self.turn_off_privacy(INVALID_PRIVACY_MODE_CONN_ID, None));
        }
    }
}

impl PrivacyMode for PrivacyModeImpl {
    fn is_async_privacy_mode(&self) -> bool {
        true
    }

    fn init(&self) -> ResultType<()> {
        recover_stale_cursors_if_needed();
        Ok(())
    }

    fn clear(&mut self) {
        allow_err!(self.turn_off_privacy(INVALID_PRIVACY_MODE_CONN_ID, None));
    }

    fn turn_on_privacy(&mut self, conn_id: i32) -> ResultType<bool> {
        if self.check_on_conn_id(conn_id)? {
            log::debug!("Screen off mode of conn {} is already on", conn_id);
            return Ok(true);
        }

        if !is_supported() {
            bail!("Screen off mode requires Windows 10 2004 (build 19041) or later");
        }

        // Step 1: Primary ZBID_UIACCESS blackout curtain (via RuntimeBroker_rustdesk.exe +
        // WindowInjection.dll) so Windows 10/11 Taskbar, Start Menu, Search, Action Center,
        // and Alt+Tab are 100% covered while staying excluded from remote capture.
        let mut broker = super::win_topmost_window::PrivacyModeImpl::new_blackout(&self.impl_key);
        match broker.turn_on_privacy(conn_id) {
            Ok(true) => {
                self.topmost_broker = Some(broker);
                self.input_hooked = true;
                log::info!("Screen off: ZBID_UIACCESS topmost curtain active");
            }
            Ok(false) => {
                log::warn!(
                    "Screen off: WindowInjection.dll not found, falling back to in-process overlay"
                );
            }
            Err(e) => {
                log::warn!(
                    "Screen off: ZBID_UIACCESS broker failed ({}), falling back to in-process overlay",
                    e
                );
            }
        }

        // Step 2: Start in-process WDA_EXCLUDEFROMCAPTURE overlay (backup blackout for monitor
        // hotplug / portable fallback, and hosts MagShowSystemCursor(FALSE) on its GUI thread).
        match start_overlay_window() {
            Ok(overlay) => {
                self.overlay = Some(overlay);
            }
            Err(e) => {
                if self.topmost_broker.is_none() {
                    return Err(e);
                }
                log::warn!(
                    "Screen off: backup overlay failed (ZBID broker active): {}",
                    e
                );
            }
        }

        // Step 3: Blank Windows system cursors on the physical screen while keeping the remote
        // controller's cursor visible (get_cursor() skips blanked cursors).
        let saved_cursors = blank_system_cursors();
        self.saved_cursors = Some(saved_cursors);

        // Step 4: Best-effort hardware backlight dim to 0% (snapshot all layers before dimming
        // so DDC/CI never snapshots a 0% value already written by \\.\LCD).
        let saved = dim_all_displays();
        self.saved_brightness = Some(saved);

        // Step 5: Hook local physical keyboard/mouse (leaving Ctrl+P escape hatch active)
        // if not already hooked by win_topmost_window.
        if !self.input_hooked {
            match Self::hook_local_input_with_retry() {
                Ok(()) => {
                    self.input_hooked = true;
                }
                Err(e) => {
                    log::warn!("Screen off mode: failed to hook local input: {}", e);
                    self.input_hooked = false;
                }
            }
        }

        self.conn_id = conn_id;
        log::info!("Screen off mode enabled for conn {}", conn_id);
        Ok(true)
    }

    fn turn_off_privacy(
        &mut self,
        conn_id: i32,
        state: Option<PrivacyModeState>,
    ) -> ResultType<()> {
        self.check_off_conn_id(conn_id)?;

        // Restore physical Windows cursors first while screen is turning back on.
        if let Some(saved_cursors) = self.saved_cursors.take() {
            restore_system_cursors(saved_cursors);
        }

        // Hide and tear down ZBID_UIACCESS topmost broker (also unhooks win_input).
        if let Some(mut broker) = self.topmost_broker.take() {
            allow_err!(broker.turn_off_privacy(INVALID_PRIVACY_MODE_CONN_ID, None));
            self.input_hooked = false;
        }

        // Always unhook local input if still hooked (fallback path).
        if self.input_hooked {
            allow_err!(super::win_input::unhook());
            self.input_hooked = false;
        }

        // Close the pure-black overlay window (also restores MagShowSystemCursor on its GUI thread).
        if let Some(mut overlay) = self.overlay.take() {
            overlay.close();
        }

        // Restore hardware backlight to its exact pre-dimmed levels.
        if let Some(saved) = self.saved_brightness.take() {
            restore_all_displays(&saved);
        }

        let prev_conn_id = self.conn_id;
        if prev_conn_id != INVALID_PRIVACY_MODE_CONN_ID {
            self.conn_id = INVALID_PRIVACY_MODE_CONN_ID;
            if let Some(state) = state {
                let notify_conn_id = if conn_id != INVALID_PRIVACY_MODE_CONN_ID {
                    conn_id
                } else {
                    prev_conn_id
                };
                let impl_key = self.impl_key.clone();
                // Spawn onto a clean thread so we neither block a WH_KEYBOARD_LL callback
                // nor panic if called from inside an existing Tokio runtime (e.g. Data::Close).
                let _ = thread::Builder::new()
                    .name("screen-off-notify".to_owned())
                    .spawn(move || {
                        allow_err!(super::set_privacy_mode_state(
                            notify_conn_id,
                            state,
                            impl_key,
                            1_000,
                        ));
                    });
            }
            log::info!("Screen off mode disabled for conn {}", prev_conn_id);
        }

        Ok(())
    }

    #[inline]
    fn pre_conn_id(&self) -> i32 {
        self.conn_id
    }

    #[inline]
    fn get_impl_key(&self) -> &str {
        &self.impl_key
    }
}

fn to_wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn get_virtual_screen_rect() -> (i32, i32, i32, i32) {
    unsafe {
        let mut x = GetSystemMetrics(SM_XVIRTUALSCREEN);
        let mut y = GetSystemMetrics(SM_YVIRTUALSCREEN);
        let mut w = GetSystemMetrics(SM_CXVIRTUALSCREEN);
        let mut h = GetSystemMetrics(SM_CYVIRTUALSCREEN);
        if w <= 0 || h <= 0 {
            x = 0;
            y = 0;
            w = GetSystemMetrics(SM_CXSCREEN).max(1);
            h = GetSystemMetrics(SM_CYSCREEN).max(1);
        }
        (x, y, w, h)
    }
}

unsafe fn set_window_exclude_from_capture(hwnd: HWND) -> ResultType<()> {
    let user32 = GetModuleHandleA(b"user32.dll\0".as_ptr() as _);
    if user32.is_null() {
        bail!(
            "GetModuleHandleA(user32.dll) failed: {}",
            Error::last_os_error()
        );
    }
    let proc = GetProcAddress(user32, b"SetWindowDisplayAffinity\0".as_ptr() as _);
    if proc.is_null() {
        bail!("SetWindowDisplayAffinity is unavailable on this Windows build");
    }
    let set_affinity: SetWindowDisplayAffinityFn = std::mem::transmute(proc);
    if set_affinity(hwnd, WDA_EXCLUDEFROMCAPTURE) == FALSE {
        bail!(
            "SetWindowDisplayAffinity(WDA_EXCLUDEFROMCAPTURE) failed: {}",
            Error::last_os_error()
        );
    }
    Ok(())
}

unsafe extern "system" fn overlay_wnd_proc(
    hwnd: HWND,
    msg: UINT,
    w_param: WPARAM,
    l_param: LPARAM,
) -> LRESULT {
    match msg {
        WM_NCHITTEST => HTTRANSPARENT as LRESULT,
        WM_MOUSEACTIVATE => MA_NOACTIVATE as LRESULT,
        WM_ERASEBKGND => {
            let mut rc: RECT = zeroed();
            if GetClientRect(hwnd, &mut rc) != FALSE {
                let brush = GetStockObject(BLACK_BRUSH as i32) as HBRUSH;
                FillRect(w_param as HDC, &rc, brush);
            }
            1
        }
        WM_PAINT => {
            let mut ps: PAINTSTRUCT = zeroed();
            let hdc = BeginPaint(hwnd, &mut ps);
            if !hdc.is_null() {
                let brush = GetStockObject(BLACK_BRUSH as i32) as HBRUSH;
                FillRect(hdc, &ps.rcPaint, brush);
            }
            EndPaint(hwnd, &ps);
            0
        }
        WM_TIMER | WM_DISPLAYCHANGE => {
            let (vx, vy, vw, vh) = get_virtual_screen_rect();
            let _ = SetWindowPos(
                hwnd,
                HWND_TOPMOST,
                vx,
                vy,
                vw,
                vh,
                SWP_NOACTIVATE | SWP_SHOWWINDOW | SWP_NOOWNERZORDER,
            );
            0
        }
        WM_SCREEN_OFF_CLOSE => {
            let _ = KillTimer(hwnd, TIMER_KEEP_TOPMOST);
            let _ = DestroyWindow(hwnd);
            0
        }
        WM_DESTROY => {
            PostQuitMessage(0);
            0
        }
        _ => DefWindowProcW(hwnd, msg, w_param, l_param),
    }
}

fn start_overlay_window() -> ResultType<OverlayHandle> {
    let (tx, rx) = mpsc::sync_channel::<Result<usize, String>>(1);

    let handle = thread::Builder::new()
        .name("screen-off-overlay".to_owned())
        .spawn(move || unsafe {
            let hinstance: HINSTANCE = GetModuleHandleW(null());
            let class_name = to_wide_null(OVERLAY_CLASS_NAME);
            let window_title = to_wide_null(OVERLAY_WINDOW_TITLE);

            let wc = WNDCLASSEXW {
                cbSize: size_of::<WNDCLASSEXW>() as UINT,
                style: CS_HREDRAW | CS_VREDRAW,
                lpfnWndProc: Some(overlay_wnd_proc),
                cbClsExtra: 0,
                cbWndExtra: 0,
                hInstance: hinstance,
                hIcon: null_mut(),
                hCursor: null_mut(),
                hbrBackground: GetStockObject(BLACK_BRUSH as i32) as HBRUSH,
                lpszMenuName: null(),
                lpszClassName: class_name.as_ptr(),
                hIconSm: null_mut(),
            };

            if RegisterClassExW(&wc) == 0 {
                let err = GetLastError();
                if err != ERROR_CLASS_ALREADY_EXISTS {
                    let _ = tx.send(Err(format!("RegisterClassExW failed with error {}", err)));
                    return;
                }
            }

            let (vx, vy, vw, vh) = get_virtual_screen_rect();
            let ex_style = WS_EX_TOPMOST
                | WS_EX_TOOLWINDOW
                | WS_EX_LAYERED
                | WS_EX_TRANSPARENT
                | WS_EX_NOACTIVATE;

            let hwnd = CreateWindowExW(
                ex_style,
                class_name.as_ptr(),
                window_title.as_ptr(),
                WS_POPUP,
                vx,
                vy,
                vw,
                vh,
                null_mut(),
                null_mut(),
                hinstance,
                null_mut(),
            );

            if hwnd.is_null() {
                let _ = tx.send(Err(format!(
                    "CreateWindowExW failed: {}",
                    Error::last_os_error()
                )));
                return;
            }

            if SetLayeredWindowAttributes(hwnd, 0, 255, LWA_ALPHA) == FALSE {
                let err = Error::last_os_error();
                let _ = DestroyWindow(hwnd);
                let _ = tx.send(Err(format!("SetLayeredWindowAttributes failed: {}", err)));
                return;
            }

            if let Err(e) = set_window_exclude_from_capture(hwnd) {
                let _ = DestroyWindow(hwnd);
                let _ = tx.send(Err(e.to_string()));
                return;
            }

            let _ = ShowWindow(hwnd, SW_SHOWNOACTIVATE);
            let _ = UpdateWindow(hwnd);
            let _ = SetWindowPos(
                hwnd,
                HWND_TOPMOST,
                vx,
                vy,
                vw,
                vh,
                SWP_NOACTIVATE | SWP_SHOWWINDOW | SWP_NOOWNERZORDER,
            );
            let _ = SetTimer(hwnd, TIMER_KEEP_TOPMOST, TIMER_KEEP_TOPMOST_MS, None);

            // Suppress DWM system/custom cursor rendering on the physical display while
            // this GUI thread stays alive; automatically restored on thread exit or crash.
            let _mag_cursor_guard = MagCursorGuard::hide_system_cursor();

            if tx.send(Ok(hwnd as usize)).is_err() {
                let _ = KillTimer(hwnd, TIMER_KEEP_TOPMOST);
                let _ = DestroyWindow(hwnd);
                return;
            }

            let mut msg = MSG {
                hwnd: null_mut(),
                message: 0,
                wParam: 0,
                lParam: 0,
                time: 0,
                pt: POINT { x: 0, y: 0 },
            };
            while GetMessageW(&mut msg, null_mut(), 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        })?;

    match rx.recv_timeout(Duration::from_secs(3)) {
        Ok(Ok(hwnd)) => Ok(OverlayHandle {
            hwnd,
            thread: Some(handle),
        }),
        Ok(Err(err)) => {
            let _ = handle.join();
            bail!(err)
        }
        Err(e) => {
            bail!("Timed out waiting for screen off overlay window: {}", e)
        }
    }
}

// ---------------------------------------------------------------------------
// Physical Cursor Hiding (DWM MagShowSystemCursor + SetSystemCursor transparent)
// ---------------------------------------------------------------------------

struct MagCursorGuard {
    module: HMODULE,
    uninit: MagUninitializeFn,
    show_cursor: MagShowSystemCursorFn,
    hidden: bool,
}

impl MagCursorGuard {
    unsafe fn hide_system_cursor() -> Option<Self> {
        let mut module = LoadLibraryExA(
            b"magnification.dll\0".as_ptr() as _,
            null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        );
        if module.is_null() {
            module = LoadLibraryA(b"magnification.dll\0".as_ptr() as _);
        }
        if module.is_null() {
            return None;
        }

        let p_init = GetProcAddress(module, b"MagInitialize\0".as_ptr() as _);
        let p_uninit = GetProcAddress(module, b"MagUninitialize\0".as_ptr() as _);
        let p_show = GetProcAddress(module, b"MagShowSystemCursor\0".as_ptr() as _);
        if p_init.is_null() || p_uninit.is_null() || p_show.is_null() {
            FreeLibrary(module);
            return None;
        }

        let mag_init: MagInitializeFn = std::mem::transmute(p_init);
        let mag_uninit: MagUninitializeFn = std::mem::transmute(p_uninit);
        let mag_show: MagShowSystemCursorFn = std::mem::transmute(p_show);

        if mag_init() == FALSE {
            FreeLibrary(module);
            return None;
        }

        let hidden = mag_show(FALSE) != FALSE;
        if !hidden {
            let _ = mag_uninit();
            FreeLibrary(module);
            return None;
        }

        log::debug!("Screen off: hid physical cursor via MagShowSystemCursor(FALSE)");
        Some(Self {
            module,
            uninit: mag_uninit,
            show_cursor: mag_show,
            hidden,
        })
    }
}

impl Drop for MagCursorGuard {
    fn drop(&mut self) {
        unsafe {
            if self.hidden {
                let _ = (self.show_cursor)(TRUE);
                self.hidden = false;
            }
            let _ = (self.uninit)();
            if !self.module.is_null() {
                FreeLibrary(self.module);
                self.module = null_mut();
            }
        }
    }
}

fn cursor_lock_file_path() -> PathBuf {
    std::env::temp_dir().join(CURSOR_LOCK_FILE_NAME)
}

fn recover_stale_cursors_if_needed() {
    if is_system_cursor_blanked() {
        return;
    }
    let path = cursor_lock_file_path();
    if path.exists() {
        log::warn!("Screen off: detected stale cursor lock file, restoring Windows cursors");
        unsafe {
            let _ = SystemParametersInfoW(SPI_SETCURSORS, 0, null_mut(), 0);
        }
        let _ = std::fs::remove_file(path);
    }
}

fn create_transparent_cursor(hinstance: HINSTANCE) -> HCURSOR {
    unsafe {
        let w = GetSystemMetrics(SM_CXCURSOR).max(32);
        let h = GetSystemMetrics(SM_CYCURSOR).max(32);
        // Monochrome cursor masks must be WORD-aligned per scanline.
        let row_bytes = ((w as usize + 15) / 16) * 2;
        let byte_len = row_bytes * (h as usize);
        let and_mask = vec![0xFFu8; byte_len];
        let xor_mask = vec![0x00u8; byte_len];
        CreateCursor(
            hinstance,
            0,
            0,
            w,
            h,
            and_mask.as_ptr() as _,
            xor_mask.as_ptr() as _,
        )
    }
}

fn blank_system_cursors() -> SavedSystemCursors {
    let mut saved = SavedSystemCursors::default();

    // Mark blanked BEFORE mutating any cursor so get_cursor() never forwards a blank cursor
    // bitmap to the remote controller.
    SYSTEM_CURSOR_BLANKED.store(true, Ordering::SeqCst);
    let _ = std::fs::write(cursor_lock_file_path(), b"1");

    unsafe {
        let hinstance: HINSTANCE = GetModuleHandleW(null());
        for &id in SYSTEM_CURSOR_IDS {
            let orig = LoadImageW(
                null_mut(),
                id as usize as *const u16,
                IMAGE_CURSOR,
                0,
                0,
                LR_SHARED | LR_DEFAULTSIZE,
            );
            // Skip newer optional cursor IDs (OCR_PIN/OCR_PERSON) if absent on older Windows 10.
            if orig.is_null() && id >= 32671 {
                continue;
            }
            let copy = if !orig.is_null() {
                CopyIcon(orig as HICON) as HCURSOR
            } else {
                null_mut()
            };

            let blank = create_transparent_cursor(hinstance);
            if blank.is_null() {
                if !copy.is_null() {
                    let _ = DestroyCursor(copy);
                }
                continue;
            }

            if SetSystemCursor(blank, id) != FALSE {
                saved.replaced_count += 1;
                if !copy.is_null() {
                    saved.handles.push((id, copy as usize));
                }
            } else {
                let _ = DestroyCursor(blank);
                if !copy.is_null() {
                    let _ = DestroyCursor(copy);
                }
            }
        }
    }

    if saved.replaced_count == 0 {
        let _ = std::fs::remove_file(cursor_lock_file_path());
        SYSTEM_CURSOR_BLANKED.store(false, Ordering::SeqCst);
        log::debug!("Screen off: SetSystemCursor did not replace any system cursor");
    } else {
        log::debug!(
            "Screen off: blanked {} Windows system cursors (saved {} originals)",
            saved.replaced_count,
            saved.handles.len()
        );
    }

    saved
}

fn restore_system_cursors(mut saved: SavedSystemCursors) {
    let mut need_spi_fallback = saved.handles.len() < saved.replaced_count;
    unsafe {
        for (id, handle) in saved.handles.drain(..) {
            let hcur = handle as HCURSOR;
            if hcur.is_null() {
                need_spi_fallback = true;
                continue;
            }
            if SetSystemCursor(hcur, id) == FALSE {
                let _ = DestroyCursor(hcur);
                need_spi_fallback = true;
            }
        }
        if need_spi_fallback {
            let _ = SystemParametersInfoW(SPI_SETCURSORS, 0, null_mut(), 0);
        }
    }
    let _ = std::fs::remove_file(cursor_lock_file_path());
    SYSTEM_CURSOR_BLANKED.store(false, Ordering::SeqCst);
    log::debug!("Screen off: restored Windows system cursors");
}

// ---------------------------------------------------------------------------
// Hardware Backlight Control (3-layer: \\.\LCD IOCTL -> dxva2 DDC/CI -> WMI)
// ---------------------------------------------------------------------------

fn open_lcd_device() -> Option<HANDLE> {
    let path = to_wide_null(r"\\.\LCD");
    unsafe {
        let handle = CreateFileW(
            path.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            null_mut(),
            OPEN_EXISTING,
            0,
            null_mut(),
        );
        if handle.is_null() || handle == INVALID_HANDLE_VALUE {
            None
        } else {
            Some(handle)
        }
    }
}

fn lcd_query_brightness() -> Option<DisplayBrightness> {
    let handle = open_lcd_device()?;
    let mut brightness = DisplayBrightness {
        uc_display_policy: 0,
        uc_ac_brightness: 0,
        uc_dc_brightness: 0,
    };
    let mut returned: DWORD = 0;
    let ok = unsafe {
        let res = DeviceIoControl(
            handle,
            IOCTL_VIDEO_QUERY_DISPLAY_BRIGHTNESS,
            null_mut(),
            0,
            &mut brightness as *mut DisplayBrightness as _,
            size_of::<DisplayBrightness>() as DWORD,
            &mut returned,
            null_mut(),
        );
        CloseHandle(handle);
        res != FALSE
    };
    if ok {
        Some(brightness)
    } else {
        None
    }
}

fn lcd_query_min_supported_brightness(handle: HANDLE) -> u8 {
    let mut levels = [0u8; 256];
    let mut returned: DWORD = 0;
    let ok = unsafe {
        DeviceIoControl(
            handle,
            IOCTL_VIDEO_QUERY_SUPPORTED_BRIGHTNESS,
            null_mut(),
            0,
            levels.as_mut_ptr() as _,
            levels.len() as DWORD,
            &mut returned,
            null_mut(),
        ) != FALSE
    };
    if ok && returned > 0 {
        let count = (returned as usize).min(levels.len());
        levels[..count].iter().copied().min().unwrap_or(0)
    } else {
        0
    }
}

fn lcd_set_brightness(mut target: DisplayBrightness) -> bool {
    let Some(handle) = open_lcd_device() else {
        return false;
    };
    if target.uc_display_policy == 0 {
        target.uc_display_policy = DISPLAYPOLICY_BOTH;
    }
    let mut returned: DWORD = 0;
    let ok = unsafe {
        let mut res = DeviceIoControl(
            handle,
            IOCTL_VIDEO_SET_DISPLAY_BRIGHTNESS,
            &mut target as *mut DisplayBrightness as _,
            size_of::<DisplayBrightness>() as DWORD,
            null_mut(),
            0,
            &mut returned,
            null_mut(),
        ) != FALSE;
        // Some OEM panels reject brightness 0 when their minimum supported table entry is > 0.
        if !res && target.uc_ac_brightness == 0 && target.uc_dc_brightness == 0 {
            let min_level = lcd_query_min_supported_brightness(handle);
            if min_level > 0 {
                target.uc_ac_brightness = min_level;
                target.uc_dc_brightness = min_level;
                res = DeviceIoControl(
                    handle,
                    IOCTL_VIDEO_SET_DISPLAY_BRIGHTNESS,
                    &mut target as *mut DisplayBrightness as _,
                    size_of::<DisplayBrightness>() as DWORD,
                    null_mut(),
                    0,
                    &mut returned,
                    null_mut(),
                ) != FALSE;
            }
        }
        CloseHandle(handle);
        res
    };
    ok
}

struct Dxva2Lib {
    module: HMODULE,
    get_num: GetNumberOfPhysicalMonitorsFromHmonitorFn,
    get_monitors: GetPhysicalMonitorsFromHmonitorFn,
    destroy_monitors: DestroyPhysicalMonitorsFn,
    get_brightness: Option<GetMonitorBrightnessFn>,
    set_brightness: Option<SetMonitorBrightnessFn>,
    get_vcp: Option<GetVcpFeatureFn>,
    set_vcp: Option<SetVcpFeatureFn>,
}

impl Dxva2Lib {
    unsafe fn load() -> Option<Self> {
        let mut module = LoadLibraryExA(
            b"dxva2.dll\0".as_ptr() as _,
            null_mut(),
            LOAD_LIBRARY_SEARCH_SYSTEM32,
        );
        if module.is_null() {
            module = LoadLibraryA(b"dxva2.dll\0".as_ptr() as _);
        }
        if module.is_null() {
            return None;
        }

        let p_get_num = GetProcAddress(
            module,
            b"GetNumberOfPhysicalMonitorsFromHMONITOR\0".as_ptr() as _,
        );
        let p_get_monitors =
            GetProcAddress(module, b"GetPhysicalMonitorsFromHMONITOR\0".as_ptr() as _);
        let p_destroy = GetProcAddress(module, b"DestroyPhysicalMonitors\0".as_ptr() as _);

        if p_get_num.is_null() || p_get_monitors.is_null() || p_destroy.is_null() {
            FreeLibrary(module);
            return None;
        }

        let p_get_b = GetProcAddress(module, b"GetMonitorBrightness\0".as_ptr() as _);
        let p_set_b = GetProcAddress(module, b"SetMonitorBrightness\0".as_ptr() as _);
        let p_get_vcp = GetProcAddress(module, b"GetVCPFeatureAndVCPFeatureReply\0".as_ptr() as _);
        let p_set_vcp = GetProcAddress(module, b"SetVCPFeature\0".as_ptr() as _);

        Some(Self {
            module,
            get_num: std::mem::transmute(p_get_num),
            get_monitors: std::mem::transmute(p_get_monitors),
            destroy_monitors: std::mem::transmute(p_destroy),
            get_brightness: if p_get_b.is_null() {
                None
            } else {
                Some(std::mem::transmute(p_get_b))
            },
            set_brightness: if p_set_b.is_null() {
                None
            } else {
                Some(std::mem::transmute(p_set_b))
            },
            get_vcp: if p_get_vcp.is_null() {
                None
            } else {
                Some(std::mem::transmute(p_get_vcp))
            },
            set_vcp: if p_set_vcp.is_null() {
                None
            } else {
                Some(std::mem::transmute(p_set_vcp))
            },
        })
    }
}

impl Drop for Dxva2Lib {
    fn drop(&mut self) {
        if !self.module.is_null() {
            unsafe {
                FreeLibrary(self.module);
            }
            self.module = null_mut();
        }
    }
}

unsafe extern "system" fn enum_hmonitors_proc(
    hmon: HMONITOR,
    _hdc: HDC,
    _rect: *mut RECT,
    lparam: LPARAM,
) -> BOOL {
    let list = &mut *(lparam as *mut Vec<HMONITOR>);
    list.push(hmon);
    TRUE
}

fn enumerate_hmonitors() -> Vec<HMONITOR> {
    let mut monitors = Vec::new();
    unsafe {
        let _ = EnumDisplayMonitors(
            NULL as _,
            NULL as _,
            Some(enum_hmonitors_proc),
            &mut monitors as *mut Vec<HMONITOR> as LPARAM,
        );
    }
    monitors
}

fn trim_utf16_desc(buf: &[u16]) -> Vec<u16> {
    let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    buf[..len].to_vec()
}

fn ddc_snapshot_all() -> Vec<SavedDdcMonitor> {
    let mut saved = Vec::new();
    let Some(dxva2) = (unsafe { Dxva2Lib::load() }) else {
        return saved;
    };
    let hmonitors = enumerate_hmonitors();
    let mut ordinal: usize = 0;

    for hmon in hmonitors {
        unsafe {
            let mut count: DWORD = 0;
            if (dxva2.get_num)(hmon, &mut count) == FALSE || count == 0 {
                continue;
            }
            let mut phys: Vec<PhysicalMonitor> = vec![zeroed(); count as usize];
            if (dxva2.get_monitors)(hmon, count, phys.as_mut_ptr()) == FALSE {
                continue;
            }
            for pm in &phys {
                let mut hl_brightness = None;
                let mut hl_min: DWORD = 0;
                let mut vcp_luminance = None;
                let mut vcp_contrast = None;

                if let Some(get_b) = dxva2.get_brightness {
                    let mut min_b: DWORD = 0;
                    let mut cur_b: DWORD = 0;
                    let mut max_b: DWORD = 0;
                    if get_b(pm.h_physical_monitor, &mut min_b, &mut cur_b, &mut max_b) != FALSE
                        && cur_b > min_b
                    {
                        hl_brightness = Some(cur_b);
                        hl_min = min_b;
                    }
                }

                if let Some(get_vcp) = dxva2.get_vcp {
                    if hl_brightness.is_none() {
                        let mut cur_v: DWORD = 0;
                        let mut max_v: DWORD = 0;
                        if get_vcp(
                            pm.h_physical_monitor,
                            VCP_LUMINANCE,
                            null_mut(),
                            &mut cur_v,
                            &mut max_v,
                        ) != FALSE
                            && cur_v > 0
                        {
                            vcp_luminance = Some(cur_v);
                        }
                    }

                    let mut cur_c: DWORD = 0;
                    let mut max_c: DWORD = 0;
                    if get_vcp(
                        pm.h_physical_monitor,
                        VCP_CONTRAST,
                        null_mut(),
                        &mut cur_c,
                        &mut max_c,
                    ) != FALSE
                        && cur_c > 0
                    {
                        vcp_contrast = Some(cur_c);
                    }
                }

                if hl_brightness.is_some() || vcp_luminance.is_some() || vcp_contrast.is_some() {
                    saved.push(SavedDdcMonitor {
                        ordinal,
                        description: trim_utf16_desc(&pm.sz_physical_monitor_description),
                        hl_brightness,
                        hl_min,
                        vcp_luminance,
                        vcp_contrast,
                    });
                }
                ordinal += 1;
            }
            let _ = (dxva2.destroy_monitors)(count, phys.as_mut_ptr());
        }
    }

    saved
}

fn ddc_apply_dim(targets: &[SavedDdcMonitor]) -> usize {
    if targets.is_empty() {
        return 0;
    }
    let Some(dxva2) = (unsafe { Dxva2Lib::load() }) else {
        return 0;
    };
    let hmonitors = enumerate_hmonitors();
    let mut ordinal: usize = 0;
    let mut dimmed = 0usize;

    for hmon in hmonitors {
        unsafe {
            let mut count: DWORD = 0;
            if (dxva2.get_num)(hmon, &mut count) == FALSE || count == 0 {
                continue;
            }
            let mut phys: Vec<PhysicalMonitor> = vec![zeroed(); count as usize];
            if (dxva2.get_monitors)(hmon, count, phys.as_mut_ptr()) == FALSE {
                continue;
            }
            for pm in &phys {
                if let Some(entry) = targets.iter().find(|t| t.ordinal == ordinal) {
                    let mut changed = false;
                    if entry.hl_brightness.is_some() {
                        if let Some(set_b) = dxva2.set_brightness {
                            if set_b(pm.h_physical_monitor, entry.hl_min) != FALSE {
                                changed = true;
                            }
                        }
                    } else if entry.vcp_luminance.is_some() {
                        if let Some(set_vcp) = dxva2.set_vcp {
                            if set_vcp(pm.h_physical_monitor, VCP_LUMINANCE, 0) != FALSE {
                                changed = true;
                            }
                        }
                    }
                    if entry.vcp_contrast.is_some() {
                        if let Some(set_vcp) = dxva2.set_vcp {
                            if set_vcp(pm.h_physical_monitor, VCP_CONTRAST, 0) != FALSE {
                                changed = true;
                            }
                        }
                    }
                    if changed {
                        dimmed += 1;
                    }
                }
                ordinal += 1;
            }
            let _ = (dxva2.destroy_monitors)(count, phys.as_mut_ptr());
        }
    }

    dimmed
}

fn ddc_restore_all(targets: &[SavedDdcMonitor]) {
    if targets.is_empty() {
        return;
    }
    let Some(dxva2) = (unsafe { Dxva2Lib::load() }) else {
        return;
    };
    let hmonitors = enumerate_hmonitors();
    let mut ordinal: usize = 0;

    for hmon in hmonitors {
        unsafe {
            let mut count: DWORD = 0;
            if (dxva2.get_num)(hmon, &mut count) == FALSE || count == 0 {
                continue;
            }
            let mut phys: Vec<PhysicalMonitor> = vec![zeroed(); count as usize];
            if (dxva2.get_monitors)(hmon, count, phys.as_mut_ptr()) == FALSE {
                continue;
            }
            for pm in &phys {
                let desc = trim_utf16_desc(&pm.sz_physical_monitor_description);
                let entry = targets
                    .iter()
                    .find(|t| t.ordinal == ordinal && t.description == desc)
                    .or_else(|| targets.iter().find(|t| t.ordinal == ordinal));
                if let Some(entry) = entry {
                    if let Some(contrast) = entry.vcp_contrast {
                        if let Some(set_vcp) = dxva2.set_vcp {
                            let _ = set_vcp(pm.h_physical_monitor, VCP_CONTRAST, contrast);
                        }
                    }
                    if let Some(brightness) = entry.hl_brightness {
                        if let Some(set_b) = dxva2.set_brightness {
                            let _ = set_b(pm.h_physical_monitor, brightness);
                        }
                    } else if let Some(lum) = entry.vcp_luminance {
                        if let Some(set_vcp) = dxva2.set_vcp {
                            let _ = set_vcp(pm.h_physical_monitor, VCP_LUMINANCE, lum);
                        }
                    }
                }
                ordinal += 1;
            }
            let _ = (dxva2.destroy_monitors)(count, phys.as_mut_ptr());
        }
    }
}

fn powershell_exe_path() -> std::path::PathBuf {
    if let Some(root) = std::env::var_os("SystemRoot") {
        let p = std::path::PathBuf::from(root)
            .join("System32")
            .join("WindowsPowerShell")
            .join("v1.0")
            .join("powershell.exe");
        if p.exists() {
            return p;
        }
    }
    std::path::PathBuf::from("powershell.exe")
}

fn wmi_query_and_dim_brightness() -> Option<u8> {
    let script = concat!(
        "$b = Get-CimInstance -Namespace root/WMI -ClassName WmiMonitorBrightness -ErrorAction Stop | Select-Object -First 1; ",
        "$cur = [int]$b.CurrentBrightness; ",
        "$min = if ($b.Level -and $b.Level.Length -gt 0) { [int]$b.Level[0] } else { 0 }; ",
        "$m = Get-CimInstance -Namespace root/WMI -ClassName WmiMonitorBrightnessMethods -ErrorAction Stop | Select-Object -First 1; ",
        "$null = $m.WmiSetBrightness(0, $min); ",
        "Write-Output $cur"
    );
    let output = Command::new(powershell_exe_path())
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle",
            "Hidden",
            "-Command",
            script,
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    stdout.trim().parse::<u8>().ok()
}

fn wmi_restore_brightness(level: u8) {
    let script = format!(
        "$m = Get-CimInstance -Namespace root/WMI -ClassName WmiMonitorBrightnessMethods -ErrorAction SilentlyContinue | Select-Object -First 1; if ($m) {{ $null = $m.WmiSetBrightness(0, {}) }}",
        level
    );
    let _ = Command::new(powershell_exe_path())
        .args([
            "-NoProfile",
            "-NonInteractive",
            "-WindowStyle",
            "Hidden",
            "-Command",
            &script,
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .output();
}

fn dim_all_displays() -> SavedBrightnessState {
    // Phase 1: Snapshot ALL layers BEFORE mutating any brightness so DDC/CI cannot
    // observe a 0% value that \\.\LCD already wrote to the same internal panel.
    let orig_lcd = lcd_query_brightness();
    let orig_ddc = ddc_snapshot_all();

    let mut saved = SavedBrightnessState::default();

    // Phase 2: Dim via \\.\LCD IOCTL (fastest & deepest hardware dim on laptops/eDP AIOs).
    let mut lcd_dimmed = false;
    if let Some(orig) = orig_lcd {
        let zero = DisplayBrightness {
            uc_display_policy: DISPLAYPOLICY_BOTH,
            uc_ac_brightness: 0,
            uc_dc_brightness: 0,
        };
        if lcd_set_brightness(zero) {
            saved.lcd = Some(orig);
            lcd_dimmed = true;
            log::debug!(
                "Screen off: dimmed \\\\.\\LCD backlight (saved ac={}, dc={})",
                orig.uc_ac_brightness,
                orig.uc_dc_brightness
            );
        }
    }

    // Phase 3: Dim via DDC/CI (AIO internal DDC panels & external monitors).
    let ddc_dimmed = ddc_apply_dim(&orig_ddc);
    if ddc_dimmed > 0 {
        saved.ddc_monitors = orig_ddc;
        log::debug!("Screen off: dimmed {} monitor(s) via DDC/CI", ddc_dimmed);
    }

    // Phase 4: WMI fallback whenever \\.\LCD couldn't be opened/dimmed (e.g. non-elevated
    // portable mode or AIO internal panels where DDC/CI contrast alone didn't dim backlight).
    if !lcd_dimmed {
        if let Some(orig_wmi) = wmi_query_and_dim_brightness() {
            saved.wmi_brightness = Some(orig_wmi);
            log::info!("Screen off: dimmed backlight via WMI (saved {})", orig_wmi);
        } else if ddc_dimmed == 0 {
            log::info!(
                "Screen off: hardware backlight API unavailable; relying on pure-black curtain"
            );
        }
    }

    saved
}

fn restore_all_displays(saved: &SavedBrightnessState) {
    // Restore DDC/CI first, then \\.\LCD last so the internal laptop/AIO panel always ends
    // at its exact original \\.\LCD brightness even if dxva2 also saw the internal monitor.
    if !saved.ddc_monitors.is_empty() {
        ddc_restore_all(&saved.ddc_monitors);
    }
    if let Some(orig_lcd) = saved.lcd {
        let _ = lcd_set_brightness(orig_lcd);
    }
    if let Some(orig_wmi) = saved.wmi_brightness {
        wmi_restore_brightness(orig_wmi);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_display_brightness_abi_layout() {
        assert_eq!(size_of::<DisplayBrightness>(), 3);
        assert_eq!(
            size_of::<PhysicalMonitor>(),
            size_of::<HANDLE>() + PHYSICAL_MONITOR_DESCRIPTION_SIZE * size_of::<u16>()
        );
    }

    #[test]
    fn test_trim_utf16_desc() {
        let mut buf = [0u16; 8];
        buf[0] = b'A' as u16;
        buf[1] = b'I' as u16;
        buf[2] = b'O' as u16;
        assert_eq!(
            trim_utf16_desc(&buf),
            vec![b'A' as u16, b'I' as u16, b'O' as u16]
        );
    }
}
