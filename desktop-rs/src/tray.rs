//! Нативная иконка в системном трее Windows (pure `windows-sys`) и хелперы управления окном.

use std::sync::{Arc, Mutex};

/// Визуальное состояние значка в системном трее.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum TrayVisualState {
    Disconnected = 0,
    Connected = 1,
    Warning = 2,
    Error = 3,
}

impl TrayVisualState {
    #[cfg_attr(not(any(target_os = "windows", target_os = "linux")), allow(dead_code))]
    fn from_u8(raw: u8) -> Self {
        match raw {
            1 => Self::Connected,
            2 => Self::Warning,
            3 => Self::Error,
            _ => Self::Disconnected,
        }
    }

    #[cfg_attr(
        not(any(target_os = "windows", target_os = "linux", test)),
        allow(dead_code)
    )]
    fn accent_rgb(self) -> [u8; 3] {
        match self {
            Self::Disconnected => [0x9C, 0xA3, 0xAF], // серый
            Self::Connected => [0x38, 0xBD, 0xF8],    // синий
            Self::Warning => [0xFA, 0xCC, 0x15],      // жёлтый
            Self::Error => [0xEF, 0x44, 0x44],        // красный
        }
    }
}

pub fn visual_state_from_runtime(
    status: &str,
    has_error: bool,
    has_warning: bool,
) -> TrayVisualState {
    if status == "error" || has_error {
        TrayVisualState::Error
    } else if status == "connecting" || status == "reconnecting" || has_warning {
        TrayVisualState::Warning
    } else if status == "connected" {
        TrayVisualState::Connected
    } else {
        TrayVisualState::Disconnected
    }
}

#[cfg(target_os = "windows")]
mod imp {
    use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU8, AtomicU32, Ordering};
    use std::sync::{Arc, Mutex, OnceLock};
    use std::thread::JoinHandle;

    use super::TrayVisualState;
    use windows_sys::Win32::Foundation::{
        BOOL, CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HMODULE, HWND, LPARAM, LRESULT,
        POINT, WPARAM,
    };
    use windows_sys::Win32::Graphics::Gdi::{CreateBitmap, DeleteObject};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::System::Threading::GetCurrentThreadId;
    use windows_sys::Win32::UI::Shell::{
        NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW,
        Shell_NotifyIconW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        AllowSetForegroundWindow, AppendMenuW, CreateIconIndirect, CreatePopupMenu,
        CreateWindowExW, DefWindowProcW, DestroyIcon, DestroyMenu, DestroyWindow, DispatchMessageW,
        EnumThreadWindows, FindWindowW, GW_OWNER, GetCursorPos, GetMessageW, GetWindow,
        GetWindowTextW, HICON, ICONINFO, IDI_APPLICATION, IsIconic, IsWindow, IsWindowVisible,
        IsZoomed, LoadIconW, MF_CHECKED, MF_GRAYED, MF_SEPARATOR, MF_STRING, MF_UNCHECKED, MSG,
        PostMessageW, PostQuitMessage, RegisterClassW, RegisterWindowMessageW, SW_HIDE,
        SW_MAXIMIZE, SW_RESTORE, SW_SHOW, SetForegroundWindow, ShowWindow, ShowWindowAsync,
        TPM_BOTTOMALIGN, TPM_LEFTALIGN, TPM_RIGHTBUTTON, TrackPopupMenu, TranslateMessage, WM_APP,
        WM_CANCELMODE, WM_CLOSE, WM_COMMAND, WM_CONTEXTMENU, WM_DESTROY, WM_ENDSESSION,
        WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_NULL, WM_QUERYENDSESSION, WM_RBUTTONUP, WNDCLASSW,
        WS_OVERLAPPED,
    };

    const WM_APP_TRAY: u32 = WM_APP + 1;
    const WM_APP_UPDATE_TIP: u32 = WM_APP + 2;
    const WM_APP_SHOW_MAIN: u32 = WM_APP + 3;
    const WM_APP_SET_HOTKEY: u32 = WM_APP + 4;
    const WM_HOTKEY: u32 = 0x0312;
    const WM_TIMER: u32 = 0x0113;
    const TIMER_RETRY_TRAY_ADD: usize = 1;
    const MAX_TRAY_ADD_RETRIES: u32 = 20;
    const HOTKEY_TOGGLE_ID: i32 = 1;
    const MOD_ALT: u32 = 0x0001;
    const MOD_CONTROL: u32 = 0x0002;
    const MOD_NOREPEAT: u32 = 0x4000;

    unsafe extern "system" {
        fn RegisterHotKey(hWnd: HWND, id: i32, fsModifiers: u32, vk: u32) -> BOOL;
        fn UnregisterHotKey(hWnd: HWND, id: i32) -> BOOL;
        fn SetTimer(
            hWnd: HWND,
            nIDEvent: usize,
            uElapse: u32,
            lpTimerFunc: *const std::ffi::c_void,
        ) -> usize;
        fn KillTimer(hWnd: HWND, uIDEvent: usize) -> BOOL;
    }

    const TRAY_ICON_ID: u32 = 1;
    const IDM_SHOW: usize = 1001;
    const IDM_TOGGLE_VPN: usize = 1002;
    const IDM_EXIT: usize = 1003;
    const IDM_TOGGLE_AUTOSTART: usize = 1004;

    static EVENT_QUEUE: OnceLock<Arc<Mutex<Vec<String>>>> = OnceLock::new();
    static INSTANCE_MUTEX: AtomicIsize = AtomicIsize::new(0);
    static MAIN_HWND: AtomicIsize = AtomicIsize::new(0);
    static TRAY_HWND: AtomicIsize = AtomicIsize::new(0);
    static TASKBAR_CREATED_MSG: AtomicU32 = AtomicU32::new(0);
    static VISUAL_STATE: AtomicU8 = AtomicU8::new(0);
    static STATE_ICONS: [AtomicIsize; 4] = [
        AtomicIsize::new(0),
        AtomicIsize::new(0),
        AtomicIsize::new(0),
        AtomicIsize::new(0),
    ];
    static LANG_EN: AtomicBool = AtomicBool::new(false);
    static HOTKEY_ENABLED: AtomicBool = AtomicBool::new(false);
    static AUTOSTART: AtomicBool = AtomicBool::new(false);
    static TRAY_THREAD: Mutex<Option<JoinHandle<()>>> = Mutex::new(None);
    static STARTED: AtomicBool = AtomicBool::new(false);
    static STARTED_HIDDEN: AtomicBool = AtomicBool::new(false);
    static SHUTDOWN_REQ: AtomicBool = AtomicBool::new(false);
    static TRAY_ADD_RETRIES: AtomicU32 = AtomicU32::new(0);

    fn to_wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn push_event(ev: &str) {
        if let Some(q) = EVENT_QUEUE.get()
            && let Ok(mut guard) = q.lock()
        {
            guard.push(ev.to_string());
        }
    }

    fn current_visual_state() -> TrayVisualState {
        TrayVisualState::from_u8(VISUAL_STATE.load(Ordering::Relaxed))
    }

    fn tooltip_text() -> String {
        let st = current_visual_state();
        let en = LANG_EN.load(Ordering::Relaxed);
        match (en, st) {
            (true, TrayVisualState::Connected) => "Tachyon — Connected".to_string(),
            (true, TrayVisualState::Warning) => "Tachyon — Warning / Connecting".to_string(),
            (true, TrayVisualState::Error) => "Tachyon — Error".to_string(),
            (true, TrayVisualState::Disconnected) => "Tachyon — Disconnected".to_string(),
            (false, TrayVisualState::Connected) => "Tachyon — Подключено".to_string(),
            (false, TrayVisualState::Warning) => {
                "Tachyon — Предупреждение / Подключение".to_string()
            }
            (false, TrayVisualState::Error) => "Tachyon — Сбой / Ошибка".to_string(),
            (false, TrayVisualState::Disconnected) => "Tachyon — Отключено".to_string(),
        }
    }

    unsafe fn get_or_create_state_icon(state: TrayVisualState) -> HICON {
        let slot = &STATE_ICONS[state as usize];
        let cached = slot.load(Ordering::Acquire);
        if cached != 0 {
            return cached as HICON;
        }
        const ICON_SIZE: u32 = 32;
        if let Some(mut rgba) =
            super::build_tray_rgba_icon(include_bytes!("../assets/AppIcon.png"), state, ICON_SIZE)
        {
            for px in rgba.as_chunks_mut::<4>().0 {
                px.swap(0, 2); // RGBA -> BGRA
            }
            let mask = vec![0u8; (ICON_SIZE * (ICON_SIZE / 8)) as usize];
            let hbm_color = unsafe {
                CreateBitmap(
                    ICON_SIZE as i32,
                    ICON_SIZE as i32,
                    1,
                    32,
                    rgba.as_ptr().cast(),
                )
            };
            let hbm_mask = unsafe {
                CreateBitmap(
                    ICON_SIZE as i32,
                    ICON_SIZE as i32,
                    1,
                    1,
                    mask.as_ptr().cast(),
                )
            };
            if !hbm_color.is_null() && !hbm_mask.is_null() {
                let info = ICONINFO {
                    fIcon: 1,
                    xHotspot: 0,
                    yHotspot: 0,
                    hbmMask: hbm_mask,
                    hbmColor: hbm_color,
                };
                let hicon = unsafe { CreateIconIndirect(&info) };
                unsafe {
                    let _ = DeleteObject(hbm_color);
                    let _ = DeleteObject(hbm_mask);
                }
                if !hicon.is_null() {
                    if slot
                        .compare_exchange(0, hicon as isize, Ordering::AcqRel, Ordering::Acquire)
                        .is_err()
                    {
                        unsafe {
                            let _ = DestroyIcon(hicon);
                        }
                        return slot.load(Ordering::Acquire) as HICON;
                    }
                    return hicon;
                }
            } else {
                unsafe {
                    if !hbm_color.is_null() {
                        let _ = DeleteObject(hbm_color);
                    }
                    if !hbm_mask.is_null() {
                        let _ = DeleteObject(hbm_mask);
                    }
                }
            }
        }
        let hinst: HMODULE = unsafe { GetModuleHandleW(std::ptr::null()) };
        let hicon = unsafe { LoadIconW(hinst, std::ptr::without_provenance::<u16>(1)) };
        if !hicon.is_null() {
            hicon
        } else {
            unsafe { LoadIconW(std::ptr::null_mut(), IDI_APPLICATION) }
        }
    }

    unsafe fn fill_notify_icon_data(hwnd: HWND) -> NOTIFYICONDATAW {
        let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = hwnd;
        nid.uID = TRAY_ICON_ID;
        nid.uFlags = NIF_MESSAGE | NIF_TIP | NIF_ICON;
        nid.uCallbackMessage = WM_APP_TRAY;
        nid.hIcon = unsafe { get_or_create_state_icon(current_visual_state()) };
        let tip: Vec<u16> = tooltip_text().encode_utf16().collect();
        let copy_len = tip.len().min(nid.szTip.len().saturating_sub(1));
        nid.szTip[..copy_len].copy_from_slice(&tip[..copy_len]);
        nid.szTip[copy_len] = 0;
        nid
    }

    unsafe fn add_or_update_tray_icon(hwnd: HWND, add: bool) -> bool {
        let nid = unsafe { fill_notify_icon_data(hwnd) };
        let msg = if add { NIM_ADD } else { NIM_MODIFY };
        let ok = unsafe { Shell_NotifyIconW(msg, &nid) != 0 };
        if add {
            if ok {
                TRAY_ADD_RETRIES.store(0, Ordering::Relaxed);
                unsafe {
                    let _ = KillTimer(hwnd, TIMER_RETRY_TRAY_ADD);
                }
            } else {
                let retries = TRAY_ADD_RETRIES.fetch_add(1, Ordering::Relaxed);
                if retries < MAX_TRAY_ADD_RETRIES && !SHUTDOWN_REQ.load(Ordering::SeqCst) {
                    unsafe {
                        let _ = SetTimer(hwnd, TIMER_RETRY_TRAY_ADD, 1500, std::ptr::null());
                    }
                } else {
                    unsafe {
                        let _ = KillTimer(hwnd, TIMER_RETRY_TRAY_ADD);
                    }
                }
            }
        }
        ok
    }

    unsafe fn remove_tray_icon(hwnd: HWND) {
        let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = hwnd;
        nid.uID = TRAY_ICON_ID;
        unsafe {
            let _ = Shell_NotifyIconW(NIM_DELETE, &nid);
        }
    }

    unsafe fn show_context_menu(hwnd: HWND) {
        let hmenu = unsafe { CreatePopupMenu() };
        if hmenu.is_null() {
            return;
        }
        let vis = current_visual_state();
        let conn = vis == TrayVisualState::Connected;
        let en = LANG_EN.load(Ordering::Relaxed);

        let status_label = to_wide(match (en, vis) {
            (true, TrayVisualState::Connected) => "Status: Connected",
            (true, TrayVisualState::Warning) => "Status: Warning",
            (true, TrayVisualState::Error) => "Status: Error",
            (true, TrayVisualState::Disconnected) => "Status: Disconnected",
            (false, TrayVisualState::Connected) => "Статус: Подключено",
            (false, TrayVisualState::Warning) => "Статус: Предупреждение",
            (false, TrayVisualState::Error) => "Статус: Сбой / Ошибка",
            (false, TrayVisualState::Disconnected) => "Статус: Отключено",
        });
        let show_label = to_wide(if en {
            "Open Tachyon"
        } else {
            "Открыть Tachyon"
        });
        let toggle_label = to_wide(match (en, conn) {
            (true, true) => "Disconnect",
            (true, false) => "Connect",
            (false, true) => "Отключить",
            (false, false) => "Подключить",
        });
        let autostart_label = to_wide(if en {
            "Launch at OS Startup"
        } else {
            "Автозапуск с системой"
        });
        let exit_label = to_wide(if en { "Exit" } else { "Выход" });

        unsafe {
            AppendMenuW(hmenu, MF_STRING | MF_GRAYED, 0, status_label.as_ptr());
            AppendMenuW(hmenu, MF_SEPARATOR, 0, std::ptr::null());
            AppendMenuW(hmenu, MF_STRING, IDM_SHOW, show_label.as_ptr());
            AppendMenuW(hmenu, MF_STRING, IDM_TOGGLE_VPN, toggle_label.as_ptr());
            AppendMenuW(hmenu, MF_SEPARATOR, 0, std::ptr::null());
            let autostart_flags = MF_STRING
                | if AUTOSTART.load(Ordering::Relaxed) {
                    MF_CHECKED
                } else {
                    MF_UNCHECKED
                };
            AppendMenuW(
                hmenu,
                autostart_flags,
                IDM_TOGGLE_AUTOSTART,
                autostart_label.as_ptr(),
            );
            AppendMenuW(hmenu, MF_SEPARATOR, 0, std::ptr::null());
            AppendMenuW(hmenu, MF_STRING, IDM_EXIT, exit_label.as_ptr());

            let mut pt = POINT { x: 0, y: 0 };
            let _ = GetCursorPos(&mut pt);
            let _ = SetForegroundWindow(hwnd);
            let _ = TrackPopupMenu(
                hmenu,
                TPM_LEFTALIGN | TPM_BOTTOMALIGN | TPM_RIGHTBUTTON,
                pt.x,
                pt.y,
                0,
                hwnd,
                std::ptr::null(),
            );
            let _ = PostMessageW(hwnd, WM_NULL, 0, 0);
            let _ = DestroyMenu(hmenu);
        }
    }

    unsafe extern "system" fn tray_wndproc(
        hwnd: HWND,
        msg: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        let taskbar_msg = TASKBAR_CREATED_MSG.load(Ordering::Relaxed);
        if taskbar_msg != 0 && msg == taskbar_msg {
            TRAY_ADD_RETRIES.store(0, Ordering::Relaxed);
            let _ = unsafe { add_or_update_tray_icon(hwnd, true) };
            return 0;
        }

        match msg {
            WM_TIMER => {
                if wparam == TIMER_RETRY_TRAY_ADD {
                    let _ = unsafe { add_or_update_tray_icon(hwnd, true) };
                }
                0
            }
            WM_APP_TRAY => {
                let mouse_msg = (lparam as u32) & 0xFFFF;
                if mouse_msg == WM_LBUTTONUP || mouse_msg == WM_LBUTTONDBLCLK {
                    show_from_tray();
                } else if mouse_msg == WM_RBUTTONUP || mouse_msg == WM_CONTEXTMENU {
                    unsafe { show_context_menu(hwnd) };
                }
                0
            }
            WM_APP_UPDATE_TIP => {
                let _ = unsafe { add_or_update_tray_icon(hwnd, false) };
                0
            }
            WM_APP_SHOW_MAIN => {
                show_from_tray();
                0
            }
            WM_APP_SET_HOTKEY => {
                unsafe {
                    let _ = KillTimer(hwnd, TIMER_RETRY_TRAY_ADD);
                    let _ = UnregisterHotKey(hwnd, HOTKEY_TOGGLE_ID);
                    if wparam != 0 {
                        let _ = RegisterHotKey(
                            hwnd,
                            HOTKEY_TOGGLE_ID,
                            MOD_CONTROL | MOD_ALT | MOD_NOREPEAT,
                            b'T' as u32,
                        );
                    }
                }
                0
            }
            WM_HOTKEY => {
                if wparam as i32 == HOTKEY_TOGGLE_ID {
                    push_event("tray:toggle-vpn");
                }
                0
            }
            WM_COMMAND => {
                let cmd = wparam & 0xFFFF;
                match cmd {
                    IDM_SHOW => show_from_tray(),
                    IDM_TOGGLE_VPN => push_event("tray:toggle-vpn"),
                    IDM_TOGGLE_AUTOSTART => push_event("tray:toggle-autostart"),
                    IDM_EXIT => push_event("tray:exit"),
                    _ => {}
                }
                0
            }
            WM_QUERYENDSESSION => 1,
            WM_ENDSESSION => {
                if wparam != 0 {
                    push_event("tray:exit");
                }
                0
            }
            WM_CLOSE => {
                if SHUTDOWN_REQ.load(Ordering::SeqCst) {
                    unsafe {
                        let _ = DestroyWindow(hwnd);
                    }
                } else {
                    // Внешнее закрытие (например, WiX CloseApplication при обновлении MSI):
                    // даём основному приложению корректно отключить туннель и выйти.
                    push_event("tray:exit");
                }
                0
            }
            WM_DESTROY => {
                unsafe {
                    let _ = KillTimer(hwnd, TIMER_RETRY_TRAY_ADD);
                    let _ = UnregisterHotKey(hwnd, HOTKEY_TOGGLE_ID);
                    remove_tray_icon(hwnd);
                    for slot in &STATE_ICONS {
                        let raw = slot.swap(0, Ordering::SeqCst);
                        if raw != 0 {
                            let _ = DestroyIcon(raw as HICON);
                        }
                    }
                    PostQuitMessage(0);
                }
                TRAY_HWND.store(0, Ordering::SeqCst);
                0
            }
            _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
        }
    }

    pub fn init(event_queue: Arc<Mutex<Vec<String>>>) {
        let _ = EVENT_QUEUE.set(event_queue);
        if STARTED.swap(true, Ordering::AcqRel) {
            return;
        }
        let handle = std::thread::Builder::new()
            .name("tachyon-tray".to_string())
            .spawn(|| unsafe {
                let hinst: HMODULE = GetModuleHandleW(std::ptr::null());
                let cls_name = to_wide("TachyonTrayMsgWindow");
                let wc = WNDCLASSW {
                    style: 0,
                    lpfnWndProc: Some(tray_wndproc),
                    cbClsExtra: 0,
                    cbWndExtra: 0,
                    hInstance: hinst,
                    hIcon: std::ptr::null_mut(),
                    hCursor: std::ptr::null_mut(),
                    hbrBackground: std::ptr::null_mut(),
                    lpszMenuName: std::ptr::null(),
                    lpszClassName: cls_name.as_ptr(),
                };
                let _ = RegisterClassW(&wc);

                let tb_name = to_wide("TaskbarCreated");
                TASKBAR_CREATED_MSG
                    .store(RegisterWindowMessageW(tb_name.as_ptr()), Ordering::Relaxed);

                let win_title = to_wide("Tachyon Tray");
                let hwnd = CreateWindowExW(
                    0,
                    cls_name.as_ptr(),
                    win_title.as_ptr(),
                    WS_OVERLAPPED,
                    0,
                    0,
                    0,
                    0,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    hinst,
                    std::ptr::null(),
                );
                if hwnd.is_null() {
                    return;
                }
                TRAY_HWND.store(hwnd as isize, Ordering::SeqCst);
                if SHUTDOWN_REQ.load(Ordering::SeqCst) {
                    let _ = DestroyWindow(hwnd);
                    return;
                }
                TRAY_ADD_RETRIES.store(0, Ordering::Relaxed);
                let _ = add_or_update_tray_icon(hwnd, true);
                if HOTKEY_ENABLED.load(Ordering::SeqCst) {
                    let _ = RegisterHotKey(
                        hwnd,
                        HOTKEY_TOGGLE_ID,
                        MOD_CONTROL | MOD_ALT | MOD_NOREPEAT,
                        b'T' as u32,
                    );
                }

                let mut msg: MSG = std::mem::zeroed();
                while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                    let _ = TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            })
            .ok();
        if let Ok(mut guard) = TRAY_THREAD.lock() {
            *guard = handle;
        }
    }

    unsafe extern "system" fn enum_thread_win_cb(hwnd: HWND, lparam: LPARAM) -> BOOL {
        let out_ptr = lparam as *mut isize;
        if out_ptr.is_null() {
            return 0;
        }
        let has_owner = !unsafe { GetWindow(hwnd, GW_OWNER) }.is_null();
        if has_owner {
            return 1;
        }
        let tray_h = TRAY_HWND.load(Ordering::SeqCst);
        if (hwnd as isize) == tray_h {
            return 1;
        }
        let mut buf = [0u16; 64];
        let len = unsafe { GetWindowTextW(hwnd, buf.as_mut_ptr(), buf.len() as i32) };
        let title = if len > 0 {
            String::from_utf16_lossy(&buf[..len as usize])
        } else {
            String::new()
        };
        if title.starts_with("Tachyon") {
            unsafe {
                *out_ptr = hwnd as isize;
            }
            return 0;
        }
        if unsafe { *out_ptr == 0 && IsWindowVisible(hwnd) != 0 } {
            unsafe {
                *out_ptr = hwnd as isize;
            }
        }
        1
    }

    pub fn register_main_window() {
        let existing = MAIN_HWND.load(Ordering::Acquire);
        if existing != 0 && unsafe { IsWindow(existing as HWND) } != 0 {
            return;
        }
        let mut found: isize = 0;
        unsafe {
            let tid = GetCurrentThreadId();
            let _ = EnumThreadWindows(
                tid,
                Some(enum_thread_win_cb),
                (&mut found as *mut isize) as LPARAM,
            );
        }
        if found != 0 {
            MAIN_HWND.store(found, Ordering::Release);
        }
    }

    fn resolve_main_hwnd() -> HWND {
        let hwnd = MAIN_HWND.load(Ordering::Acquire) as HWND;
        if !hwnd.is_null() && unsafe { IsWindow(hwnd) } != 0 {
            hwnd
        } else {
            std::ptr::null_mut()
        }
    }

    pub fn toggle_maximize_window() -> bool {
        register_main_window();
        let hwnd = resolve_main_hwnd();
        if hwnd.is_null() {
            return false;
        }
        unsafe {
            let zoomed = IsZoomed(hwnd) != 0;
            let _ = ShowWindowAsync(hwnd, if zoomed { SW_RESTORE } else { SW_MAXIMIZE });
        }
        true
    }

    pub fn hide_to_tray() -> bool {
        register_main_window();
        let hwnd = resolve_main_hwnd();
        if hwnd.is_null() {
            return false;
        }
        unsafe {
            let _ = ShowWindow(hwnd, SW_HIDE);
        }
        true
    }

    pub fn set_started_hidden(hidden: bool) {
        STARTED_HIDDEN.store(hidden, Ordering::Release);
    }

    pub fn mark_main_window_shown() {
        STARTED_HIDDEN.store(false, Ordering::Release);
    }

    pub fn show_from_tray() {
        if !STARTED_HIDDEN.load(Ordering::Acquire) {
            let hwnd = resolve_main_hwnd();
            if !hwnd.is_null() {
                unsafe {
                    if IsIconic(hwnd) != 0 {
                        let _ = ShowWindowAsync(hwnd, SW_RESTORE);
                    } else {
                        let _ = ShowWindowAsync(hwnd, SW_SHOW);
                    }
                    let _ = SetForegroundWindow(hwnd);
                }
            }
        }
        push_event("tray:show");
    }

    pub fn update_visual_status(state: TrayVisualState, is_en: bool) {
        let next = state as u8;
        let prev_state = VISUAL_STATE.swap(next, Ordering::Relaxed);
        let prev_en = LANG_EN.swap(is_en, Ordering::Relaxed);
        if prev_state == next && prev_en == is_en {
            return;
        }
        let hwnd = TRAY_HWND.load(Ordering::SeqCst) as HWND;
        if !hwnd.is_null() {
            unsafe {
                let _ = PostMessageW(hwnd, WM_APP_UPDATE_TIP, 0, 0);
            }
        }
    }

    pub fn acquire_single_instance(focus_existing: bool) -> bool {
        unsafe extern "system" {
            fn CreateMutexW(
                lp_mutex_attributes: *const std::ffi::c_void,
                b_initial_owner: i32,
                lp_name: *const u16,
            ) -> windows_sys::Win32::Foundation::HANDLE;
        }
        let name = to_wide("Local\\TachyonDesktopSingleInstance");
        let handle = unsafe { CreateMutexW(std::ptr::null(), 0, name.as_ptr()) };
        if handle.is_null() {
            return true;
        }
        if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
            unsafe {
                let _ = CloseHandle(handle);
                if focus_existing {
                    let _ = AllowSetForegroundWindow(0xFFFF_FFFF);
                    let tray_cls = to_wide("TachyonTrayMsgWindow");
                    let tray_hwnd = FindWindowW(tray_cls.as_ptr(), std::ptr::null());
                    if !tray_hwnd.is_null() {
                        let _ = PostMessageW(tray_hwnd, WM_APP_SHOW_MAIN, 0, 0);
                    } else {
                        let win_title = to_wide("Tachyon");
                        let win_hwnd = FindWindowW(std::ptr::null(), win_title.as_ptr());
                        if !win_hwnd.is_null() {
                            if IsIconic(win_hwnd) != 0 {
                                let _ = ShowWindowAsync(win_hwnd, SW_RESTORE);
                            } else {
                                let _ = ShowWindowAsync(win_hwnd, SW_SHOW);
                            }
                            let _ = SetForegroundWindow(win_hwnd);
                        }
                    }
                }
            }
            return false;
        }
        INSTANCE_MUTEX.store(handle as isize, Ordering::Release);
        true
    }

    pub fn shutdown() {
        SHUTDOWN_REQ.store(true, Ordering::SeqCst);
        let hwnd = TRAY_HWND.load(Ordering::SeqCst) as HWND;
        if !hwnd.is_null() {
            unsafe {
                let _ = PostMessageW(hwnd, WM_CANCELMODE, 0, 0);
                let _ = PostMessageW(hwnd, WM_CLOSE, 0, 0);
            }
        }
        if let Ok(mut guard) = TRAY_THREAD.lock()
            && let Some(jh) = guard.take()
            && std::thread::current().id() != jh.thread().id()
        {
            let _ = jh.join();
        }
    }

    pub fn is_supported() -> bool {
        true
    }

    pub fn set_global_hotkey(enabled: bool) {
        HOTKEY_ENABLED.store(enabled, Ordering::SeqCst);
        let hwnd = TRAY_HWND.load(Ordering::SeqCst) as HWND;
        if !hwnd.is_null() {
            unsafe {
                let _ = PostMessageW(hwnd, WM_APP_SET_HOTKEY, if enabled { 1 } else { 0 }, 0);
            }
        }
    }

    pub fn set_autostart_state(enabled: bool) {
        AUTOSTART.store(enabled, Ordering::Relaxed);
    }
}

/// Готовит RGBA8 значок размером `size x size` с цветовой тонировкой логотипа и бейджем по состоянию.
#[cfg(any(target_os = "windows", target_os = "linux", test))]
pub fn build_tray_rgba_icon(
    png_bytes: &[u8],
    state: TrayVisualState,
    size: u32,
) -> Option<Vec<u8>> {
    if size == 0 {
        return None;
    }
    let img = image::load_from_memory_with_format(png_bytes, image::ImageFormat::Png).ok()?;
    let rgba_src = img.to_rgba8();
    let mut resized =
        image::imageops::resize(&rgba_src, size, size, image::imageops::FilterType::Triangle);

    let [ar, ag, ab] = state.accent_rgb();
    let tint_mix = match state {
        TrayVisualState::Disconnected => 0.85f32,
        TrayVisualState::Connected => 0.72f32,
        TrayVisualState::Warning => 0.78f32,
        TrayVisualState::Error => 0.80f32,
    };
    for px in resized.pixels_mut() {
        if px[3] == 0 {
            continue;
        }
        let r = px[0] as f32;
        let g = px[1] as f32;
        let b = px[2] as f32;
        let lum = (0.299 * r + 0.587 * g + 0.114 * b) / 255.0;
        let scale = 0.35 + 0.65 * lum;
        let tr = (ar as f32) * scale;
        let tg = (ag as f32) * scale;
        let tb = (ab as f32) * scale;
        px[0] = (r * (1.0 - tint_mix) + tr * tint_mix).clamp(0.0, 255.0) as u8;
        px[1] = (g * (1.0 - tint_mix) + tg * tint_mix).clamp(0.0, 255.0) as u8;
        px[2] = (b * (1.0 - tint_mix) + tb * tint_mix).clamp(0.0, 255.0) as u8;
    }

    let cx = ((size as i32) * 3) / 4;
    let cy = ((size as i32) * 3) / 4;
    let outer_r = (((size as i32) * 11) / 64).max(4);
    let inner_r = (((size as i32) * 8) / 64).max(3);
    let outer_r2 = outer_r * outer_r;
    let inner_r2 = inner_r * inner_r;
    let y0 = (cy - outer_r).max(0) as u32;
    let x0 = (cx - outer_r).max(0) as u32;
    let y1 = ((cy + outer_r + 1) as u32).min(size);
    let x1 = ((cx + outer_r + 1) as u32).min(size);
    for y in y0..y1 {
        for x in x0..x1 {
            let dx = x as i32 - cx;
            let dy = y as i32 - cy;
            let d2 = dx * dx + dy * dy;
            if d2 <= inner_r2 {
                resized.put_pixel(x, y, image::Rgba([ar, ag, ab, 0xFF]));
            } else if d2 <= outer_r2 {
                resized.put_pixel(x, y, image::Rgba([0x0B, 0x0B, 0x0D, 0xFF]));
            }
        }
    }

    Some(resized.into_raw())
}

/// Готовит ARGB32 (big-endian bytes per pixel для `org.kde.StatusNotifierItem` `IconPixmap`)
/// размером 64x64 для заданного визуального состояния.
#[cfg(any(target_os = "linux", test))]
pub fn build_tray_argb32_icon_for_state(
    png_bytes: &[u8],
    state: TrayVisualState,
) -> Option<(i32, i32, Vec<u8>)> {
    const SIZE: u32 = 64;
    let mut data = build_tray_rgba_icon(png_bytes, state, SIZE)?;
    for px in data.as_chunks_mut::<4>().0 {
        px.rotate_right(1);
    }
    Some((SIZE as i32, SIZE as i32, data))
}

#[cfg(target_os = "linux")]
mod imp {
    use std::fs;
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::io::AsRawFd;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
    use std::sync::{Arc, Mutex, OnceLock};
    use std::thread::JoinHandle;
    use std::time::Duration;

    use super::TrayVisualState;
    use ksni::blocking::TrayMethods;

    static LOCK_FILE: OnceLock<fs::File> = OnceLock::new();
    static TRAY_HANDLE: Mutex<Option<ksni::blocking::Handle<LinuxTray>>> = Mutex::new(None);
    static TRAY_READY: AtomicBool = AtomicBool::new(false);
    static SHUTDOWN_REQ: AtomicBool = AtomicBool::new(false);
    static VISUAL_STATE: AtomicU8 = AtomicU8::new(0);
    static LANG_EN: AtomicBool = AtomicBool::new(false);
    static AUTOSTART: AtomicBool = AtomicBool::new(false);
    static IPC_THREAD: Mutex<Option<JoinHandle<()>>> = Mutex::new(None);

    fn ipc_socket_path() -> PathBuf {
        crate::vpn::app_data_dir().join("tachyon-ipc.sock")
    }

    fn push_event(queue: &Arc<Mutex<Vec<String>>>, ev: &str) {
        if let Ok(mut guard) = queue.lock() {
            guard.push(ev.to_string());
        }
    }

    fn cached_icon(state: TrayVisualState) -> Vec<ksni::Icon> {
        static ICONS: [OnceLock<Option<ksni::Icon>>; 4] = [
            OnceLock::new(),
            OnceLock::new(),
            OnceLock::new(),
            OnceLock::new(),
        ];
        let built = ICONS[state as usize].get_or_init(|| {
            let (width, height, data) = super::build_tray_argb32_icon_for_state(
                include_bytes!("../assets/AppIcon.png"),
                state,
            )?;
            Some(ksni::Icon {
                width,
                height,
                data,
            })
        });
        built.iter().cloned().collect()
    }

    struct LinuxTray {
        visual_state: TrayVisualState,
        is_en: bool,
        autostart: bool,
        event_queue: Arc<Mutex<Vec<String>>>,
    }

    impl ksni::Tray for LinuxTray {
        fn id(&self) -> String {
            "io.tachyon.desktop".to_string()
        }

        fn category(&self) -> ksni::Category {
            ksni::Category::ApplicationStatus
        }

        fn title(&self) -> String {
            match (self.visual_state, self.is_en) {
                (TrayVisualState::Connected, true) => "Tachyon — Connected".to_string(),
                (TrayVisualState::Connected, false) => "Tachyon — Подключено".to_string(),
                (TrayVisualState::Warning, true) => "Tachyon — Warning / Connecting".to_string(),
                (TrayVisualState::Warning, false) => {
                    "Tachyon — Предупреждение / Подключение".to_string()
                }
                (TrayVisualState::Error, true) => "Tachyon — Error".to_string(),
                (TrayVisualState::Error, false) => "Tachyon — Сбой / Ошибка".to_string(),
                (TrayVisualState::Disconnected, true) => "Tachyon — Disconnected".to_string(),
                (TrayVisualState::Disconnected, false) => "Tachyon — Отключено".to_string(),
            }
        }

        fn icon_name(&self) -> String {
            String::new()
        }

        fn icon_pixmap(&self) -> Vec<ksni::Icon> {
            cached_icon(self.visual_state)
        }

        fn activate(&mut self, _x: i32, _y: i32) {
            push_event(&self.event_queue, "tray:show");
        }

        fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
            use ksni::menu::*;
            let show_lbl = if self.is_en {
                "Open Tachyon"
            } else {
                "Открыть Tachyon"
            };
            let connected = self.visual_state == TrayVisualState::Connected;
            let toggle_lbl = match (connected, self.is_en) {
                (true, true) => "Disconnect",
                (true, false) => "Отключить",
                (false, true) => "Connect",
                (false, false) => "Подключить",
            };
            let autostart_lbl = if self.is_en {
                "Launch at OS Startup"
            } else {
                "Автозапуск с системой"
            };
            let exit_lbl = if self.is_en { "Quit" } else { "Выход" };
            vec![
                StandardItem {
                    label: show_lbl.to_string(),
                    activate: Box::new(|this: &mut Self| {
                        push_event(&this.event_queue, "tray:show");
                    }),
                    ..Default::default()
                }
                .into(),
                StandardItem {
                    label: toggle_lbl.to_string(),
                    activate: Box::new(|this: &mut Self| {
                        push_event(&this.event_queue, "tray:toggle-vpn");
                    }),
                    ..Default::default()
                }
                .into(),
                MenuItem::Separator,
                CheckmarkItem {
                    label: autostart_lbl.to_string(),
                    checked: self.autostart,
                    activate: Box::new(|this: &mut Self| {
                        push_event(&this.event_queue, "tray:toggle-autostart");
                    }),
                    ..Default::default()
                }
                .into(),
                MenuItem::Separator,
                StandardItem {
                    label: exit_lbl.to_string(),
                    icon_name: "application-exit".to_string(),
                    activate: Box::new(|this: &mut Self| {
                        push_event(&this.event_queue, "tray:exit");
                    }),
                    ..Default::default()
                }
                .into(),
            ]
        }
    }

    pub fn acquire_single_instance(focus_existing: bool) -> bool {
        let dir = crate::vpn::app_data_dir();
        let _ = fs::create_dir_all(&dir);
        let lock_path = dir.join("tachyon.lock");
        if let Ok(file) = fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&lock_path)
        {
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc != 0 {
                let err = std::io::Error::last_os_error().raw_os_error();
                if err == Some(libc::EWOULDBLOCK) || err == Some(libc::EAGAIN) {
                    if focus_existing && let Ok(mut stream) = UnixStream::connect(ipc_socket_path())
                    {
                        let _ = stream.set_write_timeout(Some(Duration::from_secs(1)));
                        let _ = stream.write_all(b"show\n");
                        let _ = stream.flush();
                    }
                    return false;
                }
            }
            let _ = LOCK_FILE.set(file);
        }
        true
    }

    pub fn init(event_queue: Arc<Mutex<Vec<String>>>) {
        SHUTDOWN_REQ.store(false, Ordering::SeqCst);

        let eq_ipc = event_queue.clone();
        if let Ok(jh) = std::thread::Builder::new()
            .name("tachyon-ipc".to_string())
            .spawn(move || {
                let sock = ipc_socket_path();
                if let Some(parent) = sock.parent() {
                    let _ = fs::create_dir_all(parent);
                }
                let _ = fs::remove_file(&sock);
                let Ok(listener) = UnixListener::bind(&sock) else {
                    return;
                };
                let _ = fs::set_permissions(&sock, fs::Permissions::from_mode(0o600));
                for stream_res in listener.incoming() {
                    if SHUTDOWN_REQ.load(Ordering::SeqCst) {
                        break;
                    }
                    if let Ok(stream) = stream_res {
                        let _ = stream.set_read_timeout(Some(Duration::from_millis(400)));
                        let mut reader = BufReader::new(stream);
                        let mut line = String::new();
                        if reader.read_line(&mut line).is_ok() && line.trim() == "show" {
                            push_event(&eq_ipc, "tray:show");
                        }
                    }
                }
                let _ = fs::remove_file(&sock);
            })
            && let Ok(mut guard) = IPC_THREAD.lock()
        {
            *guard = Some(jh);
        }

        let eq_tray = event_queue;
        let _ = std::thread::Builder::new()
            .name("tachyon-linux-tray".to_string())
            .spawn(move || {
                for attempt in 0..3 {
                    if SHUTDOWN_REQ.load(Ordering::SeqCst) {
                        return;
                    }
                    let tray = LinuxTray {
                        visual_state: TrayVisualState::from_u8(
                            VISUAL_STATE.load(Ordering::Acquire),
                        ),
                        is_en: LANG_EN.load(Ordering::Acquire),
                        autostart: AUTOSTART.load(Ordering::Acquire),
                        event_queue: eq_tray.clone(),
                    };
                    if let Ok(handle) = tray.assume_sni_available(true).spawn() {
                        let vis = TrayVisualState::from_u8(VISUAL_STATE.load(Ordering::Acquire));
                        let is_en = LANG_EN.load(Ordering::Acquire);
                        let autostart = AUTOSTART.load(Ordering::Acquire);
                        let _ = handle.update(|st| {
                            st.visual_state = vis;
                            st.is_en = is_en;
                            st.autostart = autostart;
                        });
                        if let Ok(mut guard) = TRAY_HANDLE.lock() {
                            *guard = Some(handle);
                        }
                        TRAY_READY.store(true, Ordering::Release);
                        return;
                    }
                    if attempt < 2 {
                        std::thread::sleep(Duration::from_millis(500));
                    }
                }
            });
    }

    pub fn register_main_window() {}

    pub fn toggle_maximize_window() -> bool {
        false
    }

    pub fn is_supported() -> bool {
        if !TRAY_READY.load(Ordering::Acquire) {
            return false;
        }
        TRAY_HANDLE
            .lock()
            .ok()
            .is_some_and(|g| g.as_ref().is_some_and(|h| !h.is_closed()))
    }

    pub fn hide_to_tray() -> bool {
        is_supported()
    }

    #[allow(dead_code)]
    pub fn show_from_tray() {}

    pub fn update_visual_status(state: TrayVisualState, is_en: bool) {
        VISUAL_STATE.store(state as u8, Ordering::Release);
        LANG_EN.store(is_en, Ordering::Release);
        if let Ok(guard) = TRAY_HANDLE.lock()
            && let Some(handle) = guard.as_ref()
            && !handle.is_closed()
        {
            let _ = handle.update(|st| {
                st.visual_state = state;
                st.is_en = is_en;
            });
        }
    }

    pub fn set_autostart_state(enabled: bool) {
        AUTOSTART.store(enabled, Ordering::Release);
        if let Ok(guard) = TRAY_HANDLE.lock()
            && let Some(handle) = guard.as_ref()
            && !handle.is_closed()
        {
            let _ = handle.update(|st| {
                st.autostart = enabled;
            });
        }
    }

    pub fn shutdown() {
        SHUTDOWN_REQ.store(true, Ordering::SeqCst);
        TRAY_READY.store(false, Ordering::Release);
        let sock = ipc_socket_path();
        if sock.exists() {
            let _ = UnixStream::connect(&sock);
            let _ = fs::remove_file(&sock);
        }
        if let Ok(mut guard) = IPC_THREAD.lock()
            && let Some(jh) = guard.take()
            && std::thread::current().id() != jh.thread().id()
        {
            let _ = jh.join();
        }
        if let Ok(mut guard) = TRAY_HANDLE.lock()
            && let Some(handle) = guard.take()
        {
            handle.shutdown().wait();
        }
    }
}

#[cfg(not(any(target_os = "windows", target_os = "linux")))]
mod imp {

    static LOCK_FILE: std::sync::OnceLock<std::fs::File> = std::sync::OnceLock::new();

    pub fn acquire_single_instance(_focus_existing: bool) -> bool {
        use std::os::unix::io::AsRawFd;
        let lock_path = crate::vpn::app_data_dir().join("tachyon.lock");
        if let Ok(file) = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .read(true)
            .write(true)
            .open(&lock_path)
        {
            let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
            if rc != 0 {
                let err = std::io::Error::last_os_error().raw_os_error();
                if err == Some(libc::EWOULDBLOCK) || err == Some(libc::EAGAIN) {
                    return false;
                }
            }
            let _ = LOCK_FILE.set(file);
        }
        true
    }

    #[cfg(target_os = "macos")]
    pub use super::macos::*;

    #[cfg(not(target_os = "macos"))]
    pub use fallback::*;

    #[cfg(not(target_os = "macos"))]
    mod fallback {
        use super::super::{Arc, Mutex, TrayVisualState};
        pub fn init(_event_queue: Arc<Mutex<Vec<String>>>) {}
        pub fn register_main_window() {}
        pub fn toggle_maximize_window() -> bool {
            false
        }
        pub fn is_supported() -> bool {
            false
        }
        pub fn hide_to_tray() -> bool {
            false
        }
        #[allow(dead_code)]
        pub fn show_from_tray() {}
        pub fn update_visual_status(_state: TrayVisualState, _is_en: bool) {}
        pub fn shutdown() {}
    }
    pub fn set_global_hotkey(_enabled: bool) {}
    pub fn set_autostart_state(_enabled: bool) {}
}

#[cfg(target_os = "macos")]
#[path = "tray_macos.rs"]
mod macos;

#[cfg(target_os = "macos")]
pub use macos::{record_rates, record_rtt, update_connection};

pub fn set_autostart_state(enabled: bool) {
    imp::set_autostart_state(enabled);
}

pub fn set_global_hotkey(enabled: bool) {
    #[cfg(target_os = "windows")]
    imp::set_global_hotkey(enabled);
    #[cfg(not(target_os = "windows"))]
    let _ = enabled;
}

pub fn acquire_single_instance(focus_existing: bool) -> bool {
    imp::acquire_single_instance(focus_existing)
}

pub fn init(event_queue: Arc<Mutex<Vec<String>>>) {
    imp::init(event_queue);
}

pub fn register_main_window() {
    imp::register_main_window();
}

pub fn toggle_maximize_window() -> bool {
    imp::toggle_maximize_window()
}

pub fn is_supported() -> bool {
    imp::is_supported()
}

pub fn hide_to_tray() -> bool {
    imp::hide_to_tray()
}

pub fn set_started_hidden(hidden: bool) {
    #[cfg(target_os = "windows")]
    imp::set_started_hidden(hidden);
    #[cfg(not(target_os = "windows"))]
    let _ = hidden;
}

pub fn mark_main_window_shown() {
    #[cfg(target_os = "windows")]
    imp::mark_main_window_shown();
}

#[allow(dead_code)]
pub fn show_from_tray() {
    imp::show_from_tray();
}

pub fn update_visual_status(state: TrayVisualState, is_en: bool) {
    imp::update_visual_status(state, is_en);
}

pub fn shutdown() {
    imp::shutdown();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_tray_rgba_icon_distinct_colors_and_badge_across_all_states() {
        let png = include_bytes!("../assets/AppIcon.png");
        let off = build_tray_rgba_icon(png, TrayVisualState::Disconnected, 32).unwrap();
        let on = build_tray_rgba_icon(png, TrayVisualState::Connected, 32).unwrap();
        let warn = build_tray_rgba_icon(png, TrayVisualState::Warning, 32).unwrap();
        let err = build_tray_rgba_icon(png, TrayVisualState::Error, 32).unwrap();

        assert_eq!(off.len(), 32 * 32 * 4);
        assert_eq!(on.len(), 32 * 32 * 4);
        assert_eq!(warn.len(), 32 * 32 * 4);
        assert_eq!(err.len(), 32 * 32 * 4);

        let badge_idx = ((24 * 32) + 24) * 4;
        assert_eq!(&off[badge_idx..badge_idx + 4], &[0x9C, 0xA3, 0xAF, 0xFF]);
        assert_eq!(&on[badge_idx..badge_idx + 4], &[0x38, 0xBD, 0xF8, 0xFF]);
        assert_eq!(&warn[badge_idx..badge_idx + 4], &[0xFA, 0xCC, 0x15, 0xFF]);
        assert_eq!(&err[badge_idx..badge_idx + 4], &[0xEF, 0x44, 0x44, 0xFF]);
        assert_ne!(off, on);
        assert_ne!(on, warn);
        assert_ne!(warn, err);
    }

    #[test]
    fn build_tray_argb32_icon_produces_64x64_argb_with_badge() {
        let png = include_bytes!("../assets/AppIcon.png");
        let (w_off, h_off, data_off) =
            build_tray_argb32_icon_for_state(png, TrayVisualState::Disconnected).unwrap();
        let (w_on, h_on, data_on) =
            build_tray_argb32_icon_for_state(png, TrayVisualState::Connected).unwrap();
        assert_eq!((w_off, h_off), (64, 64));
        assert_eq!((w_on, h_on), (64, 64));
        assert_eq!(data_off.len(), 64 * 64 * 4);
        assert_eq!(data_on.len(), 64 * 64 * 4);
        let idx = ((48 * 64) + 48) * 4;
        assert_eq!(&data_on[idx..idx + 4], &[0xFF, 0x38, 0xBD, 0xF8]);
        assert_ne!(&data_off[idx..idx + 4], &data_on[idx..idx + 4]);
    }
}
