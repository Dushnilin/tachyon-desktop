//! Нативная иконка в системном трее Windows (pure `windows-sys`) и хелперы управления окном.

use std::sync::{Arc, Mutex};

#[cfg(target_os = "windows")]
mod imp {
    use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU32, Ordering};
    use std::sync::{Arc, Mutex, OnceLock};
    use std::thread::JoinHandle;

    use windows_sys::Win32::Foundation::{
        BOOL, CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HMODULE, HWND, LPARAM, LRESULT,
        POINT, WPARAM,
    };
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::System::Threading::GetCurrentThreadId;
    use windows_sys::Win32::UI::Shell::{
        NIF_ICON, NIF_MESSAGE, NIF_TIP, NIM_ADD, NIM_DELETE, NIM_MODIFY, NOTIFYICONDATAW,
        Shell_NotifyIconW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        AllowSetForegroundWindow, AppendMenuW, CreatePopupMenu, CreateWindowExW, DefWindowProcW,
        DestroyMenu, DestroyWindow, DispatchMessageW, EnumThreadWindows, FindWindowW, GW_OWNER,
        GetCursorPos, GetMessageW, GetWindow, GetWindowTextW, IDI_APPLICATION, IsIconic, IsWindow,
        IsWindowVisible, IsZoomed, LoadIconW, MF_CHECKED, MF_GRAYED, MF_SEPARATOR, MF_STRING,
        MF_UNCHECKED, MSG, PostMessageW, PostQuitMessage, RegisterClassW, RegisterWindowMessageW,
        SW_HIDE, SW_MAXIMIZE, SW_RESTORE, SW_SHOW, SetForegroundWindow, ShowWindow,
        ShowWindowAsync, TPM_BOTTOMALIGN, TPM_LEFTALIGN, TPM_RIGHTBUTTON, TrackPopupMenu,
        TranslateMessage, WM_APP, WM_CANCELMODE, WM_CLOSE, WM_COMMAND, WM_CONTEXTMENU, WM_DESTROY,
        WM_ENDSESSION, WM_LBUTTONDBLCLK, WM_LBUTTONUP, WM_NULL, WM_QUERYENDSESSION, WM_RBUTTONUP,
        WNDCLASSW, WS_OVERLAPPED,
    };

    const WM_APP_TRAY: u32 = WM_APP + 1;
    const WM_APP_UPDATE_TIP: u32 = WM_APP + 2;
    const WM_APP_SHOW_MAIN: u32 = WM_APP + 3;
    const WM_APP_SET_HOTKEY: u32 = WM_APP + 4;
    const WM_HOTKEY: u32 = 0x0312;
    const HOTKEY_TOGGLE_ID: i32 = 1;
    const MOD_ALT: u32 = 0x0001;
    const MOD_CONTROL: u32 = 0x0002;
    const MOD_NOREPEAT: u32 = 0x4000;

    unsafe extern "system" {
        fn RegisterHotKey(hWnd: HWND, id: i32, fsModifiers: u32, vk: u32) -> BOOL;
        fn UnregisterHotKey(hWnd: HWND, id: i32) -> BOOL;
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
    static CONNECTED: AtomicBool = AtomicBool::new(false);
    static LANG_EN: AtomicBool = AtomicBool::new(false);
    static HOTKEY_ENABLED: AtomicBool = AtomicBool::new(false);
    static AUTOSTART: AtomicBool = AtomicBool::new(false);
    static TRAY_THREAD: Mutex<Option<JoinHandle<()>>> = Mutex::new(None);
    static STARTED: AtomicBool = AtomicBool::new(false);
    static STARTED_HIDDEN: AtomicBool = AtomicBool::new(false);
    static SHUTDOWN_REQ: AtomicBool = AtomicBool::new(false);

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

    fn tooltip_text() -> String {
        let conn = CONNECTED.load(Ordering::Relaxed);
        let en = LANG_EN.load(Ordering::Relaxed);
        match (en, conn) {
            (true, true) => "Tachyon — Connected".to_string(),
            (true, false) => "Tachyon — Disconnected".to_string(),
            (false, true) => "Tachyon — Подключено".to_string(),
            (false, false) => "Tachyon — Отключено".to_string(),
        }
    }

    unsafe fn fill_notify_icon_data(hwnd: HWND, include_icon: bool) -> NOTIFYICONDATAW {
        let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = hwnd;
        nid.uID = TRAY_ICON_ID;
        nid.uFlags = NIF_MESSAGE | NIF_TIP;
        nid.uCallbackMessage = WM_APP_TRAY;
        if include_icon {
            let hinst: HMODULE = unsafe { GetModuleHandleW(std::ptr::null()) };
            let mut hicon = unsafe { LoadIconW(hinst, std::ptr::without_provenance::<u16>(1)) };
            if hicon.is_null() {
                hicon = unsafe { LoadIconW(std::ptr::null_mut(), IDI_APPLICATION) };
            }
            nid.hIcon = hicon;
            nid.uFlags |= NIF_ICON;
        }
        let tip: Vec<u16> = tooltip_text().encode_utf16().collect();
        let copy_len = tip.len().min(nid.szTip.len().saturating_sub(1));
        nid.szTip[..copy_len].copy_from_slice(&tip[..copy_len]);
        nid.szTip[copy_len] = 0;
        nid
    }

    unsafe fn add_or_update_tray_icon(hwnd: HWND, add: bool) {
        let nid = unsafe { fill_notify_icon_data(hwnd, add) };
        let msg = if add { NIM_ADD } else { NIM_MODIFY };
        unsafe {
            let _ = Shell_NotifyIconW(msg, &nid);
        }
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
        let conn = CONNECTED.load(Ordering::Relaxed);
        let en = LANG_EN.load(Ordering::Relaxed);

        let status_label = to_wide(match (en, conn) {
            (true, true) => "Status: Connected",
            (true, false) => "Status: Disconnected",
            (false, true) => "Статус: Подключено",
            (false, false) => "Статус: Отключено",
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
            unsafe { add_or_update_tray_icon(hwnd, true) };
            return 0;
        }

        match msg {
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
                unsafe { add_or_update_tray_icon(hwnd, false) };
                0
            }
            WM_APP_SHOW_MAIN => {
                show_from_tray();
                0
            }
            WM_APP_SET_HOTKEY => {
                unsafe {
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
                    let _ = UnregisterHotKey(hwnd, HOTKEY_TOGGLE_ID);
                    remove_tray_icon(hwnd);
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
                add_or_update_tray_icon(hwnd, true);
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

    pub fn update_status(connected: bool, is_en: bool) {
        let prev_conn = CONNECTED.swap(connected, Ordering::Relaxed);
        let prev_en = LANG_EN.swap(is_en, Ordering::Relaxed);
        if prev_conn == connected && prev_en == is_en {
            return;
        }
        let hwnd = TRAY_HWND.load(Ordering::SeqCst) as HWND;
        if !hwnd.is_null() {
            unsafe {
                let _ = PostMessageW(hwnd, WM_APP_UPDATE_TIP, 0, 0);
            }
        }
    }

    pub fn acquire_single_instance_or_focus_existing() -> bool {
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

/// Готовит ARGB32 (big-endian bytes per pixel для `org.kde.StatusNotifierItem` `IconPixmap`)
/// размером 64x64 из PNG и при активном подключении добавляет зелёный индикатор статуса.
#[cfg(any(target_os = "linux", test))]
pub fn build_tray_argb32_icon(png_bytes: &[u8], connected: bool) -> Option<(i32, i32, Vec<u8>)> {
    const SIZE: u32 = 64;
    let img = image::load_from_memory_with_format(png_bytes, image::ImageFormat::Png).ok()?;
    let rgba_src = img.to_rgba8();
    let mut resized =
        image::imageops::resize(&rgba_src, SIZE, SIZE, image::imageops::FilterType::Triangle);

    if connected {
        let cx: i32 = 51;
        let cy: i32 = 51;
        let outer_r2: i32 = 10 * 10;
        let inner_r2: i32 = 7 * 7;
        for y in 40..SIZE {
            for x in 40..SIZE {
                let dx = x as i32 - cx;
                let dy = y as i32 - cy;
                let d2 = dx * dx + dy * dy;
                if d2 <= inner_r2 {
                    resized.put_pixel(x, y, image::Rgba([0x4A, 0xDE, 0x80, 0xFF]));
                } else if d2 <= outer_r2 {
                    resized.put_pixel(x, y, image::Rgba([0x0B, 0x0B, 0x0D, 0xFF]));
                }
            }
        }
    }

    let mut data = resized.into_raw();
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
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, OnceLock};
    use std::thread::JoinHandle;
    use std::time::Duration;

    use ksni::blocking::TrayMethods;

    static LOCK_FILE: OnceLock<fs::File> = OnceLock::new();
    static TRAY_HANDLE: Mutex<Option<ksni::blocking::Handle<LinuxTray>>> = Mutex::new(None);
    static TRAY_READY: AtomicBool = AtomicBool::new(false);
    static SHUTDOWN_REQ: AtomicBool = AtomicBool::new(false);
    static CONNECTED: AtomicBool = AtomicBool::new(false);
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

    fn cached_icon(connected: bool) -> Vec<ksni::Icon> {
        static ICON_OFF: OnceLock<Option<ksni::Icon>> = OnceLock::new();
        static ICON_ON: OnceLock<Option<ksni::Icon>> = OnceLock::new();
        let slot = if connected { &ICON_ON } else { &ICON_OFF };
        let built = slot.get_or_init(|| {
            let (width, height, data) =
                super::build_tray_argb32_icon(include_bytes!("../assets/AppIcon.png"), connected)?;
            Some(ksni::Icon {
                width,
                height,
                data,
            })
        });
        built.iter().cloned().collect()
    }

    struct LinuxTray {
        connected: bool,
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
            match (self.connected, self.is_en) {
                (true, true) => "Tachyon — Connected".to_string(),
                (true, false) => "Tachyon — Подключено".to_string(),
                (false, true) => "Tachyon — Disconnected".to_string(),
                (false, false) => "Tachyon — Отключено".to_string(),
            }
        }

        fn icon_name(&self) -> String {
            String::new()
        }

        fn icon_pixmap(&self) -> Vec<ksni::Icon> {
            cached_icon(self.connected)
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
            let toggle_lbl = match (self.connected, self.is_en) {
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

    pub fn acquire_single_instance_or_focus_existing() -> bool {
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
                    if let Ok(mut stream) = UnixStream::connect(ipc_socket_path()) {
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
                        connected: CONNECTED.load(Ordering::Acquire),
                        is_en: LANG_EN.load(Ordering::Acquire),
                        autostart: AUTOSTART.load(Ordering::Acquire),
                        event_queue: eq_tray.clone(),
                    };
                    if let Ok(handle) = tray.assume_sni_available(true).spawn() {
                        let conn = CONNECTED.load(Ordering::Acquire);
                        let is_en = LANG_EN.load(Ordering::Acquire);
                        let autostart = AUTOSTART.load(Ordering::Acquire);
                        let _ = handle.update(|st| {
                            st.connected = conn;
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

    pub fn update_status(connected: bool, is_en: bool) {
        CONNECTED.store(connected, Ordering::Release);
        LANG_EN.store(is_en, Ordering::Release);
        if let Ok(guard) = TRAY_HANDLE.lock()
            && let Some(handle) = guard.as_ref()
            && !handle.is_closed()
        {
            let _ = handle.update(|st| {
                st.connected = connected;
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
    use std::sync::{Arc, Mutex};

    static LOCK_FILE: std::sync::OnceLock<std::fs::File> = std::sync::OnceLock::new();

    pub fn acquire_single_instance_or_focus_existing() -> bool {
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
    pub fn update_status(_connected: bool, _is_en: bool) {}
    pub fn shutdown() {}
    pub fn set_global_hotkey(_enabled: bool) {}
    pub fn set_autostart_state(_enabled: bool) {}
}

pub fn set_autostart_state(enabled: bool) {
    imp::set_autostart_state(enabled);
}

pub fn set_global_hotkey(enabled: bool) {
    #[cfg(target_os = "windows")]
    imp::set_global_hotkey(enabled);
    #[cfg(not(target_os = "windows"))]
    let _ = enabled;
}

pub fn acquire_single_instance_or_focus_existing() -> bool {
    imp::acquire_single_instance_or_focus_existing()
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

pub fn update_status(connected: bool, is_en: bool) {
    imp::update_status(connected, is_en);
}

pub fn shutdown() {
    imp::shutdown();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_tray_argb32_icon_produces_64x64_argb_with_connected_badge() {
        let png = include_bytes!("../assets/AppIcon.png");
        let (w_off, h_off, data_off) = build_tray_argb32_icon(png, false).unwrap();
        let (w_on, h_on, data_on) = build_tray_argb32_icon(png, true).unwrap();
        assert_eq!((w_off, h_off), (64, 64));
        assert_eq!((w_on, h_on), (64, 64));
        assert_eq!(data_off.len(), 64 * 64 * 4);
        assert_eq!(data_on.len(), 64 * 64 * 4);
        let idx = ((51 * 64) + 51) * 4;
        assert_eq!(&data_on[idx..idx + 4], &[0xFF, 0x4A, 0xDE, 0x80]);
        assert_ne!(&data_off[idx..idx + 4], &data_on[idx..idx + 4]);
    }
}
